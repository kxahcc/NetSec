"""Replay an accepted judgement against the artifact it claims to rest on.

DoD B6: a confirmation must be traceable to an artifact.  This module implements
the *record* half of that rule, and only that half:

* the evidence id must resolve to an artifact we stored;
* the stored bytes must still hash to the recorded ``artifact_hash``.

When either fails the judgement is **downgraded to ``needs_evidence``** with a
structured reason (``record_missing`` / ``record_hash_missing`` /
``record_integrity_failed``): what is untrusted is *our record*, not the finding.
The target-side half ("re-read the target and see whether the effect is still
there") is a separate probe; when it does not reproduce, the honest state is
``inconclusive`` (target changed), never ``refuted`` -- a target moving on is not
a false positive.

The same module carries the *read* gate: a judgement may only cite evidence
the judge actually opened in this task.  Citing something never opened is not a
statement about the finding either -- it becomes ``needs_evidence`` with
``artifact_not_read`` so the node can be re-asked to read first.  Callers that do
not track reads pass ``read_evidence_ids=None`` and keep the old behaviour.

The reader is injectable so the rule is testable without touching the disk.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping
from collections.abc import Sequence
from typing import Any

from .claim_registry import (
    evidence_ref_tokens,
    platform_ref_evidence_id,
    verdict_evidence_refs,
)
from .judgement_ledger import counterexample_is_reproducible

#: Outcomes, in the order a reader meets them.
RECORD_OK = "record_intact"
RECORD_MISSING = "record_missing"
RECORD_HASH_MISSING = "record_hash_missing"
RECORD_INTEGRITY_FAILED = "record_integrity_failed"
#: Only these three downgrade the judgement.
_UNTRUSTED = (RECORD_MISSING, RECORD_HASH_MISSING, RECORD_INTEGRITY_FAILED)
# Outcome of the F10 read gate.  Kept apart from the record outcomes so a report
#: can say "our record is gone" and "you never looked" as two different facts.
ARTIFACT_NOT_READ = "artifact_not_read"
#: The one tool that opens a stored artifact, including nested ``tool_call`` wrappers.
READ_TOOL_ID = "resource_read"
#: ``call_record["status"]`` values that mean the read really happened.
_READ_COMPLETED_STATUSES = frozenset({"completed", "success", "ok"})
#: The two spellings ``resource_reader`` advertises to the model for reading an
#: exact object (``netsec://evidence/<evidence_id>``,
#: ``netsec://artifacts/<relative-path>``).  The read gate has to resolve the
#: strings the runtime accepts, or a model that follows the platform's own hint
#: has its read recorded as "never opened".
_EVIDENCE_RESOURCE_SCHEME = "netsec://evidence/"
_ARTIFACT_RESOURCE_SCHEME = "netsec://artifacts/"


def _read_uri_from_record(record: Mapping[str, Any]) -> str:
    """The artifact URI a ``resource_read`` call record opened (direct or nested)."""

    tool_id = str(record.get("tool_id") or "").strip()
    command = record.get("command")
    if (
        tool_id == READ_TOOL_ID
        and isinstance(command, (list, tuple))
        and len(command) >= 3
        and str(command[0]) == "tool-runtime"
        and str(command[1]) == READ_TOOL_ID
    ):
        uri = str(command[2] or "").strip()
        if uri:
            return uri
    for key in ("request_arguments", "arguments"):
        arguments = record.get(key)
        if not isinstance(arguments, Mapping):
            continue
        if tool_id == READ_TOOL_ID:
            uri = str(arguments.get("uri") or arguments.get("artifact_uri") or "").strip()
            if uri:
                return uri
        nested = str(
            arguments.get("tool_id") or arguments.get("tool") or arguments.get("name") or ""
        ).strip()
        nested_arguments = arguments.get("arguments")
        if nested == READ_TOOL_ID and isinstance(nested_arguments, Mapping):
            uri = str(
                nested_arguments.get("uri") or nested_arguments.get("artifact_uri") or ""
            ).strip()
            if uri:
                return uri
    return ""


def read_uris_from_tool_records(
    tool_records: Iterable[Mapping[str, Any]],
) -> tuple[str, ...]:
    """URIs a model *did* open, in order, deduplicated.

    Suppressed reads do not count: a call the runtime refused (repeat limit or
    read budget) never showed the model any bytes.
    """

    uris: list[str] = []
    seen: set[str] = set()
    for record in tool_records or ():
        if not isinstance(record, Mapping):
            continue
        if str(record.get("status") or "").strip().lower() not in _READ_COMPLETED_STATUSES:
            continue
        uri = _read_uri_from_record(record)
        if uri and uri not in seen:
            seen.add(uri)
            uris.append(uri)
    return tuple(uris)


def _uri_to_evidence_ids(
    index: Mapping[str, Mapping[str, str]],
    envelopes: Iterable[Mapping[str, Any]],
) -> dict[str, set[str]]:
    """Every way one evidence record can be named, so a read can be matched to it."""

    mapping: dict[str, set[str]] = {}

    def _link(uri: str, evidence_id: str) -> None:
        key = str(uri or "").strip()
        if not key or not evidence_id:
            return
        mapping.setdefault(key, set()).add(evidence_id)
        # The wrapper the platform hands the model is
        # ``netsec://tool-result-envelope/<id>``; accept the bare envelope id too
        # because the prompt shows both shapes.
        if key.startswith("netsec://tool-result-envelope/"):
            mapping.setdefault(key.rsplit("/", 1)[-1], set()).add(evidence_id)
        # ``resource_read`` answers ``netsec://evidence/<id>`` as well, so a read
        # written that way names the same record as the bare id.
        if key.startswith(_EVIDENCE_RESOURCE_SCHEME):
            mapping.setdefault(key[len(_EVIDENCE_RESOURCE_SCHEME):], set()).add(evidence_id)
        # Artifact paths reach the model both as recorded paths and as
        # ``netsec://artifacts/<relative-path>``; link whichever form was not
        # given so a read in either spelling resolves to the same evidence.
        elif key.startswith(_ARTIFACT_RESOURCE_SCHEME):
            mapping.setdefault(key[len(_ARTIFACT_RESOURCE_SCHEME):], set()).add(evidence_id)
        elif _is_relative_artifact_path(key):
            mapping.setdefault(_ARTIFACT_RESOURCE_SCHEME + key, set()).add(evidence_id)

    for evidence_id, located in (index or {}).items():
        _link(str(located.get("artifact_uri") or ""), str(evidence_id))
        _link(str(evidence_id), str(evidence_id))
        # The platform's own read hint names this form first for an exact object.
        _link(f"{_EVIDENCE_RESOURCE_SCHEME}{evidence_id}", str(evidence_id))
    for envelope in envelopes or ():
        if not isinstance(envelope, Mapping):
            continue
        envelope_id = str(envelope.get("envelope_id") or "").strip()
        for ref in envelope.get("evidence_refs") or ():
            if not isinstance(ref, Mapping):
                continue
            evidence_id = str(ref.get("evidence_id") or "").strip()
            if not evidence_id:
                continue
            if envelope_id:
                _link(f"netsec://tool-result-envelope/{envelope_id}", evidence_id)
            _link(str(ref.get("artifact_uri") or ""), evidence_id)
    return mapping


def _is_relative_artifact_path(value: str) -> bool:
    """True for a workspace-relative artifact path (not a scheme, drive or root)."""

    text = str(value or "").strip()
    if not text or "://" in text or text.startswith(("/", "\\")):
        return False
    if len(text) > 1 and text[1] == ":":
        return False
    return "/" in text or "\\" in text


def evidence_ids_read(
    *,
    read_uris: Iterable[str],
    index: Mapping[str, Mapping[str, str]],
    envelopes: Iterable[Mapping[str, Any]] = (),
) -> set[str]:
    """Map the URIs a model opened back to the evidence ids they expose."""

    mapping = _uri_to_evidence_ids(index, envelopes)
    read: set[str] = set()
    for uri in read_uris or ():
        for candidate in (str(uri or "").strip(), platform_ref_evidence_id(str(uri))):
            if candidate:
                read.update(mapping.get(candidate, ()))
    return read


def artifact_index_from_envelopes(envelopes: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, str]]:
    """evidence_id -> {artifact_uri, artifact_hash} from tool-result envelopes."""

    index: dict[str, dict[str, str]] = {}
    for envelope in envelopes or ():
        if not isinstance(envelope, Mapping):
            continue
        for ref in envelope.get("evidence_refs") or ():
            if not isinstance(ref, Mapping):
                continue
            evidence_id = str(ref.get("evidence_id") or "").strip()
            if not evidence_id:
                continue
            uri = str(ref.get("artifact_uri") or "").strip()
            digest = str(ref.get("artifact_hash") or "").strip()
            index.setdefault(evidence_id, {"artifact_uri": uri, "artifact_hash": digest})
    return index


def artifact_index_from_records(
    records: Iterable[Mapping[str, Any]],
) -> dict[str, dict[str, str]]:
    """evidence_id -> {artifact_uri, artifact_hash} from platform evidence records.

    The control plane hands a judging task ``input_evidence_records`` (evidence id
    plus ``artifact_uri`` / ``content_hash``).  That task never ran the probe
    itself, so without seeding these the replay would call every citation
    ``record_missing`` -- turning a missing index into a fake "untrusted record".
    """

    index: dict[str, dict[str, str]] = {}
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        evidence_id = str(record.get("evidence_id") or "").strip()
        if not evidence_id:
            continue
        index.setdefault(
            evidence_id,
            {
                "artifact_uri": str(
                    record.get("artifact_uri") or record.get("artifact_path") or ""
                ).strip(),
                "artifact_hash": str(
                    record.get("artifact_hash") or record.get("content_hash") or ""
                ).strip(),
            },
        )
    return index


def evidence_records_from_envelope(
    envelope: Mapping[str, Any] | None,
    *,
    task_metadata: Mapping[str, Any] | None = None,
) -> tuple[Mapping[str, Any], ...]:
    """Every evidence record the platform attached to this task's envelope."""

    records: list[Mapping[str, Any]] = []
    if isinstance(envelope, Mapping):
        context_refs = envelope.get("context_refs")
        extra = context_refs.get("extra_context") if isinstance(context_refs, Mapping) else None
        if isinstance(extra, Mapping):
            records.extend(
                item for item in (extra.get("input_evidence_records") or ()) if isinstance(item, Mapping)
            )
        records.extend(
            item for item in (envelope.get("input_evidence_records") or ()) if isinstance(item, Mapping)
        )
    if isinstance(task_metadata, Mapping):
        records.extend(
            item for item in (task_metadata.get("input_evidence_records") or ()) if isinstance(item, Mapping)
        )
    return tuple(records)


def _judgement_evidence_ids(row: Mapping[str, Any]) -> tuple[str, ...]:
    """Every evidence id a judgement cites, in the order it cites them.

    The judge writes a *list* under ``evidence`` (every r21/r22 row does), and this reader
    used to stringify it -- ``str(["ev_tool_a", "ev_tool_b"])`` matches no index entry --
    so *every* acceptance came back ``record_missing`` and was downgraded to
    ``needs_evidence`` on runs whose evidence the platform had recorded in full.  A
    citation that genuinely cannot be resolved is still a gap (that is what the replay is
    for); it just has to be read as the id it is.
    """

    raw: list[str] = list(verdict_evidence_refs(row))
    for key in ("evidence_id", "evidence_ref_id", "ref", "artifact_refs"):
        raw.extend(evidence_ref_tokens(row.get(key)))
    ids = [
        platform_ref_evidence_id(token) or token
        for token in raw
        if str(token or "").strip()
    ]
    return tuple(dict.fromkeys(ids))


def _judgement_evidence_id(row: Mapping[str, Any]) -> str:
    """The first id a judgement cites, for callers that want one string."""

    ids = _judgement_evidence_ids(row)
    return ids[0] if ids else ""


def _sha256_bytes(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


#: Rows that claim the class is *absent*.  A refutation rests entirely on its counterexample,
#: so it is replayed exactly like an acceptance is.
_REFUTED_STATUSES = frozenset({"refuted", "ruled_out", "not_present"})
#: Statuses the platform reads as "this claim is accepted" (the ledger's own vocabulary, plus
#: the confirmed/unconfirmed pair the responder uses).
_ACCEPTED_STATUSES = frozenset(
    {"accepted", "supported", "valid", "completed", "verified", "proven", "confirmed"}
)
#: A refutation without the counterexample it rests on.  The name is the ledger's own
#: (``MISSING_COUNTEREXAMPLE``), so the report's labels cover one vocabulary.
COUNTEREXAMPLE_UNSTATED = "counterexample"


def _citation_outcome(
    cited: Sequence[str],
    index: Mapping[str, Mapping[str, str]],
    reader: Callable[[str], bytes | None],
    read_ids: set[str] | None,
) -> tuple[str, str]:
    """``(outcome, failing id)`` for the evidence ids one row cites.

    Every id has to resolve: a row naming a real observation next to a fabricated one is the
    shape this replay exists to catch, and the first failure names itself so the model can be
    told which citation it has to fix.
    """

    for evidence_id in cited or ("",):
        located = index.get(evidence_id) if evidence_id else None
        if not evidence_id or not located or not str(located.get("artifact_uri") or "").strip():
            return RECORD_MISSING, evidence_id or "<no id>"
        if not str(located.get("artifact_hash") or "").strip():
            return RECORD_HASH_MISSING, evidence_id
        payload = reader(str(located["artifact_uri"]))
        if payload is None:
            return RECORD_MISSING, evidence_id
        if _sha256_bytes(payload) != str(located["artifact_hash"]):
            return RECORD_INTEGRITY_FAILED, evidence_id
        # record integrity is judged first, so "our record is gone" keeps its stronger
        # reason; only an intact record can fail the read gate.
        if read_ids is not None and evidence_id not in read_ids:
            return ARTIFACT_NOT_READ, evidence_id
    return RECORD_OK, ""


def _refutation_outcome(
    item: Mapping[str, Any],
    cited: Sequence[str],
    index: Mapping[str, Mapping[str, str]],
    reader: Callable[[str], bytes | None],
    read_ids: set[str] | None,
) -> tuple[str, str]:
    counterexample = str(
        item.get("counterexample") or item.get("counter_example") or ""
    ).strip()
    if not counterexample_is_reproducible(counterexample):
        # A malformed refutation still has to prove its cited record exists;
        # a broken record is the stronger, more actionable failure.
        if cited:
            record_outcome, failing = _citation_outcome(cited, index, reader, read_ids)
            if record_outcome in _UNTRUSTED:
                return record_outcome, failing
        return COUNTEREXAMPLE_UNSTATED, "<no counterexample>"
    return _citation_outcome(cited, index, reader, read_ids)


def verify_judgements(
    judgements: Iterable[Mapping[str, Any]],
    index: Mapping[str, Mapping[str, str]],
    *,
    read_bytes: Callable[[str], bytes | None] | None = None,
    read_evidence_ids: Iterable[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Verify every *accepted* judgement against its recorded artifact.

    Returns the (possibly downgraded) judgements and a report a caller can log:
    counts per outcome plus the affected evidence ids.

    ``read_evidence_ids`` turns on the F10 read gate.  Pass the evidence ids the
    judge actually opened in this task; a citation outside that set is downgraded
    with ``artifact_not_read``.  ``None`` disables the gate (older callers).
    """

    reader = read_bytes or (lambda _uri: None)
    read_ids = None if read_evidence_ids is None else {str(item) for item in read_evidence_ids}
    verified: list[dict[str, Any]] = []
    report: dict[str, Any] = {
        "checked": 0,
        "refuted_checked": 0,
        RECORD_OK: 0,
        RECORD_MISSING: 0,
        RECORD_HASH_MISSING: 0,
        RECORD_INTEGRITY_FAILED: 0,
        ARTIFACT_NOT_READ: 0,
        COUNTEREXAMPLE_UNSTATED: 0,
        "downgraded": [],
        "unread": [],
    }
    for row in judgements or ():
        item = dict(row) if isinstance(row, Mapping) else {}
        status = str(item.get("status") or item.get("decision") or "").strip().lower()
        cited = _judgement_evidence_ids(item)
        if status in _ACCEPTED_STATUSES or status == "confirmed":
            report["checked"] += 1
            outcome, failing = _citation_outcome(cited, index, reader, read_ids)
        elif status in _REFUTED_STATUSES:
            # A refutation says the class is *not* there, so its counterexample is the whole
            # evidence.  Until now only acceptances were replayed: a row that wrote a real
            # vulnerability off rested on the model's word alone.
            report["refuted_checked"] += 1
            outcome, failing = _refutation_outcome(
                item, cited, index, reader, read_ids
            )
        else:
            verified.append(item)
            continue
        report[outcome] += 1
        # A refutation without its counterexample is not a supported verdict either, so it
        # downgrades the same way an unresolvable citation does.
        if outcome in _UNTRUSTED or outcome in {ARTIFACT_NOT_READ, COUNTEREXAMPLE_UNSTATED}:
            item["status"] = "needs_evidence"
            missing = [str(entry) for entry in (item.get("missing") or []) if str(entry).strip()]
            if outcome not in missing:
                missing.append(outcome)
            item["missing"] = missing
            item["reason"] = (
                (str(item.get("reason") or "").strip() + " ").strip()
                + f"[evidence replay: {outcome} for {failing or '<no id>'}]"
            )[:800]
            report["downgraded"].append(failing or "<no id>")
            if outcome == ARTIFACT_NOT_READ:
                report["unread"].append(failing or "<no id>")
        verified.append(item)
    return verified, report


#: Verdict words a judge uses to *accept* a channel.  ``judgement_ledger``
#: (``judge_node_judgements``) maps exactly these onto ``accepted``.
_VERDICT_ACCEPTED = frozenset({"confirmed", "accepted", "validated", "verified"})
#: Verdict words that assert the class is absent.  The ledger refuses to read either
#: as a refutation without a counterexample, so the replay names that gap too.
_VERDICT_REFUTED = frozenset({"refuted", "rejected", "false_positive"})


def verify_verdicts(
    verdicts: Iterable[Mapping[str, Any]],
    index: Mapping[str, Mapping[str, str]],
    *,
    read_bytes: Callable[[str], bytes | None] | None = None,
    read_evidence_ids: Iterable[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Replay the judge's *verdict dialect* exactly like ``verify_judgements``.

    Why this exists: the judge states its acceptance in one of two dialects -- the
    ``evidence_judgements`` rows, or the ``channel_verdicts`` rows its own node contract
    asks for ("per-channel verdict journal: confirmed/refuted/unresolved").  The ledger
    reads both (``judge_node_judgements`` maps the second onto the same ``accepted``),
    but only the first was ever replayed.  A verdict citing an evidence id the platform
    never recorded therefore published a confirmed finding with no record check and no
    read gate -- the single shape "no false confirmation" exists to stop.  Measured
    2026-09-19 on a synthetic but contract-shaped turn: replay checked 0 rows, and the
    ledger published the claim citing ``ev_tool_never_recorded_0001``.

    A verdict that cannot stand is rewritten to ``unresolved`` with the platform's own
    reason attached.  That word is what the ledger already reads as ``inconclusive``, so
    the claim stays published as a *candidate* with a named gap: the class is neither
    confirmed nor declared false.
    """

    reader = read_bytes or (lambda _uri: None)
    read_ids = None if read_evidence_ids is None else {str(item) for item in read_evidence_ids}
    verified: list[dict[str, Any]] = []
    report: dict[str, Any] = {
        "checked": 0,
        "refuted_checked": 0,
        RECORD_OK: 0,
        RECORD_MISSING: 0,
        RECORD_HASH_MISSING: 0,
        RECORD_INTEGRITY_FAILED: 0,
        ARTIFACT_NOT_READ: 0,
        COUNTEREXAMPLE_UNSTATED: 0,
        "downgraded": [],
        "unread": [],
    }
    for row in verdicts or ():
        item = dict(row) if isinstance(row, Mapping) else {}
        verdict = str(item.get("verdict") or item.get("status") or "").strip().lower()
        cited = _judgement_evidence_ids(item)
        if verdict in _VERDICT_ACCEPTED:
            report["checked"] += 1
            outcome, failing = _citation_outcome(cited, index, reader, read_ids)
        elif verdict in _VERDICT_REFUTED:
            report["refuted_checked"] += 1
            outcome, failing = _refutation_outcome(
                item, cited, index, reader, read_ids
            )
        else:
            verified.append(item)
            continue
        report[outcome] += 1
        if outcome in _UNTRUSTED or outcome in {ARTIFACT_NOT_READ, COUNTEREXAMPLE_UNSTATED}:
            item["verdict"] = "unresolved"
            if "status" in item:
                item["status"] = "unresolved"
            reason = str(item.get("note") or item.get("reason") or "").strip()
            item["note"] = (
                (reason + " " if reason else "")
                + f"[evidence replay: {outcome} for {failing or '<no id>'}]"
            )[:800]
            report["downgraded"].append(failing or "<no id>")
            if outcome == ARTIFACT_NOT_READ:
                report["unread"].append(failing or "<no id>")
        verified.append(item)
    return verified, report


def merge_replay_reports(*reports: Mapping[str, Any] | None) -> dict[str, Any]:
    """One replay reading for both dialects, so a downgrade never hides behind a zero.

    Two dialects are gated (judgements and verdicts); the operator-facing reading lives
    in one place (``metadata.evidence_replay``).  Summing the counters here is what
    keeps "checked=0" from being printed while a verdict was in fact downgraded.
    """

    merged: dict[str, Any] = {
        "checked": 0,
        "refuted_checked": 0,
        RECORD_OK: 0,
        RECORD_MISSING: 0,
        RECORD_HASH_MISSING: 0,
        RECORD_INTEGRITY_FAILED: 0,
        ARTIFACT_NOT_READ: 0,
        COUNTEREXAMPLE_UNSTATED: 0,
        "downgraded": [],
        "unread": [],
    }
    for report in reports:
        if not isinstance(report, Mapping):
            continue
        for key, value in report.items():
            if isinstance(value, int) and not isinstance(value, bool):
                merged[key] = int(merged.get(key) or 0) + value
            elif isinstance(value, (list, tuple)):
                merged[key] = [*merged.get(key, []), *value]
    return merged
