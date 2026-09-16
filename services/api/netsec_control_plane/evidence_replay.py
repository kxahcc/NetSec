"""Replay an accepted judgement against the artifact it claims to rest on (F3).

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

The reader is injectable so the rule is testable without touching the disk.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .claim_registry import platform_ref_evidence_id

#: Outcomes, in the order a reader meets them.
RECORD_OK = "record_intact"
RECORD_MISSING = "record_missing"
RECORD_HASH_MISSING = "record_hash_missing"
RECORD_INTEGRITY_FAILED = "record_integrity_failed"
#: Only these three downgrade the judgement.
_UNTRUSTED = (RECORD_MISSING, RECORD_HASH_MISSING, RECORD_INTEGRITY_FAILED)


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


def _judgement_evidence_id(row: Mapping[str, Any]) -> str:
    for key in ("evidence_id", "evidence_ref", "ref", "evidence"):
        value = str(row.get(key) or "").strip()
        if not value:
            continue
        wrapped = platform_ref_evidence_id(value)
        return wrapped or value
    return ""


def _sha256_bytes(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def verify_judgements(
    judgements: Iterable[Mapping[str, Any]],
    index: Mapping[str, Mapping[str, str]],
    *,
    read_bytes: Callable[[str], bytes | None] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Verify every *accepted* judgement against its recorded artifact.

    Returns the (possibly downgraded) judgements and a report a caller can log:
    counts per outcome plus the affected evidence ids.
    """

    reader = read_bytes or (lambda _uri: None)
    verified: list[dict[str, Any]] = []
    report: dict[str, Any] = {
        "checked": 0,
        RECORD_OK: 0,
        RECORD_MISSING: 0,
        RECORD_HASH_MISSING: 0,
        RECORD_INTEGRITY_FAILED: 0,
        "downgraded": [],
    }
    for row in judgements or ():
        item = dict(row) if isinstance(row, Mapping) else {}
        status = str(item.get("status") or item.get("decision") or "").strip().lower()
        if status not in {"accepted", "supported", "valid", "completed", "verified", "proven"}:
            verified.append(item)
            continue
        report["checked"] += 1
        evidence_id = _judgement_evidence_id(item)
        located = index.get(evidence_id) if evidence_id else None
        outcome = RECORD_OK
        if not evidence_id or not located:
            outcome = RECORD_MISSING
        elif not str(located.get("artifact_uri") or "").strip():
            outcome = RECORD_MISSING
        elif not str(located.get("artifact_hash") or "").strip():
            outcome = RECORD_HASH_MISSING
        else:
            payload = reader(str(located["artifact_uri"]))
            if payload is None:
                outcome = RECORD_MISSING
            elif _sha256_bytes(payload) != str(located["artifact_hash"]):
                outcome = RECORD_INTEGRITY_FAILED
        report[outcome] += 1
        if outcome in _UNTRUSTED:
            item["status"] = "needs_evidence"
            missing = [str(entry) for entry in (item.get("missing") or []) if str(entry).strip()]
            if outcome not in missing:
                missing.append(outcome)
            item["missing"] = missing
            item["reason"] = (
                (str(item.get("reason") or "").strip() + " ").strip()
                + f"[evidence replay: {outcome} for {evidence_id or '<no id>'}]"
            )[:800]
            report["downgraded"].append(evidence_id or "<no id>")
        verified.append(item)
    return verified, report
