"""F3: an accepted judgement must survive replay against its recorded artifact.

Record integrity only: the artifact must exist and still hash to the recorded
value.  A mismatch downgrades the judgement to needs_evidence with a structured
reason -- our record is untrusted, the finding is not declared false.  Target-side
re-reproduction is a separate probe and is never treated as a refutation.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.evidence_replay import (  # noqa: E402
    ARTIFACT_NOT_READ,
    RECORD_HASH_MISSING,
    RECORD_INTEGRITY_FAILED,
    RECORD_MISSING,
    RECORD_OK,
    artifact_index_from_envelopes,
    artifact_index_from_records,
    evidence_ids_read,
    evidence_records_from_envelope,
    read_uris_from_tool_records,
    verify_judgements,
)


BODY = b"HTTP/1.1 200 OK\nuid=33(www-data)\n"
DIGEST = "sha256:" + hashlib.sha256(BODY).hexdigest()


def _envelope(evidence_id: str, uri: str, digest: str) -> dict:
    return {
        "envelope_id": "toolenv_1",
        "evidence_refs": [
            {"evidence_id": evidence_id, "artifact_uri": uri, "artifact_hash": digest}
        ],
    }


def _accepted(evidence_id: str) -> dict:
    return {
        "evidence_id": evidence_id,
        "status": "accepted",
        "reason": "read back from the parameter",
    }


def _envelope_named(envelope_id: str, evidence_id: str, uri: str, digest: str) -> dict:
    return {
        "envelope_id": envelope_id,
        "evidence_refs": [
            {"evidence_id": evidence_id, "artifact_uri": uri, "artifact_hash": digest}
        ],
    }


def test_an_intact_record_keeps_the_judgement() -> None:
    index = artifact_index_from_envelopes([_envelope("ev_tool_1", "a.txt", DIGEST)])
    rows, report = verify_judgements([_accepted("ev_tool_1")], index, read_bytes=lambda _u: BODY)
    assert rows[0]["status"] == "accepted"
    assert report[RECORD_OK] == 1 and report["downgraded"] == []


def test_a_comma_separated_evidence_ref_replays_every_cited_record() -> None:
    index = artifact_index_from_envelopes(
        [
            _envelope_named("env-1", "ev_tool_1", "a.txt", DIGEST),
            _envelope_named("env-2", "ev_tool_2", "b.txt", DIGEST),
        ]
    )
    row = {
        "status": "accepted",
        "evidence_ref": "ev_tool_1,ev_tool_2",
        "reason": "two target-bound observations support the same finding",
    }

    rows, report = verify_judgements(
        [row],
        index,
        read_bytes=lambda _uri: BODY,
        read_evidence_ids={"ev_tool_1", "ev_tool_2"},
    )

    assert rows[0]["status"] == "accepted", rows[0]
    assert report[RECORD_OK] == 1
    assert report["downgraded"] == []


def test_a_changed_artifact_downgrades_the_record_not_the_finding() -> None:
    index = artifact_index_from_envelopes([_envelope("ev_tool_1", "a.txt", DIGEST)])
    rows, report = verify_judgements(
        [_accepted("ev_tool_1")], index, read_bytes=lambda _u: BODY + b"tampered"
    )
    assert rows[0]["status"] == "needs_evidence"
    assert RECORD_INTEGRITY_FAILED in rows[0]["missing"]
    assert "evidence replay" in rows[0]["reason"]
    assert report[RECORD_INTEGRITY_FAILED] == 1
    assert report["downgraded"] == ["ev_tool_1"]


def test_a_missing_or_hashless_record_downgrades_too() -> None:
    # No artifact for the evidence id at all.
    rows, report = verify_judgements([_accepted("ev_tool_x")], {}, read_bytes=lambda _u: BODY)
    assert rows[0]["status"] == "needs_evidence" and RECORD_MISSING in rows[0]["missing"]
    assert report[RECORD_MISSING] == 1

    # An artifact without a recorded hash cannot be verified either.
    index = artifact_index_from_envelopes([_envelope("ev_tool_2", "b.txt", "")])
    rows, report = verify_judgements([_accepted("ev_tool_2")], index, read_bytes=lambda _u: BODY)
    assert rows[0]["status"] == "needs_evidence" and RECORD_HASH_MISSING in rows[0]["missing"]


def test_a_wrapped_platform_ref_resolves_to_its_evidence_id() -> None:
    index = artifact_index_from_envelopes([_envelope("ev_tool_1", "a.txt", DIGEST)])
    wrapped = {
        "evidence_ref": "web_access:ev_tool_1:curl_http_probe:200",
        "status": "accepted",
    }
    rows, report = verify_judgements([wrapped], index, read_bytes=lambda _u: BODY)
    assert rows[0]["status"] == "accepted", rows[0]
    assert report[RECORD_OK] == 1


def test_an_ev_prefixed_evidence_id_resolves_to_the_record_it_names() -> None:
    """The prompt's ``ev:<id>`` shorthand must not turn ``ev_tool_x`` into a
    different evidence id."""

    index = artifact_index_from_envelopes([_envelope("ev_tool_1", "a.txt", DIGEST)])
    prefixed = {
        "evidence_ref": "ev:ev_tool_1",
        "status": "accepted",
    }
    rows, report = verify_judgements([prefixed], index, read_bytes=lambda _u: BODY)
    assert rows[0]["status"] == "accepted", rows[0]
    assert report[RECORD_OK] == 1


def test_non_accepted_rows_are_left_alone() -> None:
    rows, report = verify_judgements(
        [{"evidence_id": "ev_tool_1", "status": "inconclusive"}], {}, read_bytes=lambda _u: BODY
    )
    assert rows[0]["status"] == "inconclusive"
    assert report["checked"] == 0


# --- F10: the judge must have opened what it cites -------------------------


def test_a_cited_evidence_that_was_never_read_is_downgraded() -> None:
    index = artifact_index_from_envelopes([_envelope("ev_tool_1", "a.txt", DIGEST)])
    rows, report = verify_judgements(
        [_accepted("ev_tool_1")],
        index,
        read_bytes=lambda _u: BODY,
        read_evidence_ids=set(),
    )
    assert rows[0]["status"] == "needs_evidence"
    assert ARTIFACT_NOT_READ in rows[0]["missing"]
    assert "artifact_not_read" in rows[0]["reason"]
    assert report[ARTIFACT_NOT_READ] == 1 and report[RECORD_OK] == 0


def test_a_cited_evidence_that_was_read_keeps_its_verdict() -> None:
    index = artifact_index_from_envelopes([_envelope("ev_tool_1", "a.txt", DIGEST)])
    rows, report = verify_judgements(
        [_accepted("ev_tool_1")],
        index,
        read_bytes=lambda _u: BODY,
        read_evidence_ids={"ev_tool_1"},
    )
    assert rows[0]["status"] == "accepted"
    assert report[RECORD_OK] == 1 and report[ARTIFACT_NOT_READ] == 0


def test_without_read_tracking_the_verdict_is_unchanged() -> None:
    """Callers that do not track reads (older paths) must not lose judgements."""

    index = artifact_index_from_envelopes([_envelope("ev_tool_1", "a.txt", DIGEST)])
    rows, _report = verify_judgements([_accepted("ev_tool_1")], index, read_bytes=lambda _u: BODY)
    assert rows[0]["status"] == "accepted"


def test_an_unread_record_that_is_also_missing_stays_a_record_failure() -> None:
    """Record integrity is judged first: an unread cite of a missing record keeps
    the stronger reason (our record is gone), it does not become 'not read'."""

    rows, report = verify_judgements(
        [_accepted("ev_tool_zzz")],
        {},
        read_bytes=lambda _u: BODY,
        read_evidence_ids=set(),
    )
    assert RECORD_MISSING in rows[0]["missing"]
    assert ARTIFACT_NOT_READ not in rows[0]["missing"]
    assert report[ARTIFACT_NOT_READ] == 0


def test_reads_are_mapped_from_uris_back_to_evidence_ids() -> None:
    envelopes = [_envelope_named("env-9", "ev_tool_9", "artifacts/body-9.txt", DIGEST)]
    index = artifact_index_from_envelopes(envelopes)

    by_envelope = evidence_ids_read(
        read_uris=("netsec://tool-result-envelope/env-9",),
        index=index,
        envelopes=envelopes,
    )
    by_bare_envelope = evidence_ids_read(read_uris=("env-9",), index=index, envelopes=envelopes)
    by_artifact = evidence_ids_read(
        read_uris=("artifacts/body-9.txt",), index=index, envelopes=envelopes
    )
    by_evidence = evidence_ids_read(read_uris=("ev_tool_9",), index=index, envelopes=envelopes)
    assert by_envelope == by_bare_envelope == by_artifact == by_evidence == {"ev_tool_9"}


def test_the_read_hint_spellings_the_runtime_answers_also_count_as_reads() -> None:
    """``resource_reader`` tells the model to use ``netsec://evidence/<id>`` and
    ``netsec://artifacts/<relative-path>`` for an exact object.

    Both spellings are accepted by the runtime, so both must credit the read.
    Before this, a model that followed the platform's own hint read the artifact
    and was still downgraded with ``artifact_not_read`` -- the gate and the
    vocabulary it is measured against disagreed, and the run could publish no
    acceptance however honestly it worked.
    """

    envelopes = [_envelope_named("env-9", "ev_tool_9", "artifacts/body-9.txt", DIGEST)]
    index = artifact_index_from_envelopes(envelopes)

    by_evidence_scheme = evidence_ids_read(
        read_uris=("netsec://evidence/ev_tool_9",), index=index, envelopes=envelopes
    )
    by_artifact_scheme = evidence_ids_read(
        read_uris=("netsec://artifacts/artifacts/body-9.txt",), index=index, envelopes=envelopes
    )
    assert by_evidence_scheme == {"ev_tool_9"}
    assert by_artifact_scheme == {"ev_tool_9"}


def test_a_read_in_the_advertised_spelling_keeps_an_acceptance() -> None:
    """End to end: the read gate and the accepted judgement now agree."""

    envelopes = [_envelope_named("env-9", "ev_tool_9", "artifacts/body-9.txt", DIGEST)]
    index = artifact_index_from_envelopes(envelopes)
    read_ids = evidence_ids_read(
        read_uris=("netsec://evidence/ev_tool_9",), index=index, envelopes=envelopes
    )

    rows, report = verify_judgements(
        [_accepted("ev_tool_9")],
        index,
        read_bytes=lambda uri: BODY if uri == "artifacts/body-9.txt" else None,
        read_evidence_ids=read_ids,
    )
    assert rows[0]["status"] == "accepted", rows[0]
    assert report[RECORD_OK] == 1 and report[ARTIFACT_NOT_READ] == 0


def test_only_successful_reads_count() -> None:
    # A repeat-limited or budget-limited read surfaces as a *failed* call record
    # (the runtime never showed the model any bytes), so it must not count.
    records = [
        {
            "tool_id": "resource_read",
            "status": "failed",
            "command": ("tool-runtime", "resource_read", "artifacts/a.txt"),
        },
        {
            "tool_id": "resource_read",
            "status": "failed",
            "request_arguments": {"uri": "netsec://tool-result-envelope/env-9"},
        },
        {
            "tool_id": "resource_read",
            "status": "success",
            "command": ("tool-runtime", "resource_read", "artifacts/a.txt"),
        },
        {"tool_id": "curl_http_probe", "status": "success", "command": ("curl_http_probe", "-sS")},
    ]
    assert read_uris_from_tool_records(records) == ("artifacts/a.txt",)


def test_a_read_uri_repeated_in_one_task_is_only_counted_once() -> None:
    records = [
        {"tool_id": "resource_read", "status": "success", "command": ("tool-runtime", "resource_read", "a.txt")},
        {"tool_id": "resource_read", "status": "success", "command": ("tool-runtime", "resource_read", "a.txt")},
    ]
    assert read_uris_from_tool_records(records) == ("a.txt",)


# --- the judge task never ran the probe: the platform's records seed the index --


def test_platform_evidence_records_seed_the_index() -> None:
    """F2/F3 coupling: the control plane hands the judge ``input_evidence_records``.

    The judge task did not run the probes itself, so without seeding those records
    the replay would call every citation "record_missing" and re-create the
    0-confirmation stall it was written to prevent.
    """

    index = artifact_index_from_records(
        [{"evidence_id": "ev_tool_1", "artifact_uri": "a.txt", "content_hash": DIGEST}]
    )
    rows, report = verify_judgements(
        [_accepted("ev_tool_1")],
        index,
        read_bytes=lambda _u: BODY,
        read_evidence_ids={"ev_tool_1"},
    )
    assert rows[0]["status"] == "accepted"
    assert report[RECORD_OK] == 1


def test_records_without_an_artifact_stay_unresolved() -> None:
    index = artifact_index_from_records([{"evidence_id": "ev_tool_9", "status": "unresolved"}])
    assert index["ev_tool_9"]["artifact_uri"] == ""
    rows, report = verify_judgements(
        [_accepted("ev_tool_9")], index, read_bytes=lambda _u: BODY, read_evidence_ids={"ev_tool_9"}
    )
    assert RECORD_MISSING in rows[0]["missing"] and report[RECORD_OK] == 0


def test_evidence_records_are_read_from_the_execution_envelope() -> None:
    envelope = {
        "context_refs": {
            "extra_context": {
                "input_evidence_records": [
                    {"evidence_id": "ev_tool_1", "artifact_uri": "a.txt", "content_hash": DIGEST}
                ]
            }
        }
    }
    index = artifact_index_from_records(evidence_records_from_envelope(envelope))
    assert index["ev_tool_1"] == {"artifact_uri": "a.txt", "artifact_hash": DIGEST}


def test_evidence_records_also_come_from_task_metadata() -> None:
    envelope = {"context_refs": {"extra_context": {}}}
    index = artifact_index_from_records(
        evidence_records_from_envelope(
            envelope,
            task_metadata={
                "input_evidence_records": [
                    {"evidence_id": "ev_tool_2", "artifact_uri": "b.txt", "artifact_hash": DIGEST}
                ]
            },
        )
    )
    assert index["ev_tool_2"] == {"artifact_uri": "b.txt", "artifact_hash": DIGEST}
