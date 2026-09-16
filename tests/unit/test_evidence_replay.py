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
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.evidence_replay import (  # noqa: E402
    RECORD_HASH_MISSING,
    RECORD_INTEGRITY_FAILED,
    RECORD_MISSING,
    RECORD_OK,
    artifact_index_from_envelopes,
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


def test_an_intact_record_keeps_the_judgement() -> None:
    index = artifact_index_from_envelopes([_envelope("ev_tool_1", "a.txt", DIGEST)])
    rows, report = verify_judgements([_accepted("ev_tool_1")], index, read_bytes=lambda _u: BODY)
    assert rows[0]["status"] == "accepted"
    assert report[RECORD_OK] == 1 and report["downgraded"] == []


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


def test_non_accepted_rows_are_left_alone() -> None:
    rows, report = verify_judgements(
        [{"evidence_id": "ev_tool_1", "status": "inconclusive"}], {}, read_bytes=lambda _u: BODY
    )
    assert rows[0]["status"] == "inconclusive"
    assert report["checked"] == 0
