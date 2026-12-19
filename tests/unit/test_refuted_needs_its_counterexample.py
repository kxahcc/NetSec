"""A refutation is replayed like an acceptance (ledger C.63b, second half).

The replay used to guard only acceptances.  A row that says "this class is not here" is a
claim about what did *not* happen, and its counterexample is the whole evidence -- so a
refutation that names no counterexample, or cites an artifact the platform cannot resolve,
was resting on the model's word alone.  That direction matters: writing a real vulnerability
off is a false negative, and it is the one the platform could not see.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane.evidence_replay import verify_judgements  # noqa: E402

BODY = b"anonymous GET /vulnerabilities/sqli/?id=1 -> 302 login.php\n"
EVIDENCE_ID = "ev_tool_refute_1"
INDEX = {
    EVIDENCE_ID: {
        "artifact_uri": "artifacts/runs/aw/evidence/0001.kali_bash_exec.stdout.txt",
        "artifact_hash": "sha256:" + hashlib.sha256(BODY).hexdigest(),
    }
}


def _reader(uri: str) -> bytes | None:
    return BODY if uri.endswith("kali_bash_exec.stdout.txt") else None


def _row(**overrides: object) -> dict:
    row = {
        "channel_id": "candidate:dvwa-sqli-module",
        "class": "sqli",
        "status": "refuted",
        "evidence": [EVIDENCE_ID],
        "reason": "the module answered 302 to /login.php, so the handler never ran",
    }
    row.update(overrides)
    return row


def test_a_refutation_without_a_counterexample_is_downgraded() -> None:
    verified, report = verify_judgements([_row()], INDEX, read_bytes=_reader, read_evidence_ids=None)

    assert report["refuted_checked"] == 1
    assert report["counterexample"] == 1, report
    assert verified[0]["status"] == "needs_evidence"
    assert "counterexample" in verified[0]["missing"]
    assert "counterexample" in verified[0]["reason"]


def test_absence_language_does_not_count_as_a_counterexample() -> None:
    verified, report = verify_judgements(
        [
            _row(
                counterexample=(
                    "no differential was captured; the attempt failed before "
                    "a controlled baseline could be recorded"
                )
            )
        ],
        INDEX,
        read_bytes=_reader,
        read_evidence_ids=None,
    )

    assert report["counterexample"] == 1
    assert verified[0]["status"] == "needs_evidence"


def test_a_refutation_with_its_counterexample_stays_refuted() -> None:
    verified, report = verify_judgements(
        [
            _row(
                counterexample=(
                    "if the id parameter were injectable, ?id=1' would return a SQL error or a "
                    "different row count; both requests returned the login redirect"
                )
            )
        ],
        INDEX,
        read_bytes=_reader,
        read_evidence_ids=None,
    )

    assert report["refuted_checked"] == 1
    assert report["record_intact"] == 1, report
    assert report["downgraded"] == []
    assert verified[0]["status"] == "refuted"


def test_a_refutation_citing_an_unresolvable_record_is_downgraded() -> None:
    verified, report = verify_judgements(
        [_row(evidence=["ev_tool_not_recorded"], counterexample="nothing appeared")],
        INDEX,
        read_bytes=_reader,
        read_evidence_ids=None,
    )

    assert report["record_missing"] == 1, report
    assert verified[0]["status"] == "needs_evidence"
    assert "record_missing" in verified[0]["missing"]
