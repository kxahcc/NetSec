"""A judge's *verdict* must be replayed exactly like a judge's *judgement row*.

Why this file exists: the judge states its acceptance in one of two dialects -- the
``evidence_judgements`` rows, or the ``channel_verdicts`` journal its own node contract
asks for ("per-channel verdict journal: confirmed/refuted/unresolved").  The ledger maps
both onto the same ``accepted`` verdict, but the replay gate was wired to the judgement
rows only.  A verdict citing an evidence id the platform never recorded therefore
published a **confirmed finding** while the operator-facing reading said ``checked: 0``.

That is the one shape "no false confirmation" exists to stop, and it is a citation
question, not a class or target question: the tests below keep the class, the target and
the declared shape identical and vary only whether the cited artifact exists.
"""

from __future__ import annotations

import hashlib
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.evidence_replay import (  # noqa: E402
    ARTIFACT_NOT_READ,
    RECORD_MISSING,
    RECORD_OK,
    artifact_index_from_envelopes,
    merge_replay_reports,
    verify_judgements,
    verify_verdicts,
)
from netsec_control_plane.agent_worker_runner import _gate_judge_acceptances  # noqa: E402
from netsec_control_plane.judgement_ledger import ledger_from_events, summarize  # noqa: E402

ENG = "eng_verdict_replay"
CLAIM = "l3c_sqli_id_param"
CLASS = "sqli"
TARGET = "http://lab/vulnerabilities/sqli/?id=1&Submit=Submit"
EVIDENCE = "ev_tool_4f1c9a2b7d3e5061827465ab"
URI = "artifacts/runs/aw-sqli/curl_http_probe.stdout.txt"
PROOF = (
    b"HTTP/1.1 200 OK\n\nFirst name: admin\nSurname: admin\n\n"
    b"First name: Gordon\nSurname: Brown\n"
)
DIGEST = "sha256:" + hashlib.sha256(PROOF).hexdigest()


def _event(event_type: str, payload: dict) -> dict:
    return {
        "event_id": "evt_" + uuid.uuid4().hex,
        "engagement_id": ENG,
        "event_type": event_type,
        "created_at": "2026-09-19T00:00:00Z",
        "payload": payload,
    }


def _registration() -> dict:
    """The channel as the projection sees it *and* as the claim registry sees it."""

    return _event(
        "agent_runtime.host_stage_tool_loop_progress",
        {
            "task_id": "task-channel-review",
            "attack_channels": [{"finding_id": CLAIM, "url": TARGET, "category": CLASS}],
            "metadata": {
                "host_stage_node": "web_attack_channel_review",
                "agent_work_orders": [
                    {"id": CLAIM, "url": TARGET, "category": CLASS, "family": "query_param"}
                ],
            },
        },
    )


def _judge_turn(verdicts: list[dict]) -> dict:
    """A judge turn written in the ``channel_verdicts`` dialect only."""

    return _event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "task_id": "task-judge",
            "status": "completed",
            "metadata": {"host_stage_node": "host_evidence_judge", "channel_verdicts": verdicts},
        },
    )


def _verdict(*, evidence_ref: str = EVIDENCE) -> dict:
    return {
        "channel": CLAIM,
        "verdict": "confirmed",
        "class": CLASS,
        "evidence_ref": evidence_ref,
        "evidence_shape": "readback",
        "note": "the payload read back rows a plain baseline does not return",
    }


def _intact_index() -> dict:
    return artifact_index_from_envelopes(
        [
            {
                "envelope_id": "toolenv_1",
                "evidence_refs": [
                    {"evidence_id": EVIDENCE, "artifact_uri": URI, "artifact_hash": DIGEST}
                ],
            }
        ]
    )


def _publish(verdicts: list[dict]) -> tuple[int, dict]:
    """Record the gated verdicts and report what the ledger publishes."""

    ledger = ledger_from_events((_registration(), _judge_turn(verdicts)))
    record = ledger.record_for_claim(CLAIM)
    return summarize(ledger)["accepted_finding_claim_count"], {
        "status": getattr(record, "status", None),
        "missing": tuple(getattr(record, "missing", ())),
    }


def test_a_verdict_citing_a_record_the_platform_never_wrote_is_not_published() -> None:
    """The regression: this is what published a confirmed finding before the fix."""

    verdicts, report = verify_verdicts(
        [_verdict(evidence_ref="ev_tool_never_recorded_0001")],
        {},
        read_bytes=lambda _uri: None,
        read_evidence_ids=[],
    )
    assert report["checked"] == 1, report
    assert report[RECORD_MISSING] == 1
    assert report["downgraded"] == ["ev_tool_never_recorded_0001"]
    assert verdicts[0]["verdict"] == "unresolved", verdicts[0]
    assert "evidence replay" in verdicts[0]["note"]

    published, record = _publish(verdicts)
    assert published == 0, record

    # ...and the claim is not declared false either: it stays a candidate with a gap.
    assert record["status"] == "inconclusive", record


def test_an_intact_record_keeps_the_verdict_and_publishes_the_finding() -> None:
    """Non-vacuity: the same turn, with the artifact it cites, still confirms."""

    verdicts, report = verify_verdicts(
        [_verdict()],
        _intact_index(),
        read_bytes=lambda _uri: PROOF,
        read_evidence_ids=[EVIDENCE],
    )
    assert report[RECORD_OK] == 1 and report["downgraded"] == [], report
    assert verdicts[0]["verdict"] == "confirmed", verdicts[0]

    published, record = _publish(verdicts)
    assert published == 1, record


def test_a_citation_the_judge_never_opened_is_downgraded_too() -> None:
    """The read gate applies to the verdict dialect for the same reason it does to rows."""

    verdicts, report = verify_verdicts(
        [_verdict()],
        _intact_index(),
        read_bytes=lambda _uri: PROOF,
        read_evidence_ids=[],
    )
    assert report[ARTIFACT_NOT_READ] == 1, report
    assert report["unread"] == [EVIDENCE]
    assert verdicts[0]["verdict"] == "unresolved"
    assert _publish(verdicts)[0] == 0


def test_the_reading_is_the_sum_of_both_dialects() -> None:
    """A downgraded verdict must not hide behind ``checked: 0`` on the judgement half."""

    judgement_report = verify_judgements([], {}, read_bytes=lambda _uri: None)[1]
    _verdicts, verdict_report = verify_verdicts(
        [_verdict(evidence_ref="ev_tool_never_recorded_0001")],
        {},
        read_bytes=lambda _uri: None,
    )
    merged = merge_replay_reports(judgement_report, verdict_report)

    assert merged["checked"] == 1
    assert merged[RECORD_MISSING] == 1
    assert merged["downgraded"] == ["ev_tool_never_recorded_0001"]


def test_a_verdict_that_is_not_an_acceptance_is_left_alone() -> None:
    """``unresolved`` rows carry no citation to check and must pass through verbatim."""

    row = {"channel": CLAIM, "verdict": "unresolved", "class": CLASS, "note": "needs a session"}
    verdicts, report = verify_verdicts([row], {}, read_bytes=lambda _uri: None)
    assert verdicts == [row]
    assert report["checked"] == 0 and report["downgraded"] == []


def test_the_turn_is_gated_before_it_is_recorded() -> None:
    """The wiring, not just the checker: what lands in the event is the gated verdict."""

    normalized = {
        "evidence_judgements": (),
        "metadata": {"channel_verdicts": [_verdict(evidence_ref="ev_tool_never_recorded_0001")]},
    }
    report = _gate_judge_acceptances(
        normalized,
        evidence_artifacts={},
        read_bytes=lambda _uri: None,
        read_evidence_ids=(),
    )

    landed = normalized["metadata"]["channel_verdicts"]
    assert landed[0]["verdict"] == "unresolved", landed
    assert report["checked"] == 1 and report[RECORD_MISSING] == 1, report
    assert _publish(landed)[0] == 0
