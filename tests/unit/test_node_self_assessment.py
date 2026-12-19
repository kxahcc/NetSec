"""F18/F25: a node states its own closing assessment, and a repair route cites it.

Nodes finished without saying which of their own sub-goals were done and which were
not, so the only thing a repair route could read was a blocker token computed by the
platform.  The model knows its own unfinished business; the assessment is advisory
(the evidence rules still decide), but it is the honest routing input.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    SELF_ASSESSMENT_NODES,
    _node_output_contract,
    _node_self_assessment,
    _normalize_final_agent_response,
)


def _contract(node_id: str, worker_kind: str = "host_pentest") -> dict:
    return _node_output_contract(
        envelope={"agent_role": worker_kind, "node_id": node_id},
        task={"task_id": "t", "worker_kind": worker_kind, "metadata": {"target_phase": node_id}},
    )


def test_the_assessment_is_normalised_and_bounded() -> None:
    row = _node_self_assessment(
        {
            "node_self_assessment": {
                "completed": ["readback", *("x" * 400 for _ in range(20))],
                "not_completed": ["l4 pair"],
                "next_step_suggestion": "try the second input",
                "confidence": 0.6,
            }
        }
    )
    assert row["completed"][0] == "readback"
    assert len(row["completed"]) <= 8
    assert row["not_completed"] == ["l4 pair"]
    assert row["confidence"] == 0.6
    # An out-of-range or unparseable confidence is dropped, not clamped silently --
    # and an assessment that carried *only* that number carries nothing at all.
    assert _node_self_assessment({"self_assessment": {"confidence": 7}}) == {}
    assert _node_self_assessment({"closing_assessment": {"confidence": "n/a"}}) == {}
    kept = _node_self_assessment({"self_assessment": {"completed": ["x"], "confidence": 7}})
    assert kept["confidence"] is None and kept["completed"] == ["x"]


def test_an_empty_assessment_is_absent_not_invented() -> None:
    assert _node_self_assessment({}) == {}
    assert _node_self_assessment({"node_self_assessment": {}}) == {}


def test_the_proof_nodes_are_asked_and_observers_are_not() -> None:
    for node_id in ("l4_control_validation", "host_evidence_judge"):
        assert node_id in SELF_ASSESSMENT_NODES
        assert "node_self_assessment" in _contract(node_id)
    assert "node_self_assessment" not in _contract("l1_service_recheck")


def test_the_contract_says_it_is_not_a_verdict() -> None:
    boundary = str(_contract("l4_control_validation").get("node_self_assessment_boundary") or "")
    assert "not a verdict" in boundary
    assert "completed" in boundary


def _normalized(parsed: dict) -> dict:
    return _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "done"},
        envelope={"agent_role": "host_pentest", "node_id": "l4_control_validation", "response_language": "en-US"},
        task={
            "task_id": "t-self",
            "worker_kind": "host_pentest",
            "metadata": {"target_phase": "l4_control_validation"},
        },
    )


def test_the_assessment_lands_in_the_turn_metadata() -> None:
    normalized = _normalized(
        {
            "status": "completed",
            "summary": "judged",
            "next_action": "continue",
            "node_self_assessment": {
                "completed": ["two channels validated"],
                "not_completed": ["the upload channel"],
                "next_step_suggestion": "fetch the uploaded marker",
                "confidence": 0.4,
            },
        }
    )
    metadata = normalized.get("metadata") or {}
    assert metadata["node_self_assessment"]["not_completed"] == ["the upload channel"]
    # F18: the repair reason cites the model's own statement, not just a token.
    assert metadata["repair_reason"] == "self_assessment:the upload channel"
    assert metadata["repair_suggestion"] == "fetch the uploaded marker"


def test_a_finished_node_without_unfinished_work_sets_no_repair_reason() -> None:
    normalized = _normalized(
        {
            "status": "completed",
            "summary": "judged",
            "next_action": "continue",
            "node_self_assessment": {"completed": ["everything I was asked"], "not_completed": []},
        }
    )
    metadata = normalized.get("metadata") or {}
    assert "repair_reason" not in metadata
    assert metadata["node_self_assessment"]["completed"] == ["everything I was asked"]


def test_a_turn_without_an_assessment_records_nothing() -> None:
    normalized = _normalized({"status": "completed", "summary": "judged", "next_action": "continue"})
    assert "node_self_assessment" not in (normalized.get("metadata") or {})
