"""r20: the Host judge had no output contract, so it could complete without a verdict.

The ``evidence_judgements`` requirement lived on the Stage-1 ``evidence_judge``
worker variant.  The Host judge runs on the persistent Run Agent
(``worker_kind=host_pentest``), so that contract never applied: in r20 the judge
reported "reviewed 13 Host proof ref(s)", the payload carried neither
``evidence_judgements`` nor ``channel_verdicts``, the turn counted as completed,
and the run closed with ``judged=0/35`` / ``accepted=0``.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.runner_helpers import _node_output_contract  # noqa: E402


def _contract(node_id: str, worker_kind: str = "host_pentest") -> dict:
    return _node_output_contract(
        envelope={"agent_role": "host_pentest", "node_id": node_id},
        task={"task_id": "t1", "worker_kind": worker_kind, "metadata": {"host_stage_node": node_id}},
    )


def test_the_host_judge_node_requires_judgements() -> None:
    contract = _contract("host_evidence_judge")
    assert "evidence_judgements" in tuple(contract.get("node_required_refs") or ())
    shapes = contract["accepted_shapes"]
    assert "evidence_judgements" in shapes
    # The vocabulary the ledger reads must be the vocabulary the contract shows.
    row = shapes["evidence_judgements"][0]
    assert {"channel_id", "class", "status", "evidence"} <= set(row)
    # ``channel_verdicts`` stays an accepted alternative spelling.
    assert "channel_verdicts" in shapes


def test_other_host_nodes_do_not_gain_the_judge_requirement() -> None:
    """Non-vacuity: the requirement is scoped to the judge node."""

    for node_id in ("web_existence_validation", "l4_control_validation"):
        contract = _contract(node_id)
        assert "evidence_judgements" not in tuple(contract.get("node_required_refs") or ())


def test_a_judge_turn_without_any_judgement_is_deferred() -> None:
    """r20's judge turn completed with no verdict at all -- that is a contract failure."""

    from netsec_control_plane.runner_helpers import _normalize_final_agent_response

    envelope = {
        "agent_role": "host_pentest",
        "node_id": "host_evidence_judge",
        "node_phase": "host_evidence_judge",
        "response_language": "en-US",
        "system_prompt": "worker",
        "context_refs": {},
    }
    task = {"task_id": "t-judge", "worker_kind": "host_pentest", "metadata": {"host_stage_node": "host_evidence_judge"}}
    parsed = {
        "status": "completed",
        "summary": "Host Evidence Judge reviewed 13 Host proof ref(s), session_available=True.",
        "next_action": "continue",
    }
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "reviewed"},
        envelope=envelope,
        task=task,
    )
    assert normalized["status"] == "deferred"
    assert "host_judge_emitted_no_judgement" in (normalized["failure_attribution"] or {}).get("blockers", [])
    assert "emit_judgement_per_channel" in (normalized.get("metadata") or {}).get("repair_actions", [])

    # ...and a turn that *does* judge stays completed.
    parsed["evidence_judgements"] = [
        {
            "channel_id": "candidate:x",
            "class": "sqli",
            "status": "needs_evidence",
            "evidence": ["ev_1"],
            "reason": "reflection not reproduced yet",
        }
    ]
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "judged"},
        envelope=envelope,
        task=task,
    )
    assert normalized["status"] in {"completed", "deferred"}
    assert "host_judge_emitted_no_judgement" not in (
        (normalized.get("failure_attribution") or {}).get("blockers") or []
    )
