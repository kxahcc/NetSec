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


def test_the_judge_is_told_to_open_what_it_cites() -> None:
    """F10: the read gate must be visible before the judge writes a verdict.

    The platform downgrades a judgement that cites evidence the task never opened,
    so the contract has to say so -- otherwise the rule is a trap rather than a
    requirement.
    """

    def _flatten(value: object) -> str:
        if isinstance(value, dict):
            return " ".join(_flatten(item) for item in value.values())
        if isinstance(value, (list, tuple)):
            return " ".join(_flatten(item) for item in value)
        return str(value)

    text = _flatten(_contract("host_evidence_judge"))
    assert "resource_read" in text
    assert "never opened" in text and "needs_evidence" in text
    assert "opened in this task" in text


def test_the_read_rule_is_not_shown_to_nodes_that_do_not_judge() -> None:
    import json

    assert "never opened" not in json.dumps(_contract("web_existence_validation"), default=str)


def test_applicability_is_asked_of_the_category_deciders_only() -> None:
    """r20: the ask hit every host node and failed 60 contract retries without producing a record.

    Applicability is the category decider's deliverable; a proof-loop turn that
    is asked for the same records cannot answer them, so it just defers until
    the retry budget is gone.  The enforcement now fires for the deciders
    (Stage-1 web_surface / safe_validation / attack_correlator, and the host's
    web_attack_channel_review), while every other turn keeps the guidance as
    context and is not deferred for it.
    """

    from netsec_control_plane.runner_helpers import _normalize_final_agent_response

    guidance = {
        "request": "judge every unit",
        "unreviewed_units": [{"endpoint": "http://h/a", "method": "GET", "location": "query", "name": "id"}],
    }

    def _run(worker_kind: str, node_id: str) -> dict:
        envelope = {
            "agent_role": worker_kind,
            "node_id": node_id,
            "response_language": "en-US",
            "system_prompt": "worker",
            "context_refs": {},
        }
        task = {
            "task_id": "t-app",
            "worker_kind": worker_kind,
            "metadata": {"stage_guidance": {"workbench": {"coverage_gaps": guidance}}},
        }
        return _normalize_final_agent_response(
            {
                "status": "completed",
                "summary": "no applicability records this turn",
                "next_action": "continue",
            },
            message={"role": "assistant", "content": "done"},
            envelope=envelope,
            task=task,
        )

    decider = _run("web_surface", "web_surface_assessment")
    blockers = (decider.get("failure_attribution") or {}).get("blockers") or []
    assert decider["status"] == "deferred" and "applicability_records_missing" in blockers

    proof_loop = _run("host_pentest", "l4_control_validation")
    blockers = (proof_loop.get("failure_attribution") or {}).get("blockers") or []
    assert "applicability_records_missing" not in blockers
    # It still defers for its *own* contract (the L4 proof refs it owes), which
    # is the point: the applicability ask must not be what blocks it.
    assert "l4_control_refs_missing" in blockers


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
