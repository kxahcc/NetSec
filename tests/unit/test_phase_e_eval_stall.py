from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.agent_framework_bridge import _eval_retry_spec_for_node  # noqa: E402
from netsec_control_plane.agent_worker_runner import (  # noqa: E402
    _normalize_final_agent_response,
    _replan_directive_message,
    _tool_batch_made_progress,
)
from netsec_v2_contracts import AgentEvent  # noqa: E402


def test_g24_tool_batch_progress_signal() -> None:
    assert _tool_batch_made_progress([{"status": "completed"}], []) is True
    assert _tool_batch_made_progress(
        [{"status": "completed"}],
        [{"status": "success", "evidence_refs": []}],
    ) is True
    assert _tool_batch_made_progress(
        [{"status": "completed"}],
        [{"status": "blocked", "evidence_refs": []}],
    ) is False
    assert _tool_batch_made_progress([{"status": "failed"}], [{"evidence_refs": [{"evidence_id": "e1"}]}]) is True
    assert _tool_batch_made_progress([{"status": "failed"}], [{"evidence_refs": []}]) is False
    assert _tool_batch_made_progress([], []) is False


def test_g46_replan_directive_message() -> None:
    message = _replan_directive_message({}, "Two tool turns failed without evidence.")
    assert message["role"] == "user"
    assert "Re-plan required" in str(message["content"])
    assert "Two tool turns failed" in str(message["content"])


def _eval_envelope(worker_kind: str) -> dict[str, object]:
    return {
        "agent_role": "web_asset_intelligence",
        "node_id": "verify",
        "node_phase": "evidence_judge",
        "response_language": "en-US",
        "system_prompt": "worker",
        "context_refs": {},
    }


def test_g60_eval_report_is_not_forced_on_contract_owning_workers() -> None:
    # Conclusion workers already own their specific output contract
    # (evidence_judgements for the evidence judge).  Requiring a separate
    # eval_report on top made every such worker defer forever, so it is only
    # preserved when the model returns one; missing eval_report never blocks.
    parsed = {
        "status": "completed",
        "summary": "validation done",
        "next_action": "continue",
        "evidence_judgements": [
            {"evidence_id": "ev:obs-1", "level": "observation", "status": "accepted", "reason": "ok"}
        ],
    }
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "validation done"},
        envelope=_eval_envelope("evidence_judge"),
        task={"worker_kind": "evidence_judge", "metadata": {"input_evidence_refs": ["ev:obs-1"]}},
    )
    assert normalized["status"] == "completed"
    assert "eval_report" not in normalized["metadata"]
    assert "emit_eval_report" not in normalized["repair_actions"]


def test_g60_valid_eval_report_is_preserved() -> None:
    parsed = {
        "status": "completed",
        "summary": "validation done",
        "next_action": "continue",
        "evidence_judgements": [
            {"evidence_id": "ev:obs-1", "level": "observation", "status": "accepted", "reason": "ok"}
        ],
        "eval_report": {
            "verdict": "needs_evidence",
            "threshold_met": False,
            "evidence_refs": ["ev:obs-1"],
            "repair_hint": "bind response body",
            "round": 0,
        },
    }
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "validation done"},
        envelope=_eval_envelope("evidence_judge"),
        task={"worker_kind": "evidence_judge", "metadata": {"input_evidence_refs": ["ev:obs-1"]}},
    )
    assert normalized["status"] == "completed"
    assert normalized["metadata"]["eval_report"]["verdict"] == "needs_evidence"


class _FakeStore:
    def __init__(self, events: tuple[AgentEvent, ...]) -> None:
        self.events = events

    def list_recent_events(self, engagement_id: str, *, limit: int) -> tuple[AgentEvent, ...]:
        return self.events


def test_g62_non_accepted_eval_routes_back_to_same_node() -> None:
    event = AgentEvent(
        event_id="evt-eval-1",
        engagement_id="eng-eval-1",
        event_type="agent_runtime.eval_report_recorded",
        actor="agent_worker",
        payload={
            "task_id": "task-1",
            "node_id": "verify",
            "verdict": "needs_evidence",
            "round": 0,
        },
    )
    call = SimpleNamespace(node_id="verify")
    state = SimpleNamespace(
        engagement_id="eng-eval-1",
        approved_asset_ids=("asset-1",),
        candidate_asset_ids=(),
        host_run_ids=(),
    )
    spec = _eval_retry_spec_for_node(call, state, store=_FakeStore((event,)))
    assert spec is not None
    assert spec.worker_kind == "evidence_judge"
    assert spec.metadata["eval_retry"] is True
    assert spec.metadata["eval_rounds_used"] == 1


def test_g62_accepted_eval_does_not_retry() -> None:
    event = AgentEvent(
        event_id="evt-eval-2",
        engagement_id="eng-eval-1",
        event_type="agent_runtime.eval_report_recorded",
        actor="agent_worker",
        payload={
            "task_id": "task-1",
            "node_id": "verify",
            "verdict": "accepted",
            "round": 0,
        },
    )
    call = SimpleNamespace(node_id="verify")
    state = SimpleNamespace(
        engagement_id="eng-eval-1",
        approved_asset_ids=("asset-1",),
        candidate_asset_ids=(),
        host_run_ids=(),
    )
    assert _eval_retry_spec_for_node(call, state, store=_FakeStore((event,))) is None


def test_g60_eval_report_event_persisted_on_tool_loop_turn() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-eval-api-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "evidence_judge",
            "worker_kind": "evidence_judge",
            "title": "eval event task",
            "objective": "verify eval event",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]
    claimed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "evidence_judge",
            "worker_kind": "evidence_judge",
            "holder_id": "worker-eval",
            "worker_id": "worker-eval",
            "include_planned": True,
        },
    ).json()
    turn = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/tool-loop:turn",
        json={
            "actor_id": "agent_worker",
            "lease_id": claimed["task"]["lease"]["lease_id"],
            "turn_index": 1,
            "status": "completed",
            "summary": "judgement complete",
            "next_action": "none",
            "update_task": True,
            "metadata": {
                "eval_report": {
                    "verdict": "accepted",
                    "threshold_met": True,
                    "evidence_refs": ["ev:obs-1"],
                    "repair_hint": "",
                    "round": 0,
                }
            },
        },
    )
    assert turn.status_code == 200
    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    eval_events = [e for e in events if e["event_type"] == "agent_runtime.eval_report_recorded"]
    assert len(eval_events) == 1
    assert eval_events[0]["payload"]["verdict"] == "accepted"
