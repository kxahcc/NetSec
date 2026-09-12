from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.project_memory import LocalProjectMemoryStore  # noqa: E402
from netsec_control_plane.agent_worker_runner import _initial_messages  # noqa: E402
from netsec_control_plane.conversation_memory import build_conversation_memory_snapshot  # noqa: E402
from netsec_v2_contracts import AgentEvent  # noqa: E402


def _memory_event() -> AgentEvent:
    return AgentEvent(
        event_id="evt-mem-1",
        engagement_id="eng-mem-1",
        event_type="agent_runtime.memory_snapshot_recorded",
        actor="agent_worker",
        mission_id="mission-1",
        conversation_id="conv-1",
        graph_run_id="graph-1",
        run_id="run-1",
        payload={
            "schema_version": "netsec.agent_runtime_memory_snapshot/1",
            "task_id": "task-1",
            "worker_kind": "web_surface",
            "agent_role": "web_asset_intelligence",
            "node_id": "web_surface_assessment",
            "status": "deferred",
            "summary": "Probe could not produce target-bound proof.",
            "next_action": "Retry with a different HTTP probe.",
            "repair_actions": ["change_probe", "retry_claimed_task"],
            "evidence_ref_ids": ["ev:obs-1"],
        },
    )


def test_g3_memory_snapshot_becomes_semantic_memory_item() -> None:
    snapshot = build_conversation_memory_snapshot(
        engagement_id="eng-mem-1",
        events=(_memory_event(),),
    )
    assert snapshot.metrics["memory_item_count"] == 1
    item = snapshot.items[0]
    assert item.channel == "runtime_task"
    assert item.priority == "hot"
    assert "concluded deferred" in item.summary
    assert "change_probe" in item.summary
    assert "ev:obs-1" in item.refs


def test_g58_project_memory_put_get_and_envelope_injection() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        project_store = LocalProjectMemoryStore(Path(temp_dir) / "project-memory.json")
        client = TestClient(create_app(project_memory_store=project_store))
        put = client.put(
            "/project-memory",
            json={
                "actor_id": "operator",
                "sections": [
                    {
                        "id": "rules",
                        "title": "Project rules",
                        "content": "Never test outside approved scope. Prefer non-destructive probes.",
                    }
                ],
            },
        )
        assert put.status_code == 200
        got = client.get("/project-memory").json()
        assert got["sections"][0]["id"] == "rules"

        client.post("/engagements", json={"engagement_id": "eng-proj-mem-1", "root_domains": ["example.test"]})
        created = client.post(
            "/engagements/eng-proj-mem-1/agent-runtime/tasks",
            json={
                "agent_role": "web_asset_intelligence",
                "worker_kind": "web_surface",
                "title": "project memory task",
                "objective": "verify project memory in envelope",
                "actor_id": "operator",
            },
        )
        task_id = created.json()["task"]["task_id"]
        envelope = client.get(
            f"/engagements/eng-proj-mem-1/agent-runtime/tasks/{task_id}/execution-envelope?actor_id=operator"
        ).json()["execution_envelope"]
        assert envelope["project_memory"][0]["id"] == "rules"


def test_g45_plan_ledger_aggregates_turns_and_memory_segments() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-plan-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "plan ledger task",
            "objective": "verify plan ledger",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]
    claimed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "holder_id": "worker-plan",
            "worker_id": "worker-plan",
            "include_planned": True,
        },
    ).json()
    lease_id = claimed["task"]["lease"]["lease_id"]
    report = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "actor_id": "agent_worker",
            "lease_id": lease_id,
            "worker_id": "worker-plan",
            "holder_id": "worker-plan",
            "status": "deferred",
            "summary": "Login page requires challenge solving; probe paused.",
            "next_action": "Try browser challenge flow next.",
            "blockers": ["challenge_required"],
            "release_lease": True,
            "metadata": {
                "execution_id": "exec-plan-1",
                "worker_runner": "agent_worker_runner",
                "failure_attribution": {"category": "challenge_required"},
                "repair_actions": ["browser_challenge_solve", "retry_claimed_task"],
            },
        },
    )
    assert report.status_code == 200

    plan = client.get(f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/plan").json()
    assert plan["task_id"] == task_id
    assert plan["steps"][0]["status"] == "deferred"
    assert plan["segments"][0]["status"] == "deferred"
    assert plan["segments"][0]["deviation"] is True
    assert "browser_challenge_solve" in plan["segments"][0]["repair_actions"]


def test_g13_worker_prompt_includes_memory_and_project_memory() -> None:
    envelope = {
        "agent_role": "web_asset_intelligence",
        "node_id": "web_surface_assessment",
        "node_phase": "web_surface_assessment",
        "system_prompt": "You are a worker.",
        "task_prompt": "",
        "response_contract": {},
        "conversation_memory": [{"memory_id": "mem-1", "channel": "runtime_task", "summary": "previous segment"}],
        "project_memory": [{"id": "rules", "title": "Rules", "content": "stay in scope"}],
    }
    messages = _initial_messages(envelope=envelope, task={"worker_kind": "web_surface"})
    user = {
        key: value
        for message in messages
        if message["role"] == "user"
        for key, value in json.loads(message["content"]).items()
    }
    assert user["conversation_memory"][0]["summary"] == "previous segment"
    assert user["project_memory"][0]["summary"] == "stay in scope"


def test_memory_chain_reaches_real_llm_prompt() -> None:
    """End-to-end: persisted memory + project memory appear in the real prompt."""

    with tempfile.TemporaryDirectory() as temp_dir:
        project_store = LocalProjectMemoryStore(Path(temp_dir) / "project-memory.json")
        client = TestClient(create_app(project_memory_store=project_store))
        client.put(
            "/project-memory",
            json={
                "actor_id": "operator",
                "sections": [
                    {
                        "id": "rules",
                        "title": "Project rules",
                        "content": "**Never** test outside approved scope.",
                    }
                ],
            },
        )
        engagement_id = "eng-mem-chain-1"
        client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
        created = client.post(
            f"/engagements/{engagement_id}/agent-runtime/tasks",
            json={
                "agent_role": "web_asset_intelligence",
                "worker_kind": "web_surface",
                "title": "memory chain task",
                "objective": "verify memory reaches prompt",
                "priority": 80,
                "actor_id": "operator",
            },
        )
        task_id = created.json()["task"]["task_id"]
        claimed = client.post(
            f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
            json={
                "agent_role": "web_asset_intelligence",
                "worker_kind": "web_surface",
                "holder_id": "worker-chain",
                "worker_id": "worker-chain",
                "include_planned": True,
            },
        ).json()
        report = client.post(
            f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
            json={
                "actor_id": "agent_worker",
                "lease_id": claimed["task"]["lease"]["lease_id"],
                "worker_id": "worker-chain",
                "holder_id": "worker-chain",
                "status": "deferred",
                "summary": "Login wall needs challenge solving.",
                "next_action": "Try browser challenge flow next.",
                "release_lease": True,
                "metadata": {"execution_id": "exec-chain-1"},
            },
        )
        assert report.status_code == 200

        envelope = client.get(
            f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/execution-envelope?actor_id=operator"
        ).json()["execution_envelope"]
        assert envelope["project_memory"][0]["id"] == "rules"
        memory_rows = envelope["conversation_memory"]
        assert any("concluded deferred" in row["summary"] for row in memory_rows)

        messages = _initial_messages(
            envelope=envelope,
            task={"worker_kind": "web_surface", "task_id": task_id},
        )
        user = {
            key: value
            for message in messages
            if message["role"] == "user"
            for key, value in json.loads(message["content"]).items()
        }
        assert user["project_memory"][0]["summary"] == "**Never** test outside approved scope."
        assert any("Login wall needs challenge solving" in row["summary"] for row in user["conversation_memory"])
