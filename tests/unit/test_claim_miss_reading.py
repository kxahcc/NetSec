"""F54: a claim that came back empty while work was waiting is recorded.

r11 spawned two validation sub-agents (tasks ``ready``, owner ``agent_worker``)
and they were cancelled by the terminal sweep 60-80 s later.  Whether any worker
ever tried to claim them -- and what the claim criteria skipped -- was recorded
nowhere: the endpoint returned ``reason``/``skipped_task_ids`` to the caller only.
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402


def _client():
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-claim-miss"
    created = client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    assert created.status_code == 200, created.text
    return client, store, engagement_id


def _create_ready_task(store, engagement_id: str, *, task_id: str, priority: int = 55) -> None:
    """Write the event the fan-out producer writes (same shape as r11's subagent)."""

    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_created",
        actor="test",
        payload={
            "schema_version": "netsec.agent_runtime_task_created/1",
            "task": {
                "task_id": task_id,
                "engagement_id": engagement_id,
                "agent_role": "web_asset_intelligence",
                "title": "validation sub-agent",
                "objective": "validate one channel",
                "status": "ready",
                "phase": "subagent",
                "worker_kind": "safe_validation",
                "priority": priority,
                "target_asset_ids": [],
                "host_run_id": None,
                "blockers": [],
                "evidence_refs": [],
                "metadata": {"source": "agent_spawn", "spawn_reason": "model_delegation", "execution_owner": "agent_worker"},
            },
            "source": "agent_spawn",
        },
    )


def _claim(client: TestClient, engagement_id: str, *, worker_kind: str = "safe_validation") -> dict:
    response = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "execution_owner": "agent_worker",
            "worker_kind": worker_kind,
            "worker_id": "worker-1",
            "actor_id": "agent_worker",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def _events(client: TestClient, engagement_id: str) -> list[dict]:
    return client.get(f"/engagements/{engagement_id}/events").json()["events"]


def test_a_miss_while_work_waits_is_recorded_once() -> None:
    client, store, engagement_id = _client()
    _create_ready_task(store, engagement_id, task_id="subagent-xss")

    # A worker whose criteria match nothing (different worker_kind) reports a miss.
    first = _claim(client, engagement_id, worker_kind="host_pentest")
    assert first["claimed"] is False
    misses = [e for e in _events(client, engagement_id) if e["event_type"] == "agent_runtime.task_claim_missed"]
    assert len(misses) == 1
    payload = misses[0]["payload"]
    assert payload["ready_task_ids"] == ["subagent-xss"]
    assert "subagent-xss" in payload["skipped_task_ids"]
    assert payload["claim_criteria"]["worker_kind"] == "host_pentest"

    # The same empty result again is not a new fact: no second event.
    _claim(client, engagement_id, worker_kind="host_pentest")
    misses = [e for e in _events(client, engagement_id) if e["event_type"] == "agent_runtime.task_claim_missed"]
    assert len(misses) == 1

    # A matching worker claims it, and the ledger says so instead of missing.
    claimed = _claim(client, engagement_id)
    assert claimed["claimed"] is True
    assert claimed["task"]["task_id"] == "subagent-xss"


def test_an_empty_pool_is_not_a_miss() -> None:
    client, _store, engagement_id = _client()
    result = _claim(client, engagement_id)
    assert result["claimed"] is False
    assert [
        e for e in _events(client, engagement_id) if e["event_type"] == "agent_runtime.task_claim_missed"
    ] == []
