"""Fast golden anchor for the worker-report route handler.

``report_engagement_agent_runtime_worker_result`` is a 398-line route handler;
this test locks its observable response/event shape through the HTTP route so
the handler can be split into phase helpers without behaviour drift.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from fastapi.testclient import TestClient

from netsec_control_plane import InMemoryControlPlaneStore, create_app
from netsec_control_plane.engagements import EngagementCreateRequest


def test_worker_report_golden_shape() -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-wr-golden-1", root_domains=("example.test",))
    )
    app = create_app(store=store)
    client = TestClient(app)

    create_resp = client.post(
        "/engagements/eng-wr-golden-1/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "title": "worker report smoke",
            "objective": "Report a completed worker attempt.",
            "worker_kind": "host_pentest",
            "actor_id": "operator",
        },
    )
    assert create_resp.status_code == 200, create_resp.text
    task_id = create_resp.json()["task"]["task_id"]

    report_resp = client.post(
        f"/engagements/eng-wr-golden-1/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "status": "completed",
            "summary": "done",
            "next_action": "done",
            "actor_id": "worker",
            "metadata": {"internal_control_plane_report": True},
        },
    )
    assert report_resp.status_code == 200, report_resp.text
    payload = report_resp.json()
    assert payload["engagement_id"] == "eng-wr-golden-1"
    assert payload["report_id"].startswith("worker_report_")
    assert payload["task"]["task_id"] == task_id
    assert payload["snapshot"]["engagement_id"] == "eng-wr-golden-1"
