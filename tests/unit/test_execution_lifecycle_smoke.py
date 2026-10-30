from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "api"))

import agent.core.executor as executor_module  # noqa: E402
from agent.core.executor import ToolExecutor  # noqa: E402
from agent.core.models import Decision, PolicyDecision, ToolCall, ToolSpec  # noqa: E402
from agent.storage.evidence import EvidenceStore  # noqa: E402
from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.agent_worker_runner import _AgentTaskToolCancellation  # noqa: E402
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults  # noqa: E402
from netsec_control_plane.server import ServerSettings  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    AssetType,
    HostRunRecord,
    HostRunStatus,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
)
from netsec_web_intel_agent import DiscoveredAsset  # noqa: E402


def _fixture(tmp_path: Path) -> tuple[TestClient, InMemoryControlPlaneStore, str, str, str]:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-execution-lifecycle-smoke",
            root_domains=("target.test",),
        )
    )
    ingestion = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.URL,
                value="http://target.test/",
                source_id="manual-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = ingestion.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")
    scope = store.get_engagement(engagement.engagement_id).scope_snapshot
    run_id = "run-execution-lifecycle-smoke"
    store.create_host_run(
        HostRunRecord(
            run_id=run_id,
            engagement_id=engagement.engagement_id,
            status=HostRunStatus.RUNNING,
            handoff=PentestHandoff(
                handoff_id="handoff-execution-lifecycle-smoke",
                source_package_id="pkg-execution-lifecycle-smoke",
                target=PentestTarget(
                    asset_id=asset_id,
                    host="target.test",
                    url="http://target.test/",
                ),
                approved_asset_ids=(asset_id,),
                scope_snapshot=scope,
                run_isolation=RunIsolation(
                    run_namespace=run_id,
                    evidence_namespace="evidence-execution-lifecycle-smoke",
                    approval_queue_id="approval-execution-lifecycle-smoke",
                ),
            ),
        ),
        actor="operator",
    )
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    client = TestClient(
        create_app(
            store=store,
            model_config_store=model_store,
            settings=ServerSettings(host="127.0.0.1", port=8000),
        )
    )
    return client, store, engagement.engagement_id, asset_id, run_id


def _pool(client: TestClient, engagement_id: str, *, paused: bool) -> None:
    response = client.put(
        f"/engagements/{engagement_id}/agent-runtime/worker-pool",
        json={
            "enabled": True,
            "paused": paused,
            "actor_id": "operator",
            "reason": "combined lifecycle smoke pause" if paused else "combined lifecycle smoke resume",
        },
    )
    assert response.status_code == 200, response.text


def test_pause_resume_cancel_stops_native_tool_and_closes_lease(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, store, engagement_id, asset_id, run_id = _fixture(tmp_path)

    _pool(client, engagement_id, paused=True)
    assert store.get_host_run(engagement_id, run_id).status is HostRunStatus.PAUSED
    _pool(client, engagement_id, paused=False)
    assert store.get_host_run(engagement_id, run_id).status is HostRunStatus.RUNNING

    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "title": "Combined lifecycle worker",
            "objective": "Exercise pause, resume, cancel, and native tool cancellation.",
            "worker_kind": "host_pentest",
            "host_run_id": run_id,
            "target_asset_ids": [asset_id],
            "priority": 90,
            "actor_id": "operator",
        },
    )
    assert created.status_code == 200, created.text
    task_id = created.json()["task"]["task_id"]

    claimed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "host_run_id": run_id,
            "execution_owner": "agent_worker",
            "worker_id": "combined-worker",
            "holder_id": "combined-holder",
            "ttl_seconds": 300,
            "actor_id": "agent_worker",
            "note": "combined lifecycle smoke claim",
        },
    )
    assert claimed.status_code == 200, claimed.text
    assert claimed.json()["claimed"] is True
    leased_task = claimed.json()["task"]
    assert leased_task["status"] in {"ready", "leased", "running"}
    assert leased_task["lease"]["status"] == "active"
    lease_id = leased_task["lease"]["lease_id"]

    tool = ToolSpec(
        id="combined_lifecycle_sleep",
        binary=Path(sys.executable).name,
        category="test",
        phases=("validation",),
        risk_level="low",
        timeout_seconds=5,
        policy={
            "command_template": [
                sys.executable,
                "-c",
                "import time; time.sleep(5)",
            ]
        },
    )
    monkeypatch.setattr(executor_module, "resolve_binary_path", lambda _value: sys.executable)
    executor = ToolExecutor(
        EvidenceStore(tmp_path / "tool-run"),
        dry_run=False,
        cancellation=_AgentTaskToolCancellation(
            engagement_id=engagement_id,
            task_id=task_id,
        ),
    )
    result: dict[str, object] = {}

    def run_native_tool() -> None:
        result["output"] = executor.execute(
            tool,
            PolicyDecision(
                Decision.ALLOW,
                ("test",),
                ToolCall(tool.id, {}, reason="combined lifecycle cancellation"),
            ),
        )

    worker = threading.Thread(target=run_native_tool, name="combined-native-tool")
    started = time.monotonic()
    worker.start()
    time.sleep(0.25)

    cancelled = client.post(
        f"/engagements/{engagement_id}/host-runs/{run_id}:cancel",
        json={
            "actor_id": "operator",
            "reason": "operator cancelled combined lifecycle smoke",
            "terminate_process": True,
        },
    )
    worker.join(timeout=5)

    assert cancelled.status_code == 200, cancelled.text
    assert worker.is_alive() is False
    output = result["output"]
    assert output.status == "cancelled"
    assert "operator cancelled combined lifecycle smoke" in output.stderr
    assert time.monotonic() - started < 4

    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    task = next(item for item in runtime["tasks"] if item["task_id"] == task_id)
    assert task["status"] == "cancelled"
    assert task["lease"]["status"] == "released"

    late_report = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "actor_id": "agent_worker",
            "worker_id": "combined-worker",
            "holder_id": "combined-holder",
            "lease_id": lease_id,
            "status": "failed",
            "summary": "late report raced with combined cancellation",
            "release_lease": True,
        },
    )
    assert late_report.status_code == 200
    late_payload = late_report.json()
    assert late_payload["task"]["status"] == "cancelled"
    assert late_payload["task"]["lease"]["status"] == "released"
    assert late_payload["events"][0]["event_type"] == "agent_runtime.worker_report_rejected"
    assert late_payload["events"][0]["payload"]["reason"] == "task_cancelled"

    reclaimit = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "host_run_id": run_id,
            "execution_owner": "agent_worker",
            "worker_id": "combined-worker-after-cancel",
            "holder_id": "combined-holder-after-cancel",
            "actor_id": "agent_worker",
        },
    )
    assert reclaimit.status_code == 200
    assert reclaimit.json()["claimed"] is False
