from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.host_stage_graph import HostPentestStageState  # noqa: E402
from netsec_control_plane import app as app_module  # noqa: E402
from netsec_control_plane import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.agent_runtime import AgentRuntimeTask  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402


def _task(
    *,
    task_id: str,
    source: str,
    context_fingerprint: str,
    metadata: dict[str, object],
) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id=task_id,
        engagement_id="eng-projection",
        mission_id="mission",
        conversation_id="session",
        graph_run_id="graph",
        agent_role="host_pentest",
        title="Host node",
        objective="Validate the target",
        status="planned",
        phase="l1_service_recheck",
        worker_kind="host_pentest",
        host_run_id="run",
        context_fingerprint=context_fingerprint,
        metadata=metadata,
    )


def test_materializer_refreshes_stale_node_envelope_projection(monkeypatch) -> None:
    state = HostPentestStageState(
        engagement_id="eng-projection",
        mission_id="mission",
        conversation_id="session",
        graph_run_id="graph",
        host_run_id="run",
        target_asset_id="asset",
        target="127.0.0.1:9100",
        phase="l1_service_recheck",
        status="running",
        risk_mode="open_mode",
        autonomy_mode="lab_expansive",
    )
    state_response = SimpleNamespace(state=state)
    old_envelope = {"execution_id": "old-envelope", "context_refs": {"attack_channels": []}}
    new_envelope = {"execution_id": "new-envelope", "context_refs": {"attack_channels": ["channel"]}}

    root = _task(
        task_id="root",
        source="host_stage_run_agent_bootstrap",
        context_fingerprint="new-fingerprint",
        metadata={"host_stage_run_agent": True, "input_evidence_refs": []},
    )
    existing = _task(
        task_id="node",
        source="host_stage_langgraph_materializer",
        context_fingerprint="old-fingerprint",
        metadata={
            "source": "host_stage_langgraph_materializer",
            "host_stage_dedupe_key": "dedupe",
            "host_stage_node": "l1_service_recheck",
            "agent_execution_envelope": old_envelope,
            "agent_execution_envelope_id": "old-envelope",
        },
    )
    spec = existing.model_copy(
        update={
            "context_fingerprint": "new-fingerprint",
            "metadata": {
                **existing.metadata,
                "agent_execution_envelope": new_envelope,
                "agent_execution_envelope_id": "new-envelope",
                "agent_reasoning_patterns": ["react"],
                "agent_tool_intent_count": 3,
                "agent_resource_read_intent_count": 1,
            },
        }
    )
    snapshot = SimpleNamespace(tasks=(root, existing))
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-projection", root_domains=("example.test",))
    )
    runtime = SimpleNamespace(
        active_agent_runtime_config_store=None,
        active_host_scheduler=None,
        active_knowledge_catalog_store=None,
        active_knowledge_embedding_provider=None,
        active_knowledge_registry=None,
        active_knowledge_sql_store=None,
        active_mcp_connector_store=None,
        active_model_config_store=None,
        active_settings=None,
        active_skill_registry=None,
        active_store=store,
    )

    monkeypatch.setattr(app_module, "_build_host_stage_framework_state", lambda *args, **kwargs: state_response)
    monkeypatch.setattr(app_module, "current_engagement_agent_runtime", lambda *args, **kwargs: snapshot)
    monkeypatch.setattr(app_module, "_host_stage_runtime_task_specs", lambda **kwargs: (spec,))
    monkeypatch.setattr(
        app_module,
        "_refresh_host_stage_context_files",
        lambda **kwargs: ("context.json", "stage.json", "new-fingerprint"),
    )
    monkeypatch.setattr(
        app_module,
        "HostStageMaterializeResponse",
        lambda **kwargs: SimpleNamespace(**kwargs),
    )

    response = app_module._materialize_host_stage_runtime_tasks(
        engagement_id="eng-projection",
        run_id="run",
        actor_id="operator",
        include_completed=True,
        include_terminal_nodes=True,
        reason="projection refresh test",
        runtime=runtime,
    )

    update = next(
        event.payload["update"]
        for event in response.events
        if event.event_type == "agent_runtime.task_updated" and event.payload["task_id"] == "node"
    )
    assert update["context_fingerprint"] == "new-fingerprint"
    assert update["metadata"]["agent_execution_envelope"] == new_envelope
    assert update["metadata"]["agent_execution_envelope_id"] == "new-envelope"


def test_resume_does_not_reuse_the_previous_cancellation(monkeypatch) -> None:
    state = HostPentestStageState(
        engagement_id="eng-projection",
        mission_id="mission",
        conversation_id="session",
        graph_run_id="graph",
        host_run_id="run",
        target_asset_id="asset",
        target="127.0.0.1:9100",
        phase="l1_service_recheck",
        status="running",
        risk_mode="open_mode",
        autonomy_mode="lab_expansive",
    )
    state_response = SimpleNamespace(state=state)
    root = _task(
        task_id="root",
        source="host_stage_run_agent_bootstrap",
        context_fingerprint="fingerprint",
        metadata={"host_stage_run_agent": True, "input_evidence_refs": []},
    )
    cancelled = _task(
        task_id="node",
        source="host_stage_langgraph_materializer",
        context_fingerprint="fingerprint",
        metadata={
            "source": "host_stage_langgraph_materializer",
            "host_stage_dedupe_key": "dedupe",
            "host_stage_node": "l1_service_recheck",
        },
    ).model_copy(update={"status": "cancelled"})
    ready = cancelled.model_copy(update={"status": "ready"})
    snapshot = SimpleNamespace(tasks=(root, cancelled))
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-projection", root_domains=("example.test",))
    )
    runtime = SimpleNamespace(
        active_agent_runtime_config_store=None,
        active_host_scheduler=None,
        active_knowledge_catalog_store=None,
        active_knowledge_embedding_provider=None,
        active_knowledge_registry=None,
        active_knowledge_sql_store=None,
        active_mcp_connector_store=None,
        active_model_config_store=None,
        active_settings=None,
        active_skill_registry=None,
        active_store=store,
    )

    monkeypatch.setattr(app_module, "_build_host_stage_framework_state", lambda *args, **kwargs: state_response)
    monkeypatch.setattr(app_module, "current_engagement_agent_runtime", lambda *args, **kwargs: snapshot)
    monkeypatch.setattr(app_module, "_host_stage_runtime_task_specs", lambda **kwargs: (ready,))
    monkeypatch.setattr(
        app_module,
        "_refresh_host_stage_context_files",
        lambda **kwargs: ("context.json", "stage.json", "fingerprint"),
    )
    monkeypatch.setattr(
        app_module,
        "HostStageMaterializeResponse",
        lambda **kwargs: SimpleNamespace(**kwargs),
    )

    response = app_module._materialize_host_stage_runtime_tasks(
        engagement_id="eng-projection",
        run_id="run",
        actor_id="operator",
        include_completed=True,
        include_terminal_nodes=True,
        reason="resume_host_mission_from_checkpoint",
        runtime=runtime,
    )

    update = next(
        event.payload["update"]
        for event in response.events
        if event.event_type == "agent_runtime.task_updated" and event.payload["task_id"] == "node"
    )
    assert update["status"] == "ready"
