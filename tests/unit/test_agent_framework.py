from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "host-agent"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework import (  # noqa: E402
    HostPentestStageState,
    NetSecAgentGlobalState,
    build_agent_context_assembly_chain,
    build_host_pentest_graph_spec,
    build_netsec_v2_graph_spec,
    build_netsec_v2_migration_plan,
    detect_agent_framework_stack,
    host_stage_state_to_langgraph_state,
    route_operator_intake,
)
from netsec_agent_framework import AgentGraphRunRequest, run_netsec_v2_graph  # noqa: E402
from netsec_agent_framework.host_stage_graph import compile_host_pentest_langgraph  # noqa: E402
from netsec_agent_framework.langgraph_backend import (  # noqa: E402
    AgentFrameworkDependencyError,
    build_netsec_dry_run_node_handlers,
    compile_netsec_v2_langgraph,
    global_state_to_langgraph_state,
    langgraph_state_to_global_state,
)
from netsec_agent_framework.langchain_adapters import AgentFrameworkDependencyError as LangChainAdapterDependencyError  # noqa: E402
from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore, ServerSettings, create_app  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    AssetType,
    CandidateFinding,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    HostRunRecord,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
    TargetBinding,
    WebServiceObservation,
    WebSurface,
)
from netsec_web_intel_agent import DiscoveredAsset  # noqa: E402


def test_framework_stack_status_and_graph_spec_are_explicit() -> None:
    status = detect_agent_framework_stack()
    graph = build_netsec_v2_graph_spec()
    plan = build_netsec_v2_migration_plan()

    assert status.schema_version == "netsec.agent_framework_status/1"
    assert {item.name for item in status.components} >= {"langchain", "langchain_core", "langgraph"}
    assert graph.framework_target == "langgraph_state_graph"
    assert graph.entrypoint == "operator_intake"
    host_graph = build_host_pentest_graph_spec()
    assert host_graph.entrypoint == "host_context_bootstrap"
    assert any(node.node_id == "command_primitive_verification" for node in host_graph.nodes)
    assert "attack_work_order_lifecycle" in host_graph.long_task_capabilities
    assert any(node.node_id == "host_pentest" and node.owns_attack_tools for node in graph.nodes)
    assert "Host Pentest is a Stage 2 node" in " ".join(graph.invariants)
    assert "global_state" in graph.long_task_capabilities
    assert "checkpoint_resume" in graph.long_task_capabilities
    assert "human_in_the_loop_interrupts" in graph.long_task_capabilities
    assert graph.checkpoint_policy["persistence_backend"] == "langgraph_checkpointer_plus_netsec_session_store"
    assert {item["lane_id"] for item in graph.state_lanes} >= {"scope_and_policy", "tool_runtime", "evidence_and_artifacts"}
    assert {item["gate_type"] for item in graph.human_interrupts} >= {"scope_confirmation", "target_selection", "high_risk_action"}
    assert "V1 Host Agent" in plan.host_stage_policy
    assert any("Host Pentest L1/L2/L3" in item for item in plan.migrate_to_langgraph)
    assert any("Tool Runtime bootstrap tools" in item for item in plan.migrate_to_langchain)


def test_intake_router_classifies_natural_language_entry_points() -> None:
    domain_route = route_operator_intake("帮我从 example.com 开始做外部资产发现和 Web 攻击面识别")
    cidr_route = route_operator_intake("授权范围 192.0.2.0/24，先做 ASM 资产收集")
    service_route = route_operator_intake("授权测试 10.10.10.5:8443 tomcat，确认服务后进入 Host 深测")
    url_route = route_operator_intake("检查 https://app.example.test:8443/admin 的登录后台和 API 暴露面")

    assert domain_route.recommended_start_phase == "asset_discovery"
    assert cidr_route.recommended_start_phase == "asset_discovery"
    assert service_route.recommended_start_phase == "host_pentest_direct_review"
    assert service_route.recommended_agent_role == "host_pentest"
    assert any(target.target_type == "service" and target.port == 8443 for target in service_route.target_hints)
    assert service_route.requires_scope_confirmation is True
    assert service_route.direct_host_requires_web_assessment is False
    assert url_route.recommended_start_phase == "web_surface_assessment"


def test_intake_router_prefers_structured_llm_decision_when_available() -> None:
    def fake_llm_router(prompt: str, schema_hint: dict) -> dict:
        assert "NetSec Agent V2 intake supervisor" in prompt
        assert schema_hint["schema_version"] == "netsec.agent_intake_route/1"
        return {
            "recommended_start_phase": "web_surface_assessment",
            "recommended_agent_role": "web_asset_intelligence",
            "inferred_intent": "web_surface_assessment",
            "routing_confidence": 0.91,
            "reasoning_summary": "The operator asked about a portal entry, so inspect Web surface first.",
            "route_factors": ["llm_web_surface_judgement"],
            "next_actions": ["confirm_scope", "run_safe_web_probe"],
        }

    route = route_operator_intake("看看 portal.example.test 这个入口是否有后台/API 暴露", llm_router=fake_llm_router)

    assert route.router_backend == "llm_structured"
    assert route.recommended_start_phase == "web_surface_assessment"
    assert route.recommended_agent_role == "web_asset_intelligence"
    assert any(target.value == "portal.example.test" for target in route.target_hints)
    assert "llm_web_surface_judgement" in route.route_factors


def test_global_state_maps_to_langgraph_state_without_losing_agent_controls() -> None:
    state = NetSecAgentGlobalState(
        engagement_id="eng-1",
        graph_thread_id="thread-1",
        branch_id="main",
        current_node="host_pentest",
        current_phase="l3_validation",
        approved_asset_ids=("asset-1",),
        host_run_ids=("host-run-1",),
        evidence_refs=("ev-1",),
        knowledge_refs=("knowledge:web:1",),
        skill_refs=("skill:web-safe-recon",),
        tool_manifest_hashes=("abc123",),
        pending_interrupt_ids=("approve_high_risk_host_action",),
        repair_actions=("repair_runtime_environment",),
        context_cache_key="ctx-1",
    )

    graph_state = global_state_to_langgraph_state(state)

    assert graph_state["engagement_id"] == "eng-1"
    assert graph_state["current_node"] == "host_pentest"
    assert graph_state["host_run_ids"] == ["host-run-1"]
    assert graph_state["pending_interrupt_ids"] == ["approve_high_risk_host_action"]
    assert graph_state["tool_manifest_hashes"] == ["abc123"]
    restored = langgraph_state_to_global_state(
        {
            **graph_state,
            "current_phase": "host_pentest",
            "active_worker_ids": ["host_pentest"],
            "visited_nodes": ["operator_intake", "host_pentest"],
        },
        base_state=state,
    )
    assert restored.current_phase == "host_pentest"
    assert restored.active_worker_ids == ("host_pentest",)
    assert restored.metadata["langgraph_visited_nodes"] == ["operator_intake", "host_pentest"]


def test_host_stage_state_maps_to_langgraph_and_host_subgraph_compiles_or_reports_missing_dependency() -> None:
    state = HostPentestStageState(
        engagement_id="eng-1",
        host_run_id="host-run-1",
        handoff_id="handoff-1",
        target_asset_id="asset-1",
        target="www.example.test",
        risk_mode="rce_confirm",
        hypothesis_refs=("hypothesis:activemq",),
        evidence_refs=("ev-1",),
        skill_refs=("web-safe-recon",),
        tool_manifest_hashes=("manifest-hash-1",),
    )

    graph_state = host_stage_state_to_langgraph_state(state)

    assert graph_state["host_run_id"] == "host-run-1"
    assert graph_state["hypothesis_refs"] == ["hypothesis:activemq"]
    assert graph_state["tool_manifest_hashes"] == ["manifest-hash-1"]
    try:
        graph = compile_host_pentest_langgraph()
    except AgentFrameworkDependencyError as exc:
        assert "LangGraph is not installed" in str(exc)
        return
    result = graph.invoke(
        {
            "engagement_id": "eng-1",
            "host_run_id": "host-run-1",
            "risk_mode": "safe_recon",
            "hypothesis_refs": ["hypothesis:activemq"],
            "evidence_refs": ["ev-1"],
        }
    )
    assert "visited_nodes" in result


def test_graph_runtime_interrupts_and_checkpoints_long_task_state() -> None:
    response = run_netsec_v2_graph(
        AgentGraphRunRequest(
            initial_state=NetSecAgentGlobalState(
                engagement_id="eng-1",
                operator_intent="test example.com",
                candidate_asset_ids=("asset-candidate-1",),
            ),
        )
    )

    assert response.schema_version == "netsec.agent_graph_run/1"
    assert response.status == "interrupted"
    assert response.final_state.current_node == "scope_confirmation"
    assert response.pending_interrupts
    assert {item.gate_type for item in response.pending_interrupts} >= {"scope_confirmation", "asset_approval"}
    assert response.checkpoints
    assert response.final_state.graph_thread_id


def test_graph_runtime_can_reach_host_stage_and_report_when_state_is_confirmed() -> None:
    response = run_netsec_v2_graph(
        AgentGraphRunRequest(
            initial_state=NetSecAgentGlobalState(
                engagement_id="eng-1",
                operator_intent="continue approved target",
                scope_snapshot_id="scope-1",
                approved_asset_ids=("asset-1",),
                web_assessment_id="assessment-1",
                selected_target_ids=("asset-1",),
                host_run_ids=("host-run-1",),
                evidence_refs=("ev-1",),
            ),
        )
    )

    assert response.status == "completed"
    if detect_agent_framework_stack().ready:
        assert response.backend == "langgraph"
        assert any("Compiled LangGraph backend executed" in note for note in response.notes)
    assert response.final_state.current_node == "report_recovery"
    assert response.final_state.current_phase == "reporting"
    assert [item.node_id for item in response.node_runs] == [
        "operator_intake",
        "scope_confirmation",
        "web_asset_discovery",
        "web_surface_assessment",
        "target_selection",
        "host_pentest",
        "evidence_judge",
        "skill_distiller",
        "report_recovery",
    ]


def test_graph_runtime_uses_llm_direct_host_route_without_forced_web_assessment() -> None:
    response = run_netsec_v2_graph(
        AgentGraphRunRequest(
            initial_state=NetSecAgentGlobalState(
                engagement_id="eng-direct-graph-1",
                operator_intent="authorized direct service test 10.10.10.5:22",
                scope_snapshot_id="scope-direct-1",
                approved_asset_ids=("asset-service-22",),
                selected_target_ids=("asset-service-22",),
                host_run_ids=("host-run-direct-1",),
                evidence_refs=("ev-direct-1",),
                metadata={
                    "operator_intake_route": {
                        "recommended_start_phase": "host_pentest_direct_review",
                        "router_backend": "llm_structured",
                    },
                    "stage2_ready_asset_ids": ["asset-service-22"],
                },
            ),
        )
    )

    assert response.status == "completed"
    assert response.final_state.current_node == "report_recovery"
    assert [item.node_id for item in response.node_runs] == [
        "operator_intake",
        "scope_confirmation",
        "target_selection",
        "host_pentest",
        "evidence_judge",
        "skill_distiller",
        "report_recovery",
    ]


def test_langgraph_compile_reports_missing_dependency_or_compiles() -> None:
    try:
        graph = compile_netsec_v2_langgraph(node_handlers=build_netsec_dry_run_node_handlers())
    except AgentFrameworkDependencyError as exc:
        assert "LangGraph is not installed" in str(exc)
        return
    result = graph.invoke({"engagement_id": "eng-1", "scope_snapshot_id": "scope-1", "web_assessment_id": "assess-1"})
    assert "visited_nodes" in result
    host_entry_graph = compile_netsec_v2_langgraph(
        node_handlers=build_netsec_dry_run_node_handlers(),
        entrypoint="host_pentest",
    )
    host_result = host_entry_graph.invoke(
        {
            "engagement_id": "eng-1",
            "current_node": "host_pentest",
            "scope_snapshot_id": "scope-1",
            "web_assessment_id": "assess-1",
            "host_run_ids": ["host-run-1"],
            "evidence_refs": ["ev-1"],
        }
    )
    assert host_result["visited_nodes"][0] == "host_pentest"


def test_langchain_context_assembly_chain_builds_cited_prompt_envelope() -> None:
    def fake_knowledge_search(query: str, filters: dict[str, object]) -> list[dict[str, object]]:
        assert "host_pentest" in query
        assert filters["stage"] == "host"
        return [
            {
                "source": {"source_id": "kb-nginx-1", "trust_level": "builtin_reviewed"},
                "chunk": {"chunk_id": "chunk-1", "text": "Validate nginx exposure with target-side evidence."},
                "citation": {
                    "source_id": "kb-nginx-1",
                    "chunk_id": "chunk-1",
                    "trust_level": "builtin_reviewed",
                    "ttl_state": "fresh",
                    "usage_policy": "cite_only",
                },
            }
        ]

    try:
        chain = build_agent_context_assembly_chain(knowledge_search=fake_knowledge_search)
    except LangChainAdapterDependencyError as exc:
        assert "LangChain Core is not installed" in str(exc)
        return

    output = chain.invoke(
        {
            "global_state": NetSecAgentGlobalState(
                engagement_id="eng-ctx-1",
                current_node="host_pentest",
                current_phase="host_pentest",
                operator_intent="validate approved nginx target",
                scope_snapshot_id="scope-1",
                approved_asset_ids=("asset-1",),
                selected_target_ids=("asset-1",),
                host_run_ids=("host-run-1",),
                evidence_refs=("ev-web-1",),
                knowledge_refs=("kb-seed-1",),
                skill_refs=("web-safe-recon",),
                conversation_memory_refs=("memory-1",),
                context_cache_key="ctx-cache-1",
                next_action="Continue Host proof-loop with cited context.",
            ).model_dump(mode="json"),
            "agent_role": "host_pentest",
            "current_phase": "host",
            "knowledge_filters": {"stage": "host"},
            "selected_skill_refs": ["nginx-host-validation"],
            "context_plan": {
                "objective": "host_pentest nginx validation",
                "query_focus": ["nginx", "management exposure"],
                "tool_preflight": {
                    "bootstrap_tool_ids": ["tool_search", "tool_detail", "resource_read", "prompt_get", "tool_call"],
                    "native_callable_tool_ids": ["kali_bash_exec", "nmap_scan"],
                    "missing_required_tool_ids": [],
                    "gated_tool_ids": ["metasploit_run_module"],
                },
            },
        }
    )

    assert output["schema_version"] == "netsec.agent_context_assembly/1"
    assert output["agent_role"] == "host_pentest"
    assert output["retrieval_documents"][0]["source_id"] == "kb-nginx-1"
    assert output["citations"][0]["chunk_id"] == "chunk-1"
    assert "Command Primitive" in output["system_prompt"]
    assert output["tool_contract"]["native_callable_tool_ids"] == ["kali_bash_exec", "nmap_scan"]
    assert output["compression_policy"]["strategy"] == "pinned_hot_retrieved_deferred"
    assert "ev-web-1" in output["context_sections"]["pinned_refs"]["evidence"]


def test_control_plane_exposes_agent_framework_overview() -> None:
    client = TestClient(
            create_app(
                store=InMemoryControlPlaneStore(),
                settings=ServerSettings(host="127.0.0.1", port=8000),
            )
    )

    response = client.get("/agent-framework")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"]["schema_version"] == "netsec.agent_framework_status/1"
    assert payload["graph"]["framework_target"] == "langgraph_state_graph"
    assert payload["host_graph"]["entrypoint"] == "host_context_bootstrap"
    assert payload["migration_plan"]["current_phase"] == "adapter_alpha"

    graph_response = client.post(
        "/agent-framework/graph:dry-run",
        json={
            "initial_state": {
                "engagement_id": "eng-1",
                "operator_intent": "test example.com",
                "candidate_asset_ids": ["asset-candidate-1"],
            }
        },
    )
    assert graph_response.status_code == 200
    graph_payload = graph_response.json()
    assert graph_payload["status"] == "interrupted"
    assert graph_payload["pending_interrupts"][0]["node_id"] == "scope_confirmation"


def test_control_plane_builds_agent_framework_state_from_engagement_events() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(
            store=store,
            settings=ServerSettings(host="127.0.0.1", port=8000),
        )
    )
    store.create_engagement(EngagementCreateRequest(engagement_id="eng-framework-state-1", root_domains=("example.test",)))
    ingestion = store.ingest_discovered_assets(
        "eng-framework-state-1",
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="ct-1",
                source_type="ct",
            ),
        ),
    )

    state_response = client.get("/engagements/eng-framework-state-1/agent-framework/state")
    context_response = client.get("/engagements/eng-framework-state-1/agent-context/preflight")
    run_response = client.post(
        "/engagements/eng-framework-state-1/agent-framework/graph:dry-run",
        json={"explicit_goal": "Assess example.test from current engagement state", "max_nodes": 6},
    )
    events = client.get("/engagements/eng-framework-state-1/events").json()["events"]

    assert state_response.status_code == 200
    state_payload = state_response.json()
    assert state_payload["global_state"]["current_node"] == "scope_confirmation"
    assert state_payload["global_state"]["candidate_asset_ids"] == [ingestion.assets[0].asset_id]
    assert state_payload["global_state"]["context_cache_key"]
    assert context_response.status_code == 200
    if detect_agent_framework_stack().ready:
        framework_context = context_response.json()["framework_context_assembly"]
        assert framework_context["schema_version"] == "netsec.agent_context_assembly/1"
        assert framework_context["compression_policy"]["strategy"] == "pinned_hot_retrieved_deferred"
    assert run_response.status_code == 200
    assert run_response.json()["graph_run"]["status"] == "interrupted"
    assert run_response.json()["graph_run"]["pending_interrupts"][0]["interrupt_id"] == "approve_assets"
    history = client.get("/engagements/eng-framework-state-1/agent-framework/runs")
    assert history.status_code == 200
    assert history.json()["latest_run"]["status"] == "interrupted"
    assert history.json()["latest_run"]["checkpoint_count"] >= 1
    assert history.json()["latest_run"]["final_state"]["current_node"] == "scope_confirmation"
    assert events[-1]["event_type"] == "agent_framework.graph_dry_run"
    assert events[-1]["payload"]["state_summary"]["candidate_asset_count"] == 1


def test_engagement_backed_graph_state_reaches_host_stage_with_refs() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(
            store=store,
            settings=ServerSettings(host="127.0.0.1", port=8000),
        )
    )
    engagement = store.create_engagement(EngagementCreateRequest(engagement_id="eng-framework-host-1", root_domains=("example.test",)))
    ingestion = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="manual-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = ingestion.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")
    evidence = EvidenceReference(
        evidence_id="ev-web-1",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=TargetBinding(asset_id=asset_id, domain="www.example.test"),
        artifact_uri="runtime://web/ev-web-1.json",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )
    store.record_web_assessment(
        engagement.engagement_id,
        asset_ids=(asset_id,),
        web_surface=WebSurface(
            urls=("https://www.example.test",),
            technologies=("nginx",),
            services=("https",),
            service_observations=(
                WebServiceObservation(
                    service_id="websvc-1",
                    host="www.example.test",
                    port=443,
                    service="https",
                    scheme="https",
                    url="https://www.example.test",
                    evidence_refs=(evidence,),
                ),
            ),
        ),
        candidate_findings=(
            CandidateFinding(
                finding_id="finding-admin-1",
                title="Admin interface candidate",
                category="admin_interface",
                evidence_refs=(evidence,),
            ),
        ),
        evidence_refs=(evidence,),
    )
    store.select_targets(engagement.engagement_id, (asset_id,), actor_id="operator")
    handoff = PentestHandoff(
        handoff_id="handoff-framework-host-1",
        source_package_id="pkg-framework-host-1",
        target=PentestTarget(asset_id=asset_id, host="www.example.test", port=443, service="https"),
        approved_asset_ids=(asset_id,),
        scope_snapshot=engagement.scope_snapshot,
        evidence_refs=(evidence,),
        skill_refs=("web-safe-recon",),
        run_isolation=RunIsolation(
            run_namespace="host-framework-1",
            evidence_namespace="evidence-host-framework-1",
            approval_queue_id="approval-host-framework-1",
        ),
    )
    store.create_host_run(
        HostRunRecord(
            run_id="host-framework-1",
            engagement_id=engagement.engagement_id,
            handoff=handoff,
            invocation_command=("python", "-m", "agent", "run", "--target", "www.example.test"),
        )
    )
    store.append_event(
        engagement.engagement_id,
        event_type="knowledge.online_search_completed",
        actor="knowledge_gateway",
        payload={"imported_source_ids": ["kb-nginx-1"], "query": "nginx admin exposure"},
    )

    state_response = client.get("/engagements/eng-framework-host-1/agent-framework/state")
    run_response = client.post(
        "/engagements/eng-framework-host-1/agent-framework/graph:dry-run",
        json={"max_nodes": 6, "approved_interrupt_ids": ["approve_high_risk_host_action"]},
    )

    assert state_response.status_code == 200
    state = state_response.json()["global_state"]
    assert state["current_node"] == "host_pentest"
    assert state["web_assessment_id"].startswith("web-assessment-")
    assert state["selected_target_ids"] == [asset_id]
    assert state["host_run_ids"] == ["host-framework-1"]
    assert state["evidence_refs"] == ["ev-web-1"]
    assert state["knowledge_refs"] == ["kb-nginx-1"]
    assert state["skill_refs"] == ["web-safe-recon"]
    assert run_response.status_code == 200
    graph_run = run_response.json()["graph_run"]
    assert graph_run["final_state"]["current_node"] in {"report_recovery", "skill_distiller", "evidence_judge"}
    if detect_agent_framework_stack().ready:
        metadata = graph_run["final_state"]["metadata"]
        handled_nodes = {item["node_id"] for item in metadata["service_handler_results"]}
        assert {"host_pentest", "evidence_judge"} <= handled_nodes
        assert metadata["last_service_handler_status"] in {"completed", "deferred"}


def test_engagement_graph_production_handlers_materialize_web_runtime_tasks() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(
            store=store,
            settings=ServerSettings(host="127.0.0.1", port=8000),
        )
    )
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-framework-prod-web-1", root_domains=("example.test",))
    )
    ingestion = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="manual-prod-web-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = ingestion.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")

    response = client.post(
        "/engagements/eng-framework-prod-web-1/agent-framework/graph:run",
        json={"max_nodes": 4, "actor_id": "operator", "reason": "unit test production graph web tasks"},
    )
    events = client.get("/engagements/eng-framework-prod-web-1/events").json()["events"]

    assert response.status_code == 200
    graph_run = response.json()["graph_run"]
    assert graph_run["dry_run"] is False
    if not detect_agent_framework_stack().ready:
        assert graph_run["status"] == "blocked"
        assert response.json()["event"]["event_type"] == "agent_framework.graph_run"
        return
    assert response.json()["event"]["event_type"] == "agent_framework.graph_run"
    handler_events = [event for event in events if event["event_type"] == "agent_framework.service_handler_executed"]
    task_events = [event for event in events if event["event_type"] == "agent_runtime.task_created"]
    assert handler_events
    worker_kinds = {
        event["payload"]["task"]["worker_kind"]
        for event in task_events
        if event["payload"].get("source") == "agent_framework_service_handler"
    }
    assert {"passive_recon", "dns_ownership", "web_surface", "technology_waf", "knowledge_retriever", "skill_loader"} <= worker_kinds
    assert all(
        event["payload"]["task"]["metadata"]["handler_mode"] == "production_plan"
        for event in task_events
        if event["payload"].get("source") == "agent_framework_service_handler"
    )

    second_response = client.post(
        "/engagements/eng-framework-prod-web-1/agent-framework/graph:run",
        json={"max_nodes": 4, "actor_id": "operator", "reason": "unit test production graph web tasks duplicate check"},
    )
    second_events = client.get("/engagements/eng-framework-prod-web-1/events").json()["events"]
    assert second_response.status_code == 200
    second_task_events = [event for event in second_events if event["event_type"] == "agent_runtime.task_created"]
    assert len(second_task_events) == len(task_events)
    second_handler_events = [
        event
        for event in second_events[len(events) :]
        if event["event_type"] == "agent_framework.service_handler_executed"
    ]
    assert any(event["payload"]["reused_task_ids"] for event in second_handler_events)


def test_engagement_graph_post_dispatch_runs_bounded_safe_worker_loop() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(
            store=store,
            settings=ServerSettings(host="127.0.0.1", port=8000),
        )
    )
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-framework-post-dispatch-1", root_domains=("example.test",))
    )
    ingestion = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="app.example.test",
                source_id="manual-post-dispatch-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = ingestion.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")

    response = client.post(
        "/engagements/eng-framework-post-dispatch-1/agent-framework/graph:run",
        json={
            "max_nodes": 4,
            "actor_id": "operator",
            "reason": "unit test production graph with post-dispatch",
            "post_graph_dispatch": {
                "enabled": True,
                "dry_run": True,
                "max_rounds": 2,
                "max_tasks": 8,
                "reason": "unit test bounded safe loop",
            },
        },
    )
    events = client.get("/engagements/eng-framework-post-dispatch-1/events").json()["events"]

    assert response.status_code == 200
    payload = response.json()
    graph_run = payload["graph_run"]
    assert graph_run["dry_run"] is False
    post_dispatch = payload["post_graph_dispatch"]
    assert post_dispatch["schema_version"] == "netsec.engagement_agent_graph_post_dispatch/1"
    if not detect_agent_framework_stack().ready:
        assert graph_run["status"] == "blocked"
        assert post_dispatch["skipped"] is True
        assert post_dispatch["skipped_reason"] == "graph_run_not_completed"
        assert any(event["event_type"] == "agent_framework.graph_post_dispatch_skipped" for event in events)
        return

    assert post_dispatch["skipped"] is False
    assert post_dispatch["state_after_dispatch"]["global_state"]["engagement_id"] == "eng-framework-post-dispatch-1"
    loop = post_dispatch["loop"]
    assert loop["metrics"]["round_count"] >= 1
    assert loop["metrics"]["executed_task_count"] >= 1
    result_worker_kinds = {
        result["worker_kind"] for dispatch in loop["dispatches"] for result in dispatch["task_results"]
    }
    assert "host_pentest" not in result_worker_kinds
    assert {"web_surface", "technology_waf"} & result_worker_kinds
    assert any(event["event_type"] == "agent_runtime.dispatch_loop_completed" for event in events)
    assert any(event["event_type"] == "agent_framework.graph_post_dispatch_completed" for event in events)


def test_engagement_graph_post_dispatch_prepares_host_handoff_without_starting_runtime() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(
            store=store,
            settings=ServerSettings(host="127.0.0.1", port=8000),
        )
    )
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-framework-post-handoff-1", root_domains=("example.test",))
    )
    ingestion = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="admin.example.test",
                source_id="manual-post-handoff-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = ingestion.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")
    evidence = EvidenceReference(
        evidence_id="ev-post-handoff-web-1",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=TargetBinding(asset_id=asset_id, domain="admin.example.test"),
        artifact_uri="runtime://web/ev-post-handoff-web-1.json",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )
    store.record_web_assessment(
        engagement.engagement_id,
        asset_ids=(asset_id,),
        web_surface=WebSurface(
            urls=("https://admin.example.test",),
            technologies=("nginx", "django"),
            services=("https",),
            service_observations=(
                WebServiceObservation(
                    service_id="websvc-post-handoff-1",
                    host="admin.example.test",
                    port=443,
                    service="https",
                    scheme="https",
                    url="https://admin.example.test",
                    technologies=("nginx", "django"),
                    evidence_refs=(evidence,),
                ),
            ),
        ),
        candidate_findings=(
            CandidateFinding(
                finding_id="finding-post-handoff-admin-1",
                title="Admin interface candidate",
                category="admin_interface",
                evidence_refs=(evidence,),
            ),
        ),
        evidence_refs=(evidence,),
    )
    store.select_targets(engagement.engagement_id, (asset_id,), actor_id="operator")

    response = client.post(
        "/engagements/eng-framework-post-handoff-1/agent-framework/graph:run",
        json={
            "max_nodes": 3,
            "actor_id": "operator",
            "reason": "unit test production graph with host handoff post-dispatch",
            "post_graph_dispatch": {
                "enabled": True,
                "dry_run": True,
                "max_rounds": 2,
                "max_tasks": 4,
                "reason": "unit test host handoff safe loop",
            },
        },
    )
    events = client.get("/engagements/eng-framework-post-handoff-1/events").json()["events"]

    assert response.status_code == 200
    payload = response.json()
    graph_run = payload["graph_run"]
    post_dispatch = payload["post_graph_dispatch"]
    if not detect_agent_framework_stack().ready:
        assert graph_run["status"] == "blocked"
        assert post_dispatch["skipped"] is True
        return

    loop = post_dispatch["loop"]
    assert post_dispatch["state_after_dispatch"]["global_state"]["host_run_ids"]
    result_worker_kinds = {
        result["worker_kind"] for dispatch in loop["dispatches"] for result in dispatch["task_results"]
    }
    assert "host_handoff" in result_worker_kinds
    assert "host_pentest" not in result_worker_kinds
    host_runs = client.get("/engagements/eng-framework-post-handoff-1/host-runs").json()["host_runs"]
    assert len(host_runs) == 1
    assert host_runs[0]["status"] == "prepared"
    assert host_runs[0]["execution_requested"] is False
    assert any(event["event_type"] == "agent_runtime.host_handoff_prepared" for event in events)
    assert any(event["event_type"] == "host_runs.prepared" for event in events)


def test_engagement_graph_production_handlers_materialize_host_evidence_skill_tasks() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(
            store=store,
            settings=ServerSettings(host="127.0.0.1", port=8000),
        )
    )
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-framework-prod-host-1", root_domains=("example.test",))
    )
    ingestion = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="admin.example.test",
                source_id="manual-prod-host-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = ingestion.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")
    evidence = EvidenceReference(
        evidence_id="ev-prod-host-web-1",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=TargetBinding(asset_id=asset_id, domain="admin.example.test"),
        artifact_uri="runtime://web/ev-prod-host-web-1.json",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )
    store.record_web_assessment(
        engagement.engagement_id,
        asset_ids=(asset_id,),
        web_surface=WebSurface(
            urls=("https://admin.example.test",),
            technologies=("nginx", "php"),
            services=("https",),
            service_observations=(
                WebServiceObservation(
                    service_id="websvc-prod-host-1",
                    host="admin.example.test",
                    port=443,
                    service="https",
                    scheme="https",
                    url="https://admin.example.test",
                    evidence_refs=(evidence,),
                ),
            ),
        ),
        candidate_findings=(
            CandidateFinding(
                finding_id="finding-prod-host-admin-1",
                title="Admin interface candidate",
                category="admin_interface",
                evidence_refs=(evidence,),
            ),
        ),
        evidence_refs=(evidence,),
    )
    store.select_targets(engagement.engagement_id, (asset_id,), actor_id="operator")
    handoff = PentestHandoff(
        handoff_id="handoff-framework-prod-host-1",
        source_package_id="pkg-framework-prod-host-1",
        target=PentestTarget(asset_id=asset_id, host="admin.example.test", port=443, service="https"),
        approved_asset_ids=(asset_id,),
        scope_snapshot=engagement.scope_snapshot,
        evidence_refs=(evidence,),
        skill_refs=("web-safe-recon",),
        run_isolation=RunIsolation(
            run_namespace="host-framework-prod-1",
            evidence_namespace="evidence-host-framework-prod-1",
            approval_queue_id="approval-host-framework-prod-1",
        ),
    )
    store.create_host_run(
        HostRunRecord(
            run_id="host-framework-prod-1",
            engagement_id=engagement.engagement_id,
            handoff=handoff,
            invocation_command=("python", "-m", "agent", "run", "--target", "admin.example.test"),
        )
    )

    response = client.post(
        "/engagements/eng-framework-prod-host-1/agent-framework/graph:run",
        json={"max_nodes": 5, "actor_id": "operator", "reason": "unit test production graph host tasks"},
    )
    events = client.get("/engagements/eng-framework-prod-host-1/events").json()["events"]

    assert response.status_code == 200
    graph_run = response.json()["graph_run"]
    assert graph_run["dry_run"] is False
    if not detect_agent_framework_stack().ready:
        assert graph_run["status"] == "blocked"
        return
    task_events = [
        event
        for event in events
        if event["event_type"] == "agent_runtime.task_created"
        and event["payload"].get("source") == "agent_framework_service_handler"
    ]
    worker_kinds = {event["payload"]["task"]["worker_kind"] for event in task_events}
    assert {"host_pentest", "knowledge_retriever", "skill_loader", "evidence_judge", "skill_distiller"} <= worker_kinds
    host_tasks = [event["payload"]["task"] for event in task_events if event["payload"]["task"]["worker_kind"] == "host_pentest"]
    assert host_tasks[0]["status"] == "waiting_user"
    assert host_tasks[0]["metadata"]["requires_explicit_host_runtime_start"] is True
    handler_payloads = [event["payload"] for event in events if event["event_type"] == "agent_framework.service_handler_executed"]
    handled_nodes = {payload["node_id"] for payload in handler_payloads}
    assert {"host_pentest", "evidence_judge", "skill_distiller"} <= handled_nodes
    assert any(payload["created_task_ids"] for payload in handler_payloads)
