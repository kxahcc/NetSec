from __future__ import annotations

import ast
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def _source(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_provider_history_and_token_windows_use_langchain() -> None:
    host_loop = _source(
        "services/agent-framework/netsec_agent_framework/host_target_loop.py"
    )
    runner_helpers = _source("services/api/netsec_control_plane/runner_helpers.py")

    assert "trim_message_window" in host_loop
    assert "message_token_count" in host_loop
    assert "transcript_max_chars" not in host_loop
    assert "trim_message_window" in runner_helpers
    assert "message_token_count" in runner_helpers
    assert "_COMPACTION_TAIL_SIZES" not in runner_helpers


def test_engagement_claim_exclusion_uses_a_cross_process_lock() -> None:
    source = _source("services/api/netsec_control_plane/app_helpers.py")

    assert "from filelock import FileLock" in source
    assert "engagement-claim-" in source


def test_provider_retry_remains_in_the_provider_sdk() -> None:
    source = _source("agent/llm/litellm_provider.py")

    assert '"num_retries"' in source
    assert "NETSEC_LLM_REQUEST_RETRIES" in source


def test_product_services_do_not_import_the_legacy_orchestrator() -> None:
    offenders: list[str] = []
    for path in (ROOT / "services").rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and str(node.module or "").startswith(
                "agent.core.orchestrator"
            ):
                offenders.append(str(path.relative_to(ROOT)))
                break
            if isinstance(node, ast.Import) and any(
                alias.name.startswith("agent.core.orchestrator")
                for alias in node.names
            ):
                offenders.append(str(path.relative_to(ROOT)))
                break

    assert offenders == []
    graph_spec = _source(
        "services/agent-framework/netsec_agent_framework/obligation_graph_spec.py"
    )
    assert "agent.core.orchestrator" not in graph_spec



def test_direct_openai_compatible_retry_also_uses_tenacity() -> None:
    source = _source("agent/llm/openai_compatible.py")

    assert "Retrying" in source
    assert "retry_if_exception" in source
    assert "stop_after_attempt" in source
    assert "for attempt in range" not in source
    assert "while True" not in source


def test_provider_tool_schemas_have_one_sdk_conversion_source() -> None:
    helper = _source("agent/core/provider_tool_schema.py")
    registry = _source("agent/core/tool_registry.py")
    mcp = _source("agent/integrations/mcp.py")
    host_adapters = _source(
        "services/api/netsec_control_plane/host_target_adapters.py"
    )

    assert "convert_to_openai_tool" in helper
    assert "provider_tool_definition" in registry
    assert "provider_tool_definitions" in mcp
    assert "provider_tool_definition" in host_adapters
    assert '"parameters": _parameters_schema(tool)' not in registry
    assert '"parameters": tool.get("inputSchema")' not in mcp
    assert '"parameters": schema' not in host_adapters


def test_category_fanout_plan_is_not_auto_dispatched() -> None:
    calls: list[str] = []
    for path in (ROOT / "services").rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            name = (
                function.id
                if isinstance(function, ast.Name)
                else function.attr if isinstance(function, ast.Attribute) else ""
            )
            if name == "spawn_subagent_fanout":
                calls.append(str(path.relative_to(ROOT)))
                break

    assert calls == []


def test_platform_does_not_promote_tool_output_into_vulnerability_hypotheses() -> None:
    host_loop = _source(
        "services/agent-framework/netsec_agent_framework/host_target_loop.py"
    )

    assert "def _promote_evidence_backed_hypotheses" not in host_loop
    assert "_promote_evidence_backed_hypotheses" not in host_loop
    assert "Tool output is evidence, not a vulnerability decision" in host_loop


def test_retired_host_stage_tasks_can_never_generate_worker_demand() -> None:
    daemon = _source("services/api/netsec_control_plane/agent_worker_daemon.py")

    assert "if is_retired_execution_task(task):" in daemon
    assert 'elif metadata.get("host_stage_node") and run_id:' not in daemon
    assert 'if metadata.get("target_agent_task") and run_id:' in daemon


def test_generic_parallel_tool_batching_uses_langgraph_tool_node() -> None:
    helper = _source("services/agent-framework/netsec_agent_framework/sdk_tool_execution.py")
    worker = _source("services/api/netsec_control_plane/agent_worker_runner.py")
    host_adapter = _source(
        "services/agent-framework/netsec_agent_framework/host_target_adapters.py"
    )

    assert "ToolNode" in helper
    assert "StateGraph(MessagesState)" in helper
    assert "execute_call_batch_with_tool_node" in worker
    assert "execute_call_batch_with_tool_node" in host_adapter
    assert "ThreadPoolExecutor" not in worker
    assert "ThreadPoolExecutor" not in host_adapter


def test_host_reports_freeze_one_canonical_snapshot() -> None:
    session = _source("services/api/netsec_control_plane/host_target_session.py")
    reporting = _source("services/api/netsec_control_plane/reporting.py")

    assert "build_host_report_snapshot(state, domain_ledger)" in session
    assert 'payload["report_snapshot"] = report_snapshot.model_dump(mode="json")' in session
    assert 'readings["host_report_snapshot"]' in reporting
    assert "canonical_host_authority" in reporting
    assert "if not canonical_host_authority:" in reporting


def test_worker_pool_http_retry_uses_tenacity() -> None:
    runner = _source("services/api/netsec_control_plane/worker_pool_runner.py")
    requirements = _source("requirements.txt")

    assert "Retrying" in runner
    assert "retry_if_exception" in runner
    assert "sleep=time.sleep" in runner
    assert "tenacity" in requirements


def test_legacy_agent_runtime_source_is_retired() -> None:
    cli = _source("agent/cli.py")

    assert "from netsec_control_plane.cli import main" in cli
    assert "RunOrchestrator" not in cli
    assert "NETSEC_ALLOW_LEGACY_AGENT_RUNTIME" not in cli
    assert not (ROOT / "agent" / "core" / "orchestrator.py").exists()
    assert not (ROOT / "agent" / "ui" / "workbench.py").exists()


def test_legacy_host_stage_graph_cannot_be_reactivated() -> None:
    daemon = _source("services/api/netsec_control_plane/agent_worker_daemon.py")
    app = _source("services/api/netsec_control_plane/app.py")
    route = _source("services/api/netsec_control_plane/route_agent_framework.py")
    bridge = _source("services/api/netsec_control_plane/agent_framework_bridge.py")
    runtime = _source("services/api/netsec_control_plane/agent_runtime.py")
    runner = _source("services/api/netsec_control_plane/agent_worker_runner.py")
    target_session = _source("services/api/netsec_control_plane/host_target_session.py")
    framework_api = _source("services/agent-framework/netsec_agent_framework/__init__.py")

    assert "_is_retired_host_stage_task" not in daemon
    assert "completed_host_graph" not in daemon
    assert "_continue_idle_host_graph" not in daemon
    assert "_preclaim_sync_ready_host_run_agents" not in daemon
    assert "/agent-framework:run" not in daemon
    assert "/agent-framework:sync-run-agent" not in daemon
    assert "_run_control_plane_host_graph_continuation" not in app
    assert "_worker_report_needs_host_graph_continuation" not in app
    assert "_run_host_stage_framework(" not in app
    assert "_sync_host_stage_run_agent" not in app
    assert "_materialize_host_stage_runtime_tasks" not in app
    assert "from netsec_agent_framework.legacy_host_stage_graph import" not in app
    assert "def _materialize_host_target_runtime_task(" in app
    assert '"source": "host_target_loop_bootstrap"' in app
    assert '"target_agent_task": True' in app
    assert '"target_phase":' in app
    target_start = app.index("def _materialize_host_target_runtime_task(")
    target_end = app.index("def _materialize_asm_depth_runtime_task(", target_start)
    target_materializer = app[target_start:target_end]
    assert "host_stage_run_agent" not in target_materializer
    assert "host_stage_node" not in target_materializer
    assert "HostPentestStageState" not in target_materializer
    assert not (ROOT / "services" / "agent-framework" / "netsec_agent_framework" / "host_stage_graph.py").exists()
    assert not (ROOT / "services" / "agent-framework" / "netsec_agent_framework" / "legacy_host_stage_graph.py").exists()
    assert "HostPentestStageState" not in framework_api
    assert "build_host_pentest_graph_spec" not in framework_api
    assert "build_host_target_agent_loop_graph_spec().graph_id" in app
    assert "_materialize_host_stage_runtime_tasks(" not in route
    assert "_run_host_stage_framework(" not in route
    assert "_sync_host_stage_run_agent(" not in route
    assert "legacy_host_stage_graph" not in route
    assert '"host_stage_run_agent": True' not in bridge
    assert "Coordinate Host Pentest proof-loop" not in bridge
    assert 'if task.metadata.get("host_stage_run_agent")' not in runtime
    assert '"host_stage_node": claim_host_node' not in runner
    assert '"host_stage_node_context_oversized": {claim_host_node: True}' not in runner
    assert 'payload["host_stage_node"] = "host_evidence_judge"' not in target_session
    assert 'f"host_stage.{state.engagement_id}' not in target_session
    assert "host_target_task_id(" in target_session
    assert "is_retired_execution_task(task)" in runtime
    assert "MAX_HOST_STAGE_NODE_LEASES" not in runtime
    assert "MAX_TARGET_PHASE_LEASES" in runtime
    assert "_WEB_BRANCH_NODES" not in runtime
    assert "_HOST_PROBE_NODES" not in runtime
    assert "_web_branch_pending(" not in runtime
    assert "expected_task_id = host_target_task_id(" in app
    assert '"duplicate_host_target_bootstrap"' in app
    target_graph = _source(
        "services/agent-framework/netsec_agent_framework/host_target_loop.py"
    )
    target_actions_start = target_graph.index("node_id=TOOL_ACTIONS")
    target_actions_end = target_graph.index("AgentGraphNode(", target_actions_start + 1)
    assert 'kind="host_pentest_worker"' in target_graph[
        target_actions_start:target_actions_end
    ]


def test_product_framework_contract_publishes_the_target_loop_only() -> None:
    app = _source("services/api/netsec_control_plane/app.py")
    route = _source("services/api/netsec_control_plane/route_agent_framework.py")
    web_api = _source("apps/web/src/api.ts")
    web_framework_types = _source("apps/web/src/types/framework.ts")
    graph_spec = _source("services/agent-framework/netsec_agent_framework/graph_spec.py")

    assert "host_graph=build_host_target_agent_loop_graph_spec()" in route
    assert "host_graph=build_host_pentest_graph_spec()" not in route
    assert "build_netsec_v2_migration_plan" not in graph_spec
    assert "migration_plan" not in web_api
    assert "/agent-framework/host-target-graph" in web_api
    assert 'requestJson("/agent-framework/host-graph")' not in web_api
    assert "/target-loop/state" in web_api
    assert "hostStageFrameworkState" not in web_api
    assert "materializeHostStageFrameworkTasks" not in web_api
    assert "runHostStageFramework" not in web_api
    assert "host_stage_materializations" not in web_framework_types
    assert "_materialize_host_stages_after_graph_run" not in app


def test_product_auth_status_and_web_bundle_budget_have_single_owners() -> None:
    platform = _source("services/api/netsec_control_plane/route_platform.py")
    auth_router = _source("services/api/netsec_control_plane/auth_router.py")
    vite = _source("apps/web/vite.config.ts")
    package_json = _source("apps/web/package.json")

    assert '@app.get("/auth/status")' not in platform
    assert "@router.get(\"/status\", response_model=AuthStatusResponse)" in auth_router
    assert 'name: "antd-x-conversation"' in vite
    assert 'name: "antd-x-code"' in vite
    assert 'name: "antd-x-runtime"' in vite
    assert "check:bundle-budget" in package_json


def test_execution_authority_does_not_keep_the_legacy_task_board_name() -> None:
    authority = _source("services/api/netsec_control_plane/execution_authority.py")
    runtime_routes = _source("services/api/netsec_control_plane/route_engagements_runtime.py")

    assert "class AgentExecutionAuthority" in authority
    assert "TaskBoardExecutionAuthority" not in authority
    assert "TaskBoardExecutionAuthority" not in runtime_routes


def test_model_agent_roles_have_one_frontend_source_of_truth() -> None:
    shared = _source("apps/web/src/product/model-agent-roles.ts")
    app_support = _source("apps/web/src/app-support.ts")
    settings_support = _source(
        "apps/web/src/features/settings/settings-support.ts"
    )

    assert 'report_writer: "Report Writer"' in shared
    assert "MODEL_AGENT_ROLE_LABELS" in app_support
    assert 'report_writer: "Report Writer"' not in app_support
    assert "MODEL_AGENT_ROLE_LABELS" in settings_support
    assert 'report_writer: "Report Writer"' not in settings_support
    assert "export const MODEL_AGENT_ROLES: ModelAgentRole[]" not in settings_support
