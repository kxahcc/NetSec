from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.runtime_v3_bundle import default_capability_packs  # noqa: E402
from agent.runtime import (  # noqa: E402
    AgentKernel,
    default_runtime_v3_domain_agents,
)
from netsec_runtime_v3_contracts import CapabilityDescriptor, TaskSpec  # noqa: E402


AGENT_CORE_ROOTS = tuple(
    ROOT / "agent" / name
    for name in ("kernel", "harness", "runtime", "providers", "tools", "verification")
)


def _runtime_file(name: str) -> Path:
    for base in AGENT_CORE_ROOTS:
        candidate = base / name
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(name)
CONTROL = ROOT / "services" / "control_plane" / "netsec_control_plane"
LEGACY_CONTROL = ROOT / "tests" / "fixtures" / "netsec_legacy_v2_runtime"
RETIRED_CONTROL_EXECUTION_FILES = (
    "agent_worker_daemon.py",
    "agent_worker_runner.py",
    "host_report_snapshot.py",
    "host_target_adapters.py",
    "host_target_composition.py",
    "host_target_projection.py",
    "host_target_session.py",
    "host_target_worker.py",
    "host_scheduler.py",
    "runner_helpers.py",
    "runner_tool_mixins.py",
    "worker_pool_runner.py",
    "worker_registry.py",
)
RETIRED_FRAMEWORK_EXECUTION_FILES = (
    "host_target_adapters.py",
    "host_target_context.py",
    "host_target_loop.py",
)


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def test_task_type_never_selects_a_different_capability_catalog() -> None:
    expected = default_capability_packs()
    assert expected == (
        "web-api",
        "exec-whitebox",
        "crypto",
        "binary-re",
        "forensics",
        "host-ad",
        "ctf",
        "recon",
        "osint",
        "cloud",
        "repair",
        "vulnerability-discovery",
        "binary-pwn",
        "api-schema",
        "adversarial",
        "forensics-timeline",
        "osint-corroboration",
        "pwn-interactive",
        "adversarial-telemetry",
        "host-ad-deep",
        "api-graphql",
        "whitebox-sourcegraph",
        "binary-formats",
        "forensics-sqlite",
        "crypto-rsa",
        "cloud-iac",
        "repair-projectgraph",
        "host-ad-ldif",
        "supply-chain",
        "container-config",
        "mobile-apk",
        "forensics-disk",
        "api-contract",
        "forensics-browser",
        "host-baseline",
        "pwn-core",
        "recon-results",
        "vuln-reports",
        "forensics-artifacts",
        "repair-evidence",
    )

    capabilities = (
        CapabilityDescriptor(
            capability_id="web.http.request",
            domains=("web", "http"),
            description="web",
        ),
        CapabilityDescriptor(
            capability_id="shell.exec",
            domains=("shell", "exec"),
            description="shell",
        ),
        CapabilityDescriptor(
            capability_id="binary.inspect",
            domains=("binary",),
            description="binary",
        ),
    )

    class AllCapabilities:
        def capabilities_for_task(self, _task):
            return capabilities

    kernel = AgentKernel(
        model=object(),
        tools=AllCapabilities(),
        capabilities=capabilities,
    )
    profiles = default_runtime_v3_domain_agents()
    visible = []
    for task_type in ("web", "ctf", "benchmark"):
        task = profiles.apply(
            TaskSpec(
                task_id=f"task-{task_type}",
                objective="Exercise the same authorized catalog.",
                task_type=task_type,
            )
        )
        visible.append(
            tuple(item.capability_id for item in kernel._capabilities_for_task(task))
        )

    assert visible == [tuple(item.capability_id for item in capabilities)] * 3


def test_kernel_does_not_import_legacy_host_worker_or_benchmark_modules() -> None:
    imports = _imports(_runtime_file("kernel.py"))
    forbidden = {
        "netsec_legacy_v2_runtime.host_target_loop",
        "netsec_legacy_v2_runtime.host_target_context",
        "netsec_legacy_v2_runtime.agent_worker_runner",
        "netsec_legacy_v2_runtime.host_target_worker",
        "netsec_legacy_v2_runtime.runner_helpers",
        "netsec_legacy_v2_runtime.runner_tool_mixins",
    }
    assert imports.isdisjoint(forbidden)


def test_core_loop_has_no_security_domain_branches_or_tool_sequences() -> None:
    domain_types = {
        "recon",
        "osint",
        "cloud",
        "repair",
        "pwn",
        "vulnerability_discovery",
        "exploitation",
        "pentesting",
        "end_to_end_pentesting",
        "adversarial",
        "cryptography",
        "reverse",
        "forensics",
        "whitebox",
        "host",
    }
    workflow_keys = {
        "workflow",
        "tool_sequence",
        "tool_order",
        "next_tools",
        "required_tools",
        "fixed_tools",
    }
    violations: list[tuple[str, str]] = []
    for name in (
        "kernel.py",
        "context.py",
        "context_compaction.py",
        "task_context_projection.py",
        "memory.py",
        "memory_policy.py",
        "memory_store.py",
        "live_context.py",
        "harness_context.py",
        "harness_context_metrics.py",
        "harness_execution_metrics.py",
        "harness_metric_utils.py",
        "harness_metrics.py",
        "harness_usage_metrics.py",
        "tool_runtime.py",
        "termination.py",
        "evidence.py",
        "action_contract.py",
        "base_tools.py",
    ):
        tree = ast.parse(_runtime_file(name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                value = node.value.casefold().strip()
                if value in workflow_keys:
                    violations.append((name, value))
            if not isinstance(node, ast.Compare):
                continue
            if "task_type" not in ast.dump(node).casefold():
                continue
            for child in ast.walk(node):
                if isinstance(child, ast.Constant) and isinstance(child.value, str):
                    value = child.value.casefold().strip()
                    if value in domain_types:
                        violations.append((name, f"task_type={value}"))
    assert violations == []


def test_runtime_v3_harness_modules_stay_under_mechanical_boundaries() -> None:
    limits = {
        "kernel.py": 3_500,
        "context.py": 1_000,
        "context_compaction.py": 900,
        "task_context_projection.py": 160,
        "memory.py": 700,
        "memory_policy.py": 700,
        "memory_store.py": 700,
        "live_context.py": 500,
        "harness_context.py": 180,
        "harness_context_metrics.py": 220,
        "harness_execution_metrics.py": 240,
        "harness_metric_utils.py": 60,
        "harness_metrics.py": 300,
        "harness_usage_metrics.py": 240,
        "session_scope.py": 80,
    }
    for filename, limit in limits.items():
        lines = _runtime_file(filename).read_text(encoding="utf-8").splitlines()
        assert len(lines) <= limit, (
            f"{filename} regrew to {len(lines)} lines; move owned logic into a "
            "focused module instead of expanding the core aggregate"
        )


def test_capability_providers_do_not_depend_on_task_type_or_kernel() -> None:
    for name in (
        "extended_security_packs.py",
        "advanced_security_packs.py",
        "api_graphql_pack.py",
        "source_graph_pack.py",
        "binary_format_pack.py",
        "sqlite_forensics_pack.py",
        "crypto_rsa_pack.py",
        "cloud_iac_pack.py",
        "repair_project_pack.py",
        "ad_ldif_pack.py",
        "dependency_lock_pack.py",
        "container_config_pack.py",
        "mobile_apk_pack.py",
        "forensics_disk_pack.py",
        "browser_forensics_pack.py",
        "host_baseline_pack.py",
        "api_contract_pack.py",
        "proto_contract_pack.py",
        "pwn_core_pack.py",
        "nmap_results_pack.py",
        "sarif_osv_pack.py",
        "forensics_export_pack.py",
        "junit_evidence_pack.py",
        "evidence_artifact_support.py",
        "evidence_redaction.py",
    ):
        path = _runtime_file(name)
        source = path.read_text(encoding="utf-8")
        assert "task_type" not in source
        assert "AgentKernel" not in source


def test_core_runtime_contains_no_benchmark_or_target_specific_branches() -> None:
    forbidden = ("dvwa", "cve-bench", "cve-202", "127.0.0.1:9100")
    violations: list[tuple[str, str]] = []
    for path in [path for base in AGENT_CORE_ROOTS for path in base.glob("*.py")]:
        source = path.read_text(encoding="utf-8").casefold()
        for token in forbidden:
            if token in source:
                violations.append((path.name, token))
    assert violations == []


def test_v3_product_has_no_legacy_worker_or_compat_execution_surface() -> None:
    assert not (CONTROL / "runtime_v3_tool_bridge.py").exists()
    route = (CONTROL / "route_runtime_v3.py").read_text(encoding="utf-8")
    assert "/compat/" not in route
    assert "runtime_v3_compat" not in route


def test_legacy_control_execution_is_outside_the_product_package() -> None:
    assert not (ROOT / "services" / "control_plane" / "netsec_legacy_v2_runtime").exists()
    assert [
        name for name in RETIRED_CONTROL_EXECUTION_FILES if (CONTROL / name).exists()
    ] == []
    framework = ROOT / "services" / "control_plane" / "netsec_agent_framework"
    assert [
        name
        for name in RETIRED_FRAMEWORK_EXECUTION_FILES
        if (framework / name).exists()
    ] == []
    legacy_files = (
        tuple(
            name
            for name in RETIRED_CONTROL_EXECUTION_FILES
            if name != "host_target_adapters.py"
        )
        + RETIRED_FRAMEWORK_EXECUTION_FILES
        + ("obligation_projection.py",)
    )
    assert [name for name in legacy_files if not (LEGACY_CONTROL / name).exists()] == []
    assert "def host_target_obligation_projection" not in (
        CONTROL / "obligation_projection.py"
    ).read_text(encoding="utf-8")
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"netsec_legacy_v2_runtime"' not in pyproject

    violations: list[tuple[str, str]] = []
    for path in CONTROL.glob("*.py"):
        source = path.read_text(encoding="utf-8")
        for module in RETIRED_CONTROL_EXECUTION_FILES:
            stem = module.removesuffix(".py")
            if (
                f"netsec_legacy_v2_runtime.{stem}" in source
                or f"from .{stem}" in source
            ):
                violations.append((path.name, stem))
    assert violations == []


def test_v2_summary_code_payload_writers_stay_retired() -> None:
    producers = [
        path.name
        for path in CONTROL.glob("*.py")
        if '"summary_code":' in path.read_text(encoding="utf-8")
    ]
    assert producers == []


def test_model_provider_routes_do_not_import_the_legacy_worker_runner() -> None:
    imports = _imports(CONTROL / "route_model_provider.py")
    assert "netsec_legacy_v2_runtime.agent_worker_runner" not in imports
    assert ".agent_worker_runner" not in imports


def test_engagement_routes_do_not_restart_the_retired_langgraph() -> None:
    source = (CONTROL / "route_engagements_misc.py").read_text(encoding="utf-8")
    for retired in (
        "_continue_engagement_graph",
        "_continue_graph_after_passive_discovery",
        "_execute_engagement_agent_graph",
    ):
        assert retired not in source


def test_r3_workbench_keeps_projects_authorization_only_and_uses_catalog_runs() -> None:
    """R3: project editing is authorization-only; execution starts from WorkSessions."""
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    web = ROOT / "apps" / "web" / "src"
    project_page = (
        web / "features" / "projects" / "ProjectManagementPage.tsx"
    ).read_text(encoding="utf-8")
    professional_page = (
        web / "features" / "professional" / "ProfessionalModePage.tsx"
    ).read_text(encoding="utf-8")
    professional_form = (
        web / "features" / "professional" / "ProfessionalTaskForm.tsx"
    ).read_text(encoding="utf-8")
    agent_chat_page = (
        web / "features" / "agent-chat" / "AgentChatPage.tsx"
    ).read_text(encoding="utf-8")
    agent_auth_card = (
        web / "features" / "agent-chat" / "AgentAuthorizationCard.tsx"
    ).read_text(encoding="utf-8")
    workflow_actions = (
        ROOT / "apps" / "web" / "src" / "app" / "useEngagementWorkflowActions.ts"
    ).read_text(encoding="utf-8")
    assert "def _execute_engagement_agent_graph(" not in app_source
    assert "run_agent_worker_runner(" not in app_source
    assert not (web / "features" / "scope" / "ScopePage.tsx").exists()
    assert not (web / "features" / "tasks" / "TaskCenterPage.tsx").exists()
    assert not (web / "features" / "cockpit" / "AgentCockpitPage.tsx").exists()
    assert "productApi.createProject" in project_page
    assert "productApi.updateProject" in project_page
    assert "startWorkSessionRun" not in project_page
    assert "productApi.createProject(" not in professional_page
    assert "if (!currentProjectId)" in professional_page
    assert "productApi.createProjectWorkSession" in professional_page
    assert "productApi.startWorkSessionRun" in professional_page
    assert "productApi.createProjectWorkSession" not in agent_chat_page
    assert "productApi.startWorkSessionRun" in agent_chat_page
    assert "pendingObjective" in agent_chat_page
    assert "AgentAuthorizationCard" in agent_chat_page
    assert "disabled={!currentProjectId}" in agent_auth_card
    for catalog_field in (
        "catalog.presets",
        "catalog.target_contexts",
        "catalog.continuity_modes",
        "catalog.delivery_modes",
        "catalog.adapters",
        "catalog.environments",
        "catalog.roles",
    ):
        assert catalog_field in professional_form
    assert "DEFAULT_PRESETS" not in professional_form
    assert "DEFAULT_DELIVERY_MODES" not in professional_form
    workflow_create = workflow_actions.index("async function createEngagement")
    cache_new = workflow_actions.index("cacheNewEngagement", workflow_create)
    set_current = workflow_actions.index("setCurrentEngagementId", cache_new)
    assert cache_new < set_current


def test_frontend_has_no_retired_agent_runtime_execution_calls() -> None:
    source = (ROOT / "apps" / "web" / "src" / "api.ts").read_text(encoding="utf-8")
    assert "/agent-runtime" not in source.replace("/agent-runtime-config", "")
    assert "/agent-framework" not in source
    assert "/agent-actions" not in source
    assert "/agent-graph" not in source


def test_runtime_v3_product_surface_is_not_inlined_in_create_app() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    integration = (CONTROL / "runtime_v3_app_integration.py").read_text(
        encoding="utf-8"
    )
    assert "install_runtime_v3_product_surface(" in app_source
    assert "def _start_runtime_v3_run(" not in app_source
    assert "def _authorized_runtime_v3_scope(" not in app_source
    assert "register_runtime_v3_routes(" not in app_source
    assert "def start_runtime_v3_run(" in integration
    assert "def authorized_scope(" in integration
    assert "register_runtime_v3_routes(" in integration


def test_v3_execution_truth_reconciles_control_plane_without_reverse_authority() -> (
    None
):
    integration = (CONTROL / "runtime_v3_app_integration.py").read_text(
        encoding="utf-8"
    )
    reconciler = (CONTROL / "runtime_v3_reconciliation.py").read_text(encoding="utf-8")
    assert "RuntimeV3ControlPlaneReconciler" in integration
    assert "add_terminal_observer(reconciler.reconcile_run)" in integration
    assert "add_maintenance_callback(reconciler.reconcile_all)" in integration
    assert "runtime_v3_truth_projection" in reconciler
    assert "control_store" in reconciler


def test_model_context_does_not_expose_platform_handles() -> None:
    contracts = (
        ROOT / "packages" / "contracts" / "netsec_runtime_v3_contracts" / "models.py"
    ).read_text(encoding="utf-8")
    context = (_runtime_file("context.py")).read_text(encoding="utf-8")
    for field in ("observation_id", "evidence_id", "artifact_id", "memory_id"):
        assert f'"{field}"' in contracts
    assert '"artifact_available"' in context
    assert '"artifact_id":' not in context


def test_sustained_operation_stays_bounded_coordination_not_second_runtime() -> None:
    limits = {
        "operation_contracts.py": 220,
        "operation_controls.py": 350,
        "operation_coordinator.py": 600,
        "operation_decisions.py": 220,
        "operation_run_view.py": 200,
        "operation_store.py": 350,
        "sustained_operation.py": 80,
    }
    for filename, line_limit in limits.items():
        source = _runtime_file(filename).read_text(encoding="utf-8")
        lines = source.splitlines()
        assert len(lines) <= line_limit, (
            f"{filename} exceeded its coordination boundary at {len(lines)} lines"
        )
        lowered = source.casefold()
        assert "task_type" not in lowered
        assert "tool_sequence" not in lowered
        assert "toolruntime" not in lowered


def test_control_plane_aggregates_cannot_regrow_into_monoliths() -> None:
    limits = {
        "app.py": (2_700, 2_550),
        "app_helpers.py": (3_100, 2_800),
        "agent_framework_bridge.py": (2_450, 2_300),
        "agent_runtime.py": (2_600, 2_450),
    }
    for filename, (line_limit, nonblank_limit) in limits.items():
        source = (CONTROL / filename).read_text(encoding="utf-8")
        lines = source.splitlines()
        assert len(lines) <= line_limit, (
            f"{filename} grew back to {len(lines)} physical lines; put new behavior "
            "in its owned projection/service module instead of the compatibility "
            "aggregate"
        )
        nonblank_lines = sum(bool(line.strip()) for line in lines)
        assert nonblank_lines <= nonblank_limit, (
            f"{filename} grew back to {nonblank_lines} nonblank lines; blank-line "
            "normalization cannot be used to satisfy the aggregate ceiling"
        )

    app_tree = ast.parse((CONTROL / "app.py").read_text(encoding="utf-8"))
    create_app = next(
        node
        for node in app_tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "create_app"
    )
    assert create_app.end_lineno - create_app.lineno + 1 <= 850

    expected_modules = (
        "agent_framework_asset_resolution.py",
        "agent_history_projection.py",
        "agent_model_builder.py",
        "agent_runtime_sessions.py",
        "agent_safety_policy.py",
        "agent_tool_loop_projection.py",
        "asset_graph_projection.py",
        "engagement_analytics.py",
        "flow_state_projection.py",
        "mission_report_projection.py",
        "report_writer_projection.py",
        "report_builder.py",
        "report_writer_service.py",
        "agent_context_service.py",
        "agent_framework_obligation_runtime.py",
        "control_plane_runtime_services.py",
        "stage1_web_services.py",
        "agent_proposal_services.py",
        "app_auth_composition.py",
        "app_cold_start.py",
        "benchmark_verdict_service.py",
        "coverage_evidence_service.py",
        "framework_production_status.py",
        "mcp_event_projection.py",
        "runtime_dispatch_projection.py",
        "agent_runtime_projection.py",
        "agent_knowledge_context.py",
        "agent_context_text.py",
        "agent_prompt_projection.py",
        "app_service_builders.py",
        "console_asset_routes.py",
        "host_action_contracts.py",
        "report_coverage_analysis.py",
        "runtime_explicit_task_projection.py",
        "stage2_handoff_service.py",
        "web_assessment_normalization.py",
        "web_runtime_integration.py",
    )
    assert all((CONTROL / name).is_file() for name in expected_modules)
    for name in (*expected_modules, "report_writer_projection.py"):
        source = (CONTROL / name).read_text(encoding="utf-8")
        assert len(source.splitlines()) <= 3_000
        tree = ast.parse(source)
        oversized = tuple(
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.end_lineno - node.lineno + 1 > 650
        )
        assert not oversized, (name, oversized)

    for path in CONTROL.rglob("*.py"):
        if "__pycache__" in path.parts or path.name.startswith("test_"):
            continue
        source = path.read_text(encoding="utf-8")
        assert len(source.splitlines()) <= 3_200, path.name
        tree = ast.parse(source)
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            size = node.end_lineno - node.lineno + 1
            limit = 850 if node.name == "create_app" else 650
            assert size <= limit, (path.name, node.name, size)


def test_engagement_feature_route_group_is_composed_outside_create_app() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    composition = (CONTROL / "engagement_route_composition.py").read_text(
        encoding="utf-8"
    )
    assert "register_engagement_feature_routes(" in app_source
    for route_registrar in (
        "register_engagement_web_traffic_routes",
        "register_engagement_conversation_memory_routes",
        "register_engagement_browser_session_routes",
        "register_engagement_report_routes",
        "register_engagement_misc_routes",
    ):
        assert route_registrar not in app_source
        assert route_registrar in composition


def test_admin_route_group_is_composed_outside_create_app() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    composition = (CONTROL / "admin_route_composition.py").read_text(encoding="utf-8")
    assert "register_admin_routes(" in app_source
    for route_registrar in (
        "register_missions_routes",
        "register_skills_routes",
        "register_conversations_routes",
        "register_system_routes",
        "register_knowledge_routes",
        "register_reports_routes",
        "register_mcp_connectors_routes",
    ):
        assert route_registrar not in app_source
        assert route_registrar in composition


def test_platform_and_governance_route_groups_are_composed_outside_create_app() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    composition = (CONTROL / "platform_route_composition.py").read_text(
        encoding="utf-8"
    )
    assert "register_governance_routes(" in app_source
    assert "register_platform_feature_routes(" in app_source
    assert "mirror_secret_store(" not in app_source
    for route_registrar in (
        "register_hooks_routes",
        "register_schedules_routes",
        "register_notifications_routes",
        "register_secrets_routes",
        "register_platform_routes",
    ):
        assert route_registrar not in app_source
        assert route_registrar in composition


def test_skill_selection_write_path_is_not_inlined_in_create_app() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    skills_source = (CONTROL / "route_skills.py").read_text(encoding="utf-8")
    assert '"/engagements/{engagement_id}/skills:selection"' not in app_source
    assert "def update_engagement_skill_selection(" not in app_source
    assert "def select_engagement_skills(" in skills_source
    assert '"/engagements/{engagement_id}/skills:selection"' in skills_source


def test_governance_auth_middleware_is_composed_outside_create_app() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    middleware = (CONTROL / "governance_auth.py").read_text(encoding="utf-8")
    assert "install_governance_auth_middleware(" in app_source
    assert "async def _governance_auth_middleware(" not in app_source
    assert "def install_governance_auth_middleware(" in middleware
    assert "async def governance_auth_middleware(" in middleware


def test_application_lifespan_is_composed_outside_create_app() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    lifespan = (CONTROL / "app_lifespan.py").read_text(encoding="utf-8")
    assert "build_app_lifespan(" in app_source
    assert "async def lifespan(_: FastAPI)" not in app_source
    assert "def build_app_lifespan(" in lifespan
    assert "async def lifespan(app: Any)" in lifespan


def test_engagement_event_websocket_is_composed_outside_create_app() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    websocket = (CONTROL / "engagement_websocket.py").read_text(encoding="utf-8")
    assert "register_engagement_event_websocket(" in app_source
    assert "async def websocket_events(" not in app_source
    assert "def register_engagement_event_websocket(" in websocket
    assert '"/engagements/{engagement_id}/events:ws"' in websocket


def test_multitenant_auth_guard_is_composed_outside_create_app() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    composition = (CONTROL / "app_auth_composition.py").read_text(encoding="utf-8")
    guard = (CONTROL / "multitenant_auth_guard.py").read_text(encoding="utf-8")
    assert "install_authentication(" in app_source
    assert "install_multitenant_auth_guard(" in composition
    assert "async def _auth_guard(" not in app_source
    assert "def install_multitenant_auth_guard(" in guard
    assert "async def auth_guard(" in guard


def test_create_app_has_no_inline_app_decorators() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    handlers = (CONTROL / "exception_handlers.py").read_text(encoding="utf-8")
    assert "@app." not in app_source
    assert "install_exception_handlers(" in app_source
    assert "def install_exception_handlers(" in handlers
    assert "@app.exception_handler(ContractViolation)" in handlers


def test_kernel_run_delegates_action_state_machines() -> None:
    source = (_runtime_file("kernel.py")).read_text(encoding="utf-8")
    tree = ast.parse(source)
    run = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "run"
    )
    run_source = ast.get_source_segment(source, run) or ""
    assert run.end_lineno - run.lineno + 1 <= 450
    for handler in (
        "_decide_next_action",
        "_handle_finish_action",
        "_handle_solution_submission",
        "_record_model_observation_action",
        "_execute_tool_action",
    ):
        assert f"self.{handler}(" in run_source
        assert f"def {handler}(" in source


def test_report_models_are_not_inlined_in_the_reporting_aggregate() -> None:
    reporting = (CONTROL / "reporting.py").read_text(encoding="utf-8")
    models = (CONTROL / "reporting_models.py").read_text(encoding="utf-8")
    assert "from .reporting_models import (" in reporting
    for model_name in (
        "ReportSection",
        "EngagementReportResponse",
        "readable_report_payload",
    ):
        assert f"class {model_name}(" not in reporting
        assert f"def {model_name}(" not in reporting
    assert "class ReportSection(BaseModel):" in models
    assert "class EngagementReportResponse(BaseModel):" in models
    assert "def readable_report_payload(" in models


def test_report_revision_mutations_are_not_inlined_in_reporting() -> None:
    reporting = (CONTROL / "reporting.py").read_text(encoding="utf-8")
    revisions = (CONTROL / "report_revisions.py").read_text(encoding="utf-8")
    assert "from .report_revisions import (" in reporting
    for command in (
        "normalize_narrative_headings",
        "create_report_draft",
        "transition_report",
        "report_lifecycle_revision",
        "markdown_report_filename",
    ):
        assert f"def {command}(" not in reporting
        assert f"def {command}(" in revisions


def test_report_markdown_renderer_is_not_inlined_in_reporting() -> None:
    reporting = (CONTROL / "reporting.py").read_text(encoding="utf-8")
    renderer = (CONTROL / "report_markdown.py").read_text(encoding="utf-8")
    assert "from .report_markdown import (" in reporting
    for command in (
        "_markdown_report",
        "_markdown_findings_blocks",
        "_markdown_section",
        "_markdown_table",
        "_with_evidence_index",
        "_evidence_numbering",
    ):
        assert f"def {command}(" not in reporting
        assert f"def {command}(" in renderer


def test_report_finding_projection_is_not_inlined_in_reporting() -> None:
    reporting = (CONTROL / "reporting.py").read_text(encoding="utf-8")
    findings = (CONTROL / "report_findings.py").read_text(encoding="utf-8")
    assert "from .report_findings import (" in reporting
    for command in (
        "_candidate_finding_row",
        "_host_finding_row",
        "_host_finding_verification",
        "_vulnerability_findings_section",
        "_process_timeline_section",
        "_finding_instance_key",
    ):
        assert f"def {command}(" not in reporting
        assert f"def {command}(" in findings


def test_report_section_assembly_is_not_inlined_in_reporting() -> None:
    reporting = (CONTROL / "reporting.py").read_text(encoding="utf-8")
    sections = (CONTROL / "report_sections.py").read_text(encoding="utf-8")
    assert "from .report_sections import (" in reporting
    for command in (
        "_executive_summary",
        "_coverage_gap_section",
        "_verification_consistency_section",
        "_attack_surface_observations_section",
        "_summary_section",
        "_process_stats_section",
    ):
        assert f"def {command}(" not in reporting
        assert f"def {command}(" in sections


def test_report_aggregate_builder_is_not_inlined_in_reporting() -> None:
    reporting = (CONTROL / "reporting.py").read_text(encoding="utf-8")
    builder = (CONTROL / "report_builder.py").read_text(encoding="utf-8")
    coverage = (CONTROL / "report_coverage_analysis.py").read_text(encoding="utf-8")
    assert "from .report_builder import (" in reporting
    assert "from .report_coverage_analysis import (" in builder
    owners = {
        "build_engagement_report": builder,
        "report_ledger_consistency": builder,
        "_writer_coverage_readings": coverage,
        "_canonical_report_coverage": coverage,
        "_obligation_report_coverage": coverage,
    }
    for command, owner in owners.items():
        assert f"def {command}(" not in reporting
        assert f"def {command}(" in owner


def test_agent_framework_historical_read_model_is_not_inlined_in_bridge() -> None:
    bridge = (CONTROL / "agent_framework_bridge.py").read_text(encoding="utf-8")
    read_model = (CONTROL / "agent_framework_read_model.py").read_text(encoding="utf-8")
    assert "from .agent_framework_read_model import (" in bridge
    for command in (
        "build_engagement_agent_graph_run_history",
        "build_engagement_agent_graph_run_history_from_store",
        "_derive_current_node_and_phase",
        "_derive_blockers",
        "_next_action_code",
    ):
        assert f"def {command}(" not in bridge
        assert f"def {command}(" in read_model


def test_agent_framework_task_projection_is_not_inlined_in_bridge() -> None:
    bridge = (CONTROL / "agent_framework_bridge.py").read_text(encoding="utf-8")
    projection = (CONTROL / "agent_framework_task_projection.py").read_text(
        encoding="utf-8"
    )
    assert "from .agent_framework_task_projection import (" in bridge
    for command in (
        "_task_specs_for_graph_node",
        "_eval_retry_spec_for_node",
        "_host_run_evidence_lifecycle",
        "_web_target_batch",
        "_stage1_target_batch_note",
    ):
        assert f"def {command}(" not in bridge
        assert f"def {command}(" in projection


def test_agent_runtime_dtos_are_not_inlined_in_runtime_logic() -> None:
    runtime = (CONTROL / "agent_runtime.py").read_text(encoding="utf-8")
    models = (CONTROL / "agent_runtime_models.py").read_text(encoding="utf-8")
    assert "from .agent_runtime_models import (" in runtime
    for model_name in (
        "AgentRuntimeTask",
        "AgentRuntimeSnapshot",
        "AgentRuntimeTaskCreateRequest",
        "AgentRuntimeWorkerReportRequest",
        "AgentRuntimePlanResponse",
    ):
        assert f"class {model_name}(" not in runtime
        assert f"class {model_name}(" in models


def test_agent_runtime_context_projection_is_not_inlined_in_runtime_logic() -> None:
    runtime = (CONTROL / "agent_runtime.py").read_text(encoding="utf-8")
    context = (CONTROL / "agent_runtime_context.py").read_text(encoding="utf-8")
    assert "from .agent_runtime_context import (" in runtime
    for command in (
        "build_agent_runtime_context_window",
        "context_overflow_state",
        "_tool_result_envelope_summary",
        "_framework_context_assembly_payload",
    ):
        assert f"def {command}(" not in runtime
        assert f"def {command}(" in context


def test_runtime_v3_r2_product_modules_stay_under_mechanical_limits() -> None:
    limits = {
        "runtime_v3_product_models.py": 600,
        "runtime_v3_product_utils.py": 80,
        "runtime_v3_product_store_helpers.py": 60,
        "runtime_v3_product_store.py": 100,
        "runtime_v3_project_config_store.py": 320,
        "runtime_v3_work_session_store.py": 560,
            "runtime_v3_work_session_runtime.py": 240,
            "runtime_v3_work_session_validation.py": 140,
            "runtime_v3_work_session_views.py": 120,
        "runtime_v3_resource_policy.py": 260,
        "runtime_v3_capability_result_common.py": 160,
        "runtime_v3_capability_results.py": 220,
        "runtime_v3_capability_results_recon.py": 400,
        "runtime_v3_capability_results_web.py": 240,
        "runtime_v3_capability_results_security.py": 340,
        "runtime_v3_capability_results_ctf.py": 200,
        "runtime_v3_project_runtime_views.py": 280,
        "runtime_v3_project_delivery_projection.py": 240,
        "runtime_v3_project_read_model.py": 480,
        "runtime_v3_product_service.py": 460,
        "route_runtime_v3_product.py": 460,
    }
    for filename, limit in limits.items():
        lines = (CONTROL / filename).read_text(encoding="utf-8").splitlines()
        assert len(lines) <= limit, (
            f"{filename} grew to {len(lines)} lines; keep R2 responsibilities in "
            "their focused product modules"
        )
