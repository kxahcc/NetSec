from __future__ import annotations

import ast
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    default_runtime_v3_domain_agents,
)
from netsec_control_plane.runtime_v3_bundle import default_capability_packs  # noqa: E402
from netsec_runtime_v3_contracts import CapabilityDescriptor, TaskSpec  # noqa: E402


AGENT_ROOT = ROOT / "agent"
AGENT_CORE_ROOTS = tuple(
    AGENT_ROOT / name
    for name in ("kernel", "harness", "runtime", "providers", "tools", "verification")
)
CONTROL = ROOT / "services" / "control_plane" / "netsec_control_plane"
EXECUTION = ROOT / "services" / "execution" / "netsec_execution_service"
WEB_INTEL = ROOT / "services" / "web_intel" / "netsec_web_intel_service"


def _runtime_file(name: str) -> Path:
    for base in AGENT_CORE_ROOTS:
        candidate = base / name
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(name)


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def test_agent_core_has_no_platform_or_retired_runtime_dependencies() -> None:
    forbidden = (
        "netsec_control_plane",
        "netsec_execution_service",
        "netsec_web_intel_service",
        "netsec_knowledge_service",
        "netsec_skill_service",
        "fastapi",
        "netsec_agent_framework",
        "netsec_v2_contracts",
        "netsec_legacy_v2_runtime",
        "agent.core",
        "agent.integrations",
        "agent.storage",
        "agent.reports",
        "agent.llm",
    )
    offenders: list[str] = []
    for path in AGENT_ROOT.rglob("*.py"):
        for module in _imports(path):
            if any(module == item or module.startswith(f"{item}.") for item in forbidden):
                offenders.append(f"{path.relative_to(ROOT)}: {module}")
    assert offenders == []


def test_task_type_never_selects_a_different_capability_catalog() -> None:
    expected = default_capability_packs()
    assert len(expected) == 51
    assert {
        "web-api",
        "crypto",
        "binary-re",
        "forensics",
        "host-ad",
        "cloud",
        "repair",
        "reverse-depth",
        "vulnerability-active",
        "adversarial-live",
        "network-pivot",
    } <= set(expected)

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
        def capabilities_for_task(self, _task: TaskSpec) -> tuple[CapabilityDescriptor, ...]:
            return capabilities

    kernel = AgentKernel(
        model=object(),
        tools=AllCapabilities(),
        capabilities=capabilities,
    )
    profiles = default_runtime_v3_domain_agents()
    visible: list[tuple[str, ...]] = []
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
        "context_compaction_metrics.py",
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
        "harness_latency_metrics.py",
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
        "context_compaction_metrics.py": 130,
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
        "harness_latency_metrics.py": 180,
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
    for path in sorted((AGENT_ROOT / "tools").glob("*_pack.py")) + sorted(
        (AGENT_ROOT / "tools").glob("*_packs.py")
    ):
        source = path.read_text(encoding="utf-8")
        assert "task_type" not in source, path.name
        assert "AgentKernel" not in source, path.name
    for name in ("evidence_artifact_support.py", "evidence_redaction.py"):
        path = _runtime_file(name)
        source = path.read_text(encoding="utf-8")
        assert "task_type" not in source and "AgentKernel" not in source


def test_core_runtime_contains_no_benchmark_or_target_specific_branches() -> None:
    forbidden = ("dvwa", "cve-bench", "cve-202", "127.0.0.1:9100")
    violations: list[tuple[str, str]] = []
    for path in [path for base in AGENT_CORE_ROOTS for path in base.glob("*.py")]:
        source = path.read_text(encoding="utf-8").casefold()
        forbidden_iter = (token for token in forbidden if token in source)
        for token in forbidden_iter:
            violations.append((path.name, token))
    assert violations == []


def test_services_execution_owns_environment_profile_and_adapter_selection() -> None:
    assert (EXECUTION / "profiles.py").is_file()
    assert (EXECUTION / "adapters.py").is_file()
    assert not (CONTROL / "runtime_v3_environment.py").exists()
    assert (CONTROL / "runtime_v3_defaults.py").is_file()

    execution_source = (CONTROL / "runtime_v3_execution.py").read_text(encoding="utf-8")
    assert "from netsec_execution_service import" in execution_source
    assert "def _process_runner_for(" not in execution_source
    assert "def _browser_driver_for(" not in execution_source
    assert "host_pentest" not in execution_source

    adapters = (EXECUTION / "adapters.py").read_text(encoding="utf-8")
    assert "def create_process_runner(" in adapters
    assert "def create_browser_driver(" in adapters
    assert "def process_provider_kind(" in adapters


def test_retired_v2_packages_and_compatibility_surfaces_are_absent() -> None:
    retired = (
        ROOT / "services" / "control_plane" / "netsec_agent_framework",
        ROOT / "packages" / "contracts" / "netsec_v2_contracts",
        ROOT / "agent" / "core",
        ROOT / "agent" / "integrations",
        ROOT / "agent" / "storage",
        ROOT / "agent" / "reports",
        ROOT / "agent" / "llm",
        ROOT / "services" / "web_intel" / "netsec_web_intel_agent",
    )
    assert [path.relative_to(ROOT) for path in retired if path.exists()] == []

    route = (CONTROL / "route_runtime_v3.py").read_text(encoding="utf-8")
    assert "/compat/" not in route
    assert "/engagements/" not in route
    assert "engagement_run_starter" not in route

    mcp = (CONTROL / "mcp_tool_call.py").read_text(encoding="utf-8")
    for retired_role in ("supervisor", "web_asset_intelligence", "host_pentest"):
        assert retired_role not in mcp


def test_web_intel_service_owns_domain_intelligence_parsing() -> None:
    assert WEB_INTEL.is_dir()
    assert not (ROOT / "services" / "web_intel" / "netsec_web_intel_agent").exists()
    for name in ("values.py", "recon_results.py", "web_results.py"):
        path = WEB_INTEL / name
        assert path.is_file(), name
        imports = _imports(path)
        assert "fastapi" not in imports
        assert "netsec_control_plane" not in imports
        assert not any(module.startswith("agent.") for module in imports)

    capability_results = (CONTROL / "runtime_v3_capability_results.py").read_text(
        encoding="utf-8"
    )
    project_scope = (CONTROL / "runtime_v3_project_scope.py").read_text(
        encoding="utf-8"
    )
    assert "from netsec_web_intel_service import" in capability_results
    assert "from netsec_web_intel_service import" in project_scope
    assert not (CONTROL / "runtime_v3_capability_results_recon.py").exists()
    assert not (CONTROL / "runtime_v3_capability_results_web.py").exists()


def test_control_plane_app_is_composed_from_runtime_v3_route_owners() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    assert "@app." not in app_source
    for relative in (
        "route_runtime_v3.py",
        "route_runtime_v3_product.py",
        "route_runtime_v3_product_reads.py",
        "runtime_v3_app_integration.py",
        "runtime_v3_execution.py",
    ):
        assert (CONTROL / relative).is_file(), relative

    execution = (CONTROL / "runtime_v3_execution.py").read_text(encoding="utf-8")
    assert "RuntimeV3RunManager" in execution
    assert "RuntimeV3SQLiteStore" in execution
    assert "RuntimeV3ViewModelProjector" in execution


def test_runtime_v3_control_plane_modules_stay_under_mechanical_limits() -> None:
    limits = {
        "runtime_v3_product_models.py": 600,
        "runtime_v3_product_utils.py": 80,
        "runtime_v3_product_store_helpers.py": 60,
        "runtime_v3_product_store.py": 100,
        "runtime_v3_work_session_models.py": 250,
        "runtime_v3_project_config_store.py": 320,
        "runtime_v3_work_session_store.py": 560,
        "runtime_v3_work_session_runtime.py": 240,
        "runtime_v3_work_session_validation.py": 140,
        "runtime_v3_work_session_views.py": 120,
        "runtime_v3_capability_results.py": 220,
        "runtime_v3_capability_result_dispatch.py": 220,
        "runtime_v3_capability_results_security.py": 340,
        "runtime_v3_capability_results_ctf.py": 200,
        "runtime_v3_capability_results_crypto.py": 320,
        "runtime_v3_capability_results_protocols.py": 300,
        "runtime_v3_project_runtime_views.py": 280,
        "runtime_v3_project_delivery_projection.py": 240,
        "runtime_v3_project_read_model.py": 480,
        "runtime_v3_product_service.py": 460,
        "route_runtime_v3_product.py": 460,
        "app.py": 600,
        "runtime_v3_execution.py": 2400,
        "model_config.py": 1600,
        "route_knowledge.py": 1400,
        "mcp_config.py": 1000,
        "mcp_probe.py": 1000,
    }
    for filename, limit in limits.items():
        lines = (CONTROL / filename).read_text(encoding="utf-8").splitlines()
        assert len(lines) <= limit, (
            f"{filename} grew to {len(lines)} lines; keep responsibilities in "
            "their focused modules instead of regrowing an aggregate"
        )

    web_intel_limits = {
        "values.py": 180,
        "recon_results.py": 400,
        "web_results.py": 260,
        "relations.py": 260,
        "recon_registry_results.py": 330,
        "osint_registry_results.py": 140,
        "web_transport_results.py": 200,
    }
    for filename, limit in web_intel_limits.items():
        lines = (WEB_INTEL / filename).read_text(encoding="utf-8").splitlines()
        assert len(lines) <= limit, (filename, len(lines), limit)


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


def test_model_context_does_not_expose_platform_handles() -> None:
    contracts = (
        ROOT
        / "packages"
        / "contracts"
        / "netsec_runtime_v3_contracts"
        / "models.py"
    ).read_text(encoding="utf-8")
    context = _runtime_file("context.py").read_text(encoding="utf-8")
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


def test_single_admin_auth_and_exception_handlers_are_composed_outside_create_app() -> None:
    app_source = (CONTROL / "app.py").read_text(encoding="utf-8")
    composition = (CONTROL / "app_auth_composition.py").read_text(encoding="utf-8")
    guard = (CONTROL / "single_admin_auth_guard.py").read_text(encoding="utf-8")
    router = (CONTROL / "auth_router.py").read_text(encoding="utf-8")
    handlers = (CONTROL / "exception_handlers.py").read_text(encoding="utf-8")
    assert "install_authentication(" in app_source
    assert "install_single_admin_auth_guard(" in composition
    assert "async def _auth_guard(" not in app_source
    assert "def install_single_admin_auth_guard(" in guard
    assert "async def auth_guard(" in guard
    assert not (CONTROL / "multitenant_auth_guard.py").exists()
    assert not (CONTROL / "auth_users.py").exists()
    assert "/register" not in router
    assert "/users" not in router
    assert "allow_self_registration" not in router
    assert "@app." not in app_source
    assert "install_exception_handlers(" in app_source
    assert "def install_exception_handlers(" in handlers
    assert "@app.exception_handler(ControlPlaneContractError)" in handlers


def test_kernel_run_delegates_action_state_machines() -> None:
    source = _runtime_file("kernel.py").read_text(encoding="utf-8")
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
