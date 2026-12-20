from __future__ import annotations

import ast
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "services" / "control_plane" / "netsec_control_plane" / "app.py"
DELETED_ROUTES = (
    "route_agent_framework.py",
    "route_workers.py",
    "route_engagements_runtime.py",
    "route_engagements_hosts.py",
    "route_engagements_agent_graph.py",
    "route_engagements_agent_actions.py",
    "route_engagements_attack_chains.py",
    "route_engagements_actions.py",
)
RETIRED_DEPLOYMENTS = (
    "netsec-v2-agent-worker@.service",
    "netsec-v2-worker-pool@.service",
    "run-agent-worker-service.sh",
    "run-worker-pool-service.sh",
    "install-agent-worker-user-service.sh",
    "install-worker-pool-user-service.sh",
    "check-worker-pool-service.sh",
)
RETIRED_CONTROL_FILES = (
    "host_scheduler.py",
    "worker_pool_service_preflight.py",
    "worker_registry.py",
)
RETIRED_AGENT_FILES = (
    "agent/core/flow_judge.py",
    "agent/core/proposal_guard.py",
    "agent/core/tool_output_analyst.py",
    "agent/reports/bundle.py",
)


def test_legacy_execution_route_modules_are_physically_deleted() -> None:
    control = ROOT / "services" / "control_plane" / "netsec_control_plane"
    assert [name for name in DELETED_ROUTES if (control / name).exists()] == []
    assert not (ROOT / "services" / "control_plane" / "netsec_legacy_v2_runtime").exists()
    assert not (ROOT / "tests" / "fixtures" / "netsec_legacy_v2_runtime").exists()


def test_release_archive_excludes_test_only_legacy_replay_fixture() -> None:
    attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "tests export-ignore" in attributes


def test_legacy_worker_deployment_assets_are_physically_deleted() -> None:
    deploy = ROOT / "deploy"
    discovered = {path.name for path in deploy.rglob("*") if path.is_file()}
    assert discovered.isdisjoint(RETIRED_DEPLOYMENTS)


def test_worker_pool_preflight_control_module_stays_deleted() -> None:
    control = ROOT / "services" / "control_plane" / "netsec_control_plane"
    assert all(not (control / name).exists() for name in RETIRED_CONTROL_FILES)


def test_retired_v2_agent_modules_stay_deleted() -> None:
    assert [name for name in RETIRED_AGENT_FILES if (ROOT / name).exists()] == []


def test_frontend_cannot_call_retired_agent_runtime_execution_paths() -> None:
    api = (ROOT / "apps" / "web" / "src" / "api.ts").read_text(encoding="utf-8")
    without_config = api.replace("/agent-runtime-config", "")
    for forbidden in (
        "/agent-runtime",
        "/agent-framework",
        "/agent-actions",
        "/agent-graph",
        "/host-runs:prepare",
        "/host-runs/evidence-syncs",
        "/playbooks/${encodeURIComponent(playbookId)}:run",
    ):
        assert forbidden not in without_config


def test_legacy_worker_cli_entrypoints_cannot_return() -> None:
    source = (
        ROOT / "services" / "control_plane" / "netsec_control_plane" / "cli.py"
    ).read_text(encoding="utf-8")
    for option in (
        "--agent-worker-run",
        "--worker-pool-run",
        "--worker-pool-preflight",
        "--allow-legacy-execution",
    ):
        assert option not in source


def test_product_app_has_one_execution_authority() -> None:
    source = APP.read_text(encoding="utf-8")
    for forbidden in (
        "register_engagement_agent_runtime_routes",
        "register_engagement_host_routes",
        "register_engagement_agent_graph_routes",
        "register_engagement_agent_actions_routes",
        "register_agent_framework_routes",
        "register_workers_routes",
        "register_engagement_attack_chain_routes",
        "register_engagement_action_routes",
        "GraphHostRunExecutor",
        "HostRunExecutor",
        "HostRunScheduler",
        "WorkerRegistry",
        "_materialize_asm_depth_runtime_task",
        "_materialize_asm_depth_after_graph_run",
        "host-runs:prepare",
        "agent-runtime:scheduler-tick",
        "agent-runtime:dispatch",
        "agent-runtime:dispatch-loop",
        '@app.post("/action-requests/{action_request_id}:decide")',
        "_require_legacy_execution",
    ):
        assert forbidden not in source
    integration = (
        ROOT / "services" / "control_plane" / "netsec_control_plane" / "runtime_v3_app_integration.py"
    ).read_text(encoding="utf-8")
    assert "install_runtime_v3_product_surface" in source
    assert "register_runtime_v3_routes" in integration


def test_legacy_attack_chain_and_action_governance_writes_cannot_return() -> None:
    control = ROOT / "services" / "control_plane" / "netsec_control_plane"
    offenders: list[str] = []
    for path in control.glob("*.py"):
        source = path.read_text(encoding="utf-8")
        for forbidden in (
            "AgentRuntimeTaskCreateRequest",
            "materialize_attack_chain_step_task",
            "orchestrate_attack_chains",
        ):
            if forbidden in source:
                offenders.append(f"{path.name}: {forbidden}")
    assert offenders == []


def test_app_imports_do_not_reintroduce_deleted_route_modules() -> None:
    tree = ast.parse(APP.read_text(encoding="utf-8"))
    modules = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module
    }
    assert not any(
        module in {
            "route_agent_framework",
            "route_workers",
            "route_engagements_runtime",
            "route_engagements_hosts",
            "route_engagements_agent_graph",
            "route_engagements_agent_actions",
        }
        or module.startswith(".")
        and module.removeprefix(".") in {
            "route_agent_framework",
            "route_workers",
            "route_engagements_runtime",
            "route_engagements_hosts",
            "route_engagements_agent_graph",
            "route_engagements_agent_actions",
        }
        for module in modules
    )


def test_create_app_does_not_route_into_the_retired_action_decision_loop() -> None:
    tree = ast.parse(APP.read_text(encoding="utf-8"))
    create_app = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "create_app"
    )
    referenced = {
        node.id for node in ast.walk(create_app) if isinstance(node, ast.Name)
    }
    assert "_decide_action_request" not in referenced
