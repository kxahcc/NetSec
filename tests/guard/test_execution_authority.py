from __future__ import annotations

import ast
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CONTROL_PLANE_ROOT = REPO_ROOT / "services" / "api" / "netsec_control_plane"
_LEASE_PRIMITIVES = {
    "claimable_task_from_snapshot",
    "task_with_lease",
    "task_with_heartbeat",
    "task_with_release",
    "signal_agent_task_interrupt",
}


def test_runtime_routes_delegate_lease_authority_to_one_adapter() -> None:
    path = CONTROL_PLANE_ROOT / "route_engagements_runtime.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported_names = {
        alias.asname or alias.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }
    called_names = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }

    assert not (imported_names & _LEASE_PRIMITIVES)
    assert not (called_names & _LEASE_PRIMITIVES)


def test_task_board_execution_authority_owns_the_lease_surface() -> None:
    path = CONTROL_PLANE_ROOT / "execution_authority.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    methods = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
    }

    assert {
        "claim_next",
        "lease",
        "heartbeat",
        "release",
        "cancel",
    }.issubset(methods)


def test_task_board_authority_is_gated_by_execution_core_registry() -> None:
    route_path = CONTROL_PLANE_ROOT / "route_engagements_runtime.py"
    authority_path = CONTROL_PLANE_ROOT / "execution_authority.py"
    route_tree = ast.parse(route_path.read_text(encoding="utf-8"), filename=str(route_path))
    authority_tree = ast.parse(
        authority_path.read_text(encoding="utf-8"), filename=str(authority_path)
    )

    route_function = next(
        node
        for node in route_tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "register_engagement_agent_runtime_routes"
    )
    route_arguments = {
        argument.arg for argument in route_function.args.kwonlyargs
    }
    authority_constructor = next(
        node
        for node in ast.walk(authority_tree)
        if isinstance(node, ast.FunctionDef) and node.name == "__init__"
    )
    authority_arguments = {
        argument.arg for argument in authority_constructor.args.kwonlyargs
    }
    constructor_call = next(
        node
        for node in ast.walk(route_tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "TaskBoardExecutionAuthority"
    )
    constructor_keywords = {keyword.arg for keyword in constructor_call.keywords}

    assert "execution_core_registry" in route_arguments
    assert "execution_core_registry" in authority_arguments
    assert "execution_core_registry" in constructor_keywords


def test_daemon_projection_mode_is_wired_from_server_settings() -> None:
    server_path = CONTROL_PLANE_ROOT / "server.py"
    app_path = CONTROL_PLANE_ROOT / "app.py"
    server_tree = ast.parse(
        server_path.read_text(encoding="utf-8"), filename=str(server_path)
    )
    app_tree = ast.parse(app_path.read_text(encoding="utf-8"), filename=str(app_path))

    server_settings = next(
        node
        for node in server_tree.body
        if isinstance(node, ast.ClassDef) and node.name == "ServerSettings"
    )
    setting_names = {
        statement.target.id
        for statement in server_settings.body
        if isinstance(statement, ast.AnnAssign)
        and isinstance(statement.target, ast.Name)
    }
    config_calls = [
        node
        for node in ast.walk(app_tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "AgentWorkerDaemonConfig"
    ]

    assert "agent_worker_execution_mode" in setting_names
    assert config_calls
    assert any(
        any(keyword.arg == "execution_mode" for keyword in call.keywords)
        for call in config_calls
    )


def test_worker_report_owns_projection_graph_continuation() -> None:
    app_path = CONTROL_PLANE_ROOT / "app.py"
    tree = ast.parse(app_path.read_text(encoding="utf-8"), filename=str(app_path))
    worker_report = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_apply_worker_report"
    )
    scheduled_calls = {
        node.func.id
        for node in ast.walk(worker_report)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }

    assert "_schedule_control_plane_graph_continuation" in scheduled_calls


def test_graph_runs_schedule_projection_workers() -> None:
    app_path = CONTROL_PLANE_ROOT / "app.py"
    tree = ast.parse(app_path.read_text(encoding="utf-8"), filename=str(app_path))
    graph_functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name in {"_execute_engagement_agent_graph", "_run_host_stage_framework"}
    }

    assert set(graph_functions) == {
        "_execute_engagement_agent_graph",
        "_run_host_stage_framework",
    }
    for name, function_node in graph_functions.items():
        calls = {
            node.func.id
            for node in ast.walk(function_node)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        assert "_schedule_control_plane_worker_after_graph" in calls, name
