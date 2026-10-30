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
