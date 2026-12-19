from __future__ import annotations

import ast
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CONTROL_PLANE_ROOT = REPO_ROOT / "services" / "control_plane" / "netsec_control_plane"


def test_control_plane_cannot_bypass_the_execution_core_graph_boundary() -> None:
    """Graph execution in the control plane must go through ExecutionCore."""

    violations: list[str] = []
    for path in CONTROL_PLANE_ROOT.rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr not in {"stream", "invoke"}:
                continue
            receiver = ast.unparse(node.func.value)
            if "graph" not in receiver.lower():
                continue
            violations.append(
                f"{path.relative_to(REPO_ROOT).as_posix()}:{node.lineno}: "
                f"{receiver}.{node.func.attr}()"
            )

    assert violations == [], (
        "control-plane code must execute LangGraph graphs through "
        "LangGraphExecutionCore so one workflow has one owner: " + "; ".join(violations)
    )
