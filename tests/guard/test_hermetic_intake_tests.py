from __future__ import annotations

import ast
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
TEST_PATH = REPO_ROOT / "tests" / "unit" / "test_control_plane_api.py"


def _uses_isolated_model_store(function: ast.FunctionDef) -> bool:
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "create_app"
        and any(keyword.arg == "model_config_store" for keyword in node.keywords)
        for node in ast.walk(function)
    )


def _monkeypatches_intake_planner(function: ast.FunctionDef) -> bool:
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "setattr"
        and any(
            isinstance(argument, ast.Constant)
            and "_build_operator_intake_plan_for_control_plane" in str(argument.value)
            for argument in node.args
        )
        for node in ast.walk(function)
    )


def test_operator_intake_api_tests_cannot_call_the_real_model_provider() -> None:
    tree = ast.parse(TEST_PATH.read_text(encoding="utf-8"), filename=str(TEST_PATH))
    violations: list[str] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        source = ast.get_source_segment(TEST_PATH.read_text(encoding="utf-8"), node) or ""
        if "/operator-intake:plan" not in source and "/operator-intake:commit" not in source:
            continue
        if not _uses_isolated_model_store(node) and not _monkeypatches_intake_planner(node):
            violations.append(node.name)

    assert violations == [], (
        "operator intake tests must use an isolated model store or monkeypatch the planner: "
        + ", ".join(violations)
    )
