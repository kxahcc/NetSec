from __future__ import annotations

import ast
from pathlib import Path


def test_app_py_has_no_unqualified_uuid_module_usage() -> None:
    source = (
        Path(__file__).resolve().parents[2]
        / "services"
        / "control_plane"
        / "netsec_control_plane"
        / "app.py"
    ).read_text(encoding="utf-8")
    assert "uuid.uuid4" not in source


def test_localized_calls_always_pass_three_arguments() -> None:
    path = (
        Path(__file__).resolve().parents[2]
        / "tests"
        / "fixtures"
        / "netsec_legacy_v2_runtime"
        / "agent_worker_runner.py"
    )
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bad = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_localized":
            if len(node.args) != 3:
                bad.append((node.lineno, len(node.args)))
    assert not bad, f"_localized() calls missing the en argument: {bad}"
