from __future__ import annotations

import ast
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def _is_get_decorator(decorator: ast.expr) -> bool:
    if isinstance(decorator, ast.Attribute):
        return decorator.attr == "get"
    return (
        isinstance(decorator, ast.Call)
        and isinstance(decorator.func, ast.Attribute)
        and decorator.func.attr == "get"
    )


def test_no_get_route_directly_appends_a_durable_event() -> None:
    """HTTP reads must not mutate the engagement ledger.

    A read that needs an audit trail gets an explicit POST twin. This static
    guard keeps a future console refresh from changing context fingerprints,
    invalidating prompt caches, or recreating runtime work.
    """

    violations: list[str] = []
    for path in (ROOT / "services" / "api" / "netsec_control_plane").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for function in [
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]:
            if not any(_is_get_decorator(decorator) for decorator in function.decorator_list):
                continue
            writes = [
                node.lineno
                for node in ast.walk(function)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "append_event"
            ]
            if writes:
                violations.append(
                    f"{path.relative_to(ROOT)}:{function.lineno}:"
                    f"{function.name} append_event at {writes}"
                )

    assert not violations
