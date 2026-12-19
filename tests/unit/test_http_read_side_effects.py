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


def _record_event_false(call: ast.Call) -> bool:
    for keyword in call.keywords:
        if keyword.arg != "record_event":
            continue
        return isinstance(keyword.value, ast.Constant) and keyword.value.value is False
    return False


def _reachable_append_event(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    functions_by_name: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    *,
    seen: set[str] | None = None,
) -> list[int]:
    seen = seen or set()
    qualified = f"{function.name}:{function.lineno}"
    if qualified in seen:
        return []
    seen.add(qualified)

    writes: list[int] = []
    for node in ast.walk(function):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "append_event"
        ):
            writes.append(node.lineno)
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        callee = functions_by_name.get(node.func.id)
        if callee is None or _record_event_false(node):
            continue
        writes.extend(_reachable_append_event(callee, functions_by_name, seen=seen))
    return writes


def test_no_get_route_directly_appends_a_durable_event() -> None:
    """HTTP reads must not mutate the engagement ledger.

    A read that needs an audit trail gets an explicit POST twin. This static
    guard keeps a future console refresh from changing context fingerprints,
    invalidating prompt caches, or recreating runtime work.
    """

    violations: list[str] = []
    for path in (ROOT / "services" / "control_plane" / "netsec_control_plane").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        functions_by_name = {
            function.name: function
            for function in ast.walk(tree)
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        for function in [
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]:
            if not any(_is_get_decorator(decorator) for decorator in function.decorator_list):
                continue
            writes = _reachable_append_event(function, functions_by_name)
            if writes:
                violations.append(
                    f"{path.relative_to(ROOT)}:{function.lineno}:"
                    f"{function.name} append_event at {writes}"
                )

    assert not violations


def test_indirect_append_event_is_detected_unless_record_event_is_false() -> None:
    source = '''
def _writer(record_event):
    if record_event:
        store.append_event("eng")

def unsafe_get():
    _writer()

def safe_get():
    _writer(record_event=False)
'''
    tree = ast.parse(source)
    functions = {
        function.name: function
        for function in tree.body
        if isinstance(function, ast.FunctionDef)
    }

    assert _reachable_append_event(functions["unsafe_get"], functions)
    assert not _reachable_append_event(functions["safe_get"], functions)
