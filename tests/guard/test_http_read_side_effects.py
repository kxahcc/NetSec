from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CONTROL_PLANE_ROOT = REPO_ROOT / "services" / "control_plane" / "netsec_control_plane"


@dataclass
class _FunctionInfo:
    module: str
    qualname: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    calls: set[str] = field(default_factory=set)
    writes: bool = False


def _module_name(path: Path) -> str:
    return path.with_suffix("").as_posix().replace("/", ".")


def _decorator_is_get(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for decorator in node.decorator_list:
        if (
            isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and decorator.func.attr == "get"
        ):
            return True
    return False


def _iter_functions(node: ast.AST, *, module: str, parents: tuple[str, ...] = ()):
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qualname = ".".join((*parents, child.name))
            yield module, qualname, child
            yield from _iter_functions(
                child,
                module=module,
                parents=(*parents, child.name),
            )
        else:
            yield from _iter_functions(child, module=module, parents=parents)


def _iter_owned_calls(node: ast.FunctionDef | ast.AsyncFunctionDef):
    """Yield calls in a function without descending into nested functions."""

    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(child, ast.Call):
            yield child
        yield from _iter_owned_calls(child)


def _import_map(tree: ast.AST) -> dict[str, str]:
    imports: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    imports[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom):
            module = "." * (node.level or 0) + (node.module or "")
            for alias in node.names:
                if alias.asname:
                    imports[alias.asname] = f"{module}.{alias.name}"
    return imports


def _resolve_call(
    call: ast.Call,
    *,
    module: str,
    imports: dict[str, str],
    functions_by_module_name: dict[str, dict[str, list[str]]],
) -> str | None:
    func = call.func
    if isinstance(func, ast.Name):
        name = func.id
        if name in functions_by_module_name.get(module, {}):
            return f"{module}.{name}"
        target = imports.get(name)
        if target:
            target_module, _, target_name = target.rpartition(".")
            if target_name in functions_by_module_name.get(target_module, {}):
                return f"{target_module}.{target_name}"
        return None
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Name):
            owner = func.value.id
            target = imports.get(owner)
            if target:
                target_module = target.rpartition(".")[0]
                if func.attr in functions_by_module_name.get(target_module, {}):
                    return f"{target_module}.{func.attr}"
    return None


def _call_is_write(call: ast.Call) -> bool:
    return isinstance(call.func, ast.Attribute) and call.func.attr in {
        "append_event",
        "append_event_nowait",
    }


def _call_is_read_safe(call: ast.Call) -> bool:
    return any(
        keyword.arg == "record_event"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is False
        for keyword in call.keywords
    )


def _build_function_graph() -> tuple[dict[str, _FunctionInfo], list[tuple[str, str]]]:
    functions: dict[str, _FunctionInfo] = {}
    functions_by_module_name: dict[str, dict[str, list[str]]] = {}
    route_decorators: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    imports_by_module: dict[str, dict[str, str]] = {}

    for path in CONTROL_PLANE_ROOT.rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        module = _module_name(path.relative_to(CONTROL_PLANE_ROOT))
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imports = _import_map(tree)
        imports_by_module[module] = imports
        for function_module, qualname, node in _iter_functions(tree, module=module):
            key = f"{function_module}.{qualname}"
            info = _FunctionInfo(module=function_module, qualname=qualname, node=node)
            functions[key] = info
            functions_by_module_name.setdefault(function_module, {}).setdefault(
                node.name,
                [],
            ).append(key)
            if _decorator_is_get(node):
                route_decorators.append((key, node))

    for owner in functions.values():
        imports = imports_by_module.get(owner.module, {})
        for call in _iter_owned_calls(owner.node):
            if _call_is_write(call):
                owner.writes = True
                continue
            if _call_is_read_safe(call):
                continue
            callee = _resolve_call(
                call,
                module=owner.module,
                imports=imports,
                functions_by_module_name=functions_by_module_name,
            )
            if callee is not None:
                owner.calls.add(callee)

    return functions, route_decorators


def test_http_get_routes_cannot_reach_event_writes() -> None:
    functions, routes = _build_function_graph()
    violations: list[str] = []

    for route_key, _node in routes:
        stack = [route_key]
        seen: set[str] = set()
        while stack:
            current_key = stack.pop()
            if current_key in seen:
                continue
            seen.add(current_key)
            info = functions.get(current_key)
            if info is None:
                continue
            if info.writes:
                violations.append(f"{route_key} -> {current_key}")
                break
            stack.extend(info.calls)

    assert violations == [], (
        "HTTP GET routes must not append events directly or through helpers: "
        + "; ".join(violations)
    )
