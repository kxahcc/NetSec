from __future__ import annotations

import ast
import os
import re
from bisect import bisect_right
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import bounded_int, descriptor, workspace_path
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired
from agent.tools.javascript_source_ast import (
    parse_javascript_tree_sitter,
    source_language_for_suffix,
)


_SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
}
SOURCE_FILE_LIMIT = 2 * 1024 * 1024
SOURCE_AGGREGATE_BYTES_LIMIT = 64 * 1024 * 1024
_IGNORED_DIRECTORIES = {
    ".git",
    ".hg",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "venv",
}
_JS_IMPORT = re.compile(
    r"(?:import\s+(?:[^'\"]*?\s+from\s+)?|export\s+[^'\"]*?\s+from\s+|"
    r"require\s*\(\s*)['\"]([^'\"]+)['\"]",
    re.MULTILINE,
)
_JS_CLASS = re.compile(
    r"(?:export\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)",
)
_JS_FUNCTION = re.compile(
    r"(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+"
    r"([A-Za-z_$][A-Za-z0-9_$]*)",
)
_JS_CONST_FUNCTION = re.compile(
    r"(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
    r"\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>",
)


def _javascript_code_mask(text: str) -> bytearray:
    """Return 1 for executable code positions and 0 for comments/literals."""

    mask = bytearray(b"\x01") * len(text)
    index = 0
    length = len(text)

    def mask_range(start: int, end: int) -> None:
        for position in range(start, min(end, length)):
            mask[position] = 0

    def regex_can_start(position: int) -> bool:
        cursor = position - 1
        while cursor >= 0 and text[cursor] in " \t\r\n":
            cursor -= 1
        if cursor < 0:
            return True
        previous = text[cursor]
        if previous in "=(:,[!&|?{};>":
            return True
        if previous.isalnum() or previous in "_$":
            end = cursor + 1
            while cursor >= 0 and (
                text[cursor].isalnum() or text[cursor] in "_$"
            ):
                cursor -= 1
            return text[cursor + 1 : end] in {
                "return",
                "case",
                "throw",
                "typeof",
                "instanceof",
                "in",
                "of",
                "yield",
                "await",
            }
        return False

    while index < length:
        if index % 4096 == 0:
            raise_if_deadline_expired()
        character = text[index]
        following = text[index + 1] if index + 1 < length else ""
        if character == "/" and following == "/":
            end = index + 2
            while end < length and text[end] not in "\r\n":
                end += 1
            mask_range(index, end)
            index = end
            continue
        if character == "/" and following == "*":
            end = text.find("*/", index + 2)
            end = length if end < 0 else end + 2
            mask_range(index, end)
            index = end
            continue
        if character in {"'", '"', "`"}:
            quote = character
            end = index + 1
            escaped = False
            while end < length:
                current = text[end]
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == quote:
                    end += 1
                    break
                end += 1
            mask_range(index, end)
            index = end
            continue
        if character == "/" and regex_can_start(index):
            end = index + 1
            escaped = False
            in_class = False
            while end < length:
                current = text[end]
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == "[":
                    in_class = True
                elif current == "]":
                    in_class = False
                elif current == "/" and not in_class:
                    end += 1
                    break
                elif current in "\r\n":
                    break
                end += 1
            while end < length and text[end].isalpha():
                end += 1
            mask_range(index, end)
            index = end
            continue
        index += 1
    return mask


def _line_starts(text: str) -> list[int]:
    starts = [0]
    for index, character in enumerate(text):
        if index % 4096 == 0:
            raise_if_deadline_expired()
        if character == "\n":
            starts.append(index + 1)
    return starts


def _parse_extensions(arguments: Mapping[str, Any]) -> set[str]:
    raw = arguments.get("extensions")
    if raw is None:
        return set(_SUPPORTED_EXTENSIONS)
    if not isinstance(raw, (list, tuple)):
        raise CapabilityArgumentError("extensions must be an array")
    selected: set[str] = set()
    for item in raw:
        extension = str(item).strip().casefold()
        if not extension.startswith("."):
            extension = "." + extension
        if extension not in _SUPPORTED_EXTENSIONS:
            raise CapabilityArgumentError(
                "unsupported source extension: " + extension
            )
        selected.add(extension)
    if not selected:
        raise CapabilityArgumentError("extensions must not be empty")
    return selected


def _source_files(
    root: Path,
    workspace: Path,
    extensions: set[str],
    max_files: int,
) -> tuple[list[Path], bool, list[str], int]:
    if root.is_file():
        if root.suffix.casefold() not in extensions:
            raise CapabilityArgumentError("source file extension is not supported")
        size = root.stat().st_size
        if size > SOURCE_AGGREGATE_BYTES_LIMIT:
            return [], True, [], size
        return [root], False, [], size
    files: list[Path] = []
    ignored: list[str] = []
    truncated = False
    aggregate_bytes = 0
    for current, directories, names in os.walk(root):
        raise_if_deadline_expired()
        directories[:] = sorted(
            directory
            for directory in directories
            if directory not in _IGNORED_DIRECTORIES
        )
        for directory in sorted(_IGNORED_DIRECTORIES):
            ignored_path = Path(current) / directory
            if ignored_path.is_dir():
                ignored.append(
                    ignored_path.relative_to(root).as_posix()
                )
        for name in sorted(names):
            raise_if_deadline_expired()
            path = Path(current) / name
            if path.suffix.casefold() not in extensions:
                continue
            try:
                path.resolve().relative_to(workspace.resolve())
            except (OSError, ValueError):
                ignored.append(path.relative_to(root).as_posix())
                continue
            try:
                size = path.stat().st_size
            except OSError:
                ignored.append(path.relative_to(root).as_posix())
                continue
            if aggregate_bytes + size > SOURCE_AGGREGATE_BYTES_LIMIT:
                truncated = True
                break
            if len(files) >= max_files:
                truncated = True
                break
            files.append(path)
            aggregate_bytes += size
        if truncated:
            break
    return files, truncated, ignored[:64], aggregate_bytes


def _language(path: Path) -> str:
    return "python" if path.suffix.casefold() == ".py" else "javascript"


def _read_source_text(path: Path) -> tuple[str | None, str]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        return None, f"OSError: {exc}"
    if size > SOURCE_FILE_LIMIT:
        return None, f"file exceeds {SOURCE_FILE_LIMIT} bytes"
    try:
        return path.read_text(encoding="utf-8", errors="replace"), ""
    except OSError as exc:
        return None, f"OSError: {exc}"


def _python_module_name(path: Path, workspace: Path) -> str:
    try:
        relative = path.relative_to(workspace)
    except ValueError:
        relative = Path(path.name)
    parts = list(relative.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) or "__root__"


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _python_imports(
    tree: ast.Module,
    *,
    module_name: str,
    is_package: bool,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    imports: list[dict[str, Any]] = []
    aliases: dict[str, str] = {}
    package_parts = module_name.split(".") if is_package else module_name.split(".")[:-1]
    top_level = {id(node) for node in tree.body}
    nodes: list[ast.Import | ast.ImportFrom] = []
    stack: list[ast.AST] = [tree]
    while stack:
        current = stack.pop()
        raise_if_deadline_expired()
        if isinstance(current, (ast.Import, ast.ImportFrom)):
            nodes.append(current)
        stack.extend(reversed(list(ast.iter_child_nodes(current))))
    for node in nodes:
        raise_if_deadline_expired()
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                target = alias.name if alias.asname else alias.name.split(".")[0]
                if id(node) in top_level:
                    aliases[bound] = target
                imports.append(
                    {
                        "target": alias.name,
                        "kind": "import",
                        "alias": bound,
                        "line": getattr(node, "lineno", 0),
                    }
                )
        elif isinstance(node, ast.ImportFrom):
            base_parts = list(package_parts)
            if node.level:
                keep = max(0, len(base_parts) - (node.level - 1))
                base_parts = base_parts[:keep]
            else:
                base_parts = []
            if node.module:
                base_parts.extend(part for part in node.module.split(".") if part)
            base = ".".join(base_parts)
            for alias in node.names:
                if alias.name == "*":
                    target = base
                    bound = "*"
                else:
                    target = f"{base}.{alias.name}" if base else alias.name
                    bound = alias.asname or alias.name
                if id(node) in top_level and bound != "*":
                    aliases[bound] = target
                imports.append(
                    {
                        "target": target,
                        "kind": "from",
                        "alias": bound,
                        "line": getattr(node, "lineno", 0),
                    }
                )
    return imports, aliases


def _function_calls(node: ast.AST, calls: list[dict[str, Any]]) -> None:
    raise_if_deadline_expired()
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(child, ast.Call):
            calls.append(
                {
                    "name": _dotted_name(child.func),
                    "line": getattr(child, "lineno", 0),
                }
            )
        _function_calls(child, calls)


def _python_symbols(
    tree: ast.Module,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    symbols: list[dict[str, Any]] = []
    raw_calls: list[dict[str, Any]] = []

    def visit(
        body: list[ast.stmt],
        *,
        prefix: str = "",
        owner_kind: str = "module",
    ) -> None:
        for node in body:
            raise_if_deadline_expired()
            if isinstance(node, ast.ClassDef):
                name = f"{prefix}.{node.name}" if prefix else node.name
                symbols.append(
                    {
                        "qualname": name,
                        "name": node.name,
                        "kind": "class",
                        "line": getattr(node, "lineno", 0),
                        "end_line": getattr(node, "end_lineno", 0),
                    }
                )
                visit(node.body, prefix=name, owner_kind="class")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}.{node.name}" if prefix else node.name
                kind = "method" if owner_kind == "class" else "function"
                symbol = {
                    "qualname": name,
                    "name": node.name,
                    "kind": kind,
                    "line": getattr(node, "lineno", 0),
                    "end_line": getattr(node, "end_lineno", 0),
                }
                symbols.append(symbol)
                calls: list[dict[str, Any]] = []
                _function_calls(node, calls)
                for call in calls:
                    raw_calls.append(
                        {
                            **call,
                            "caller": name,
                            "owner_class": prefix if kind == "method" else "",
                        }
                    )
                visit(node.body, prefix=name, owner_kind="function")

    visit(tree.body)
    return symbols, raw_calls


def _python_record(
    path: Path,
    workspace: Path,
    module_name: str,
) -> dict[str, Any]:
    text, read_error = _read_source_text(path)
    if text is None:
        return {
            "path": path.relative_to(workspace).as_posix(),
            "language": "python",
            "module": module_name,
            "imports": [],
            "aliases": {},
            "symbols": [],
            "calls": [],
            "parse_error": read_error,
            "analysis_method": "python_ast",
            "analysis_complete": False,
            "limitations": [],
        }
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError as exc:
        return {
            "path": path.relative_to(workspace).as_posix(),
            "language": "python",
            "module": module_name,
            "imports": [],
            "aliases": {},
            "symbols": [],
            "calls": [],
            "parse_error": f"SyntaxError: {exc.msg} at line {exc.lineno}",
            "analysis_method": "python_ast",
            "analysis_complete": False,
            "limitations": [],
        }
    except (MemoryError, RecursionError, ValueError) as exc:
        return {
            "path": path.relative_to(workspace).as_posix(),
            "language": "python",
            "module": module_name,
            "imports": [],
            "aliases": {},
            "symbols": [],
            "calls": [],
            "parse_error": f"{type(exc).__name__}: Python AST parse failed",
            "analysis_method": "python_ast",
            "analysis_complete": False,
            "limitations": [],
        }
    imports, aliases = _python_imports(
        tree,
        module_name=module_name,
        is_package=path.name == "__init__.py",
    )
    symbols, calls = _python_symbols(tree)
    return {
        "path": path.relative_to(workspace).as_posix(),
        "language": "python",
        "module": module_name,
        "imports": imports,
        "aliases": aliases,
        "symbols": symbols,
        "calls": calls,
        "parse_error": "",
        "analysis_method": "python_ast",
        "analysis_complete": True,
        "limitations": [],
    }


def _javascript_record(
    path: Path,
    workspace: Path,
    *,
    max_nodes: int = 2_000,
) -> dict[str, Any]:
    text, read_error = _read_source_text(path)
    if text is None:
        return {
            "path": path.relative_to(workspace).as_posix(),
            "language": source_language_for_suffix(path.suffix),
            "module": path.relative_to(workspace).as_posix(),
            "imports": [],
            "aliases": {},
            "symbols": [],
            "calls": [],
            "parse_error": read_error,
            "analysis_method": "javascript_lexical_heuristic",
            "analysis_complete": False,
            "limitations": [
                "JavaScript/TypeScript projection is lexical and does not parse the full grammar"
            ],
        }
    parsed, parser_limitation = parse_javascript_tree_sitter(
        path,
        workspace,
        text,
        max_nodes=max_nodes,
    )
    if parsed is not None:
        return parsed
    code_mask = _javascript_code_mask(text)
    line_starts = _line_starts(text)
    imports = []
    for match_index, match in enumerate(_JS_IMPORT.finditer(text)):
        if match_index % 256 == 0:
            raise_if_deadline_expired()
        if not code_mask[match.start()]:
            continue
        line = bisect_right(line_starts, match.start())
        imports.append(
            {
                "target": match.group(1),
                "kind": "import",
                "alias": "",
                "line": line,
            }
        )
    symbols: list[dict[str, Any]] = []
    patterns = (
        ("class", _JS_CLASS),
        ("function", _JS_FUNCTION),
        ("function", _JS_CONST_FUNCTION),
    )
    seen: set[str] = set()
    for kind, pattern in patterns:
        for match_index, match in enumerate(pattern.finditer(text)):
            if match_index % 256 == 0:
                raise_if_deadline_expired()
            if not code_mask[match.start()]:
                continue
            name = match.group(1)
            if name in seen:
                continue
            seen.add(name)
            line = bisect_right(line_starts, match.start())
            symbols.append(
                {
                    "qualname": name,
                    "name": name,
                    "kind": kind,
                    "line": line,
                    "end_line": line,
                }
            )
    symbols.sort(key=lambda item: (int(item["line"]), str(item["name"])))
    return {
        "path": path.relative_to(workspace).as_posix(),
        "language": source_language_for_suffix(path.suffix),
        "module": path.relative_to(workspace).as_posix(),
        "imports": imports,
        "aliases": {},
        "symbols": symbols,
        "calls": [],
        "parse_error": "",
        "analysis_method": "javascript_lexical_heuristic",
        "analysis_complete": False,
        "limitations": [
            "JavaScript/TypeScript projection is lexical and does not parse the full grammar",
            "JavaScript/TypeScript import aliases and call edges are not resolved",
            *(
                [parser_limitation]
                if parser_limitation
                else []
            ),
        ],
    }


def _resolve_python_target(
    target: str,
    *,
    module_name: str,
    module_symbols: dict[str, set[str]],
    module_files: dict[str, str],
) -> str:
    if target in module_symbols:
        return f"{target}:{target.rsplit('.', 1)[-1]}"
    if module_name and target.startswith(module_name + "."):
        symbol = target[len(module_name) + 1 :]
        if symbol in module_symbols.get(module_name, set()):
            return f"{module_name}:{symbol}"
    if "." in target:
        owner, symbol = target.rsplit(".", 1)
        if owner in module_symbols and symbol in module_symbols[owner]:
            return f"{owner}:{symbol}"
    if target in module_files:
        return target
    return ""


def _resolve_javascript_module_path(
    workspace: Path,
    importer: str,
    target: str,
    record_paths: set[str],
) -> str:
    if not target.startswith("."):
        return ""
    workspace_root = workspace.resolve()
    try:
        base = (workspace / Path(importer).parent / target).resolve()
        base.relative_to(workspace_root)
    except (OSError, ValueError):
        return ""
    candidates = [base]
    js_suffixes = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
    if not base.suffix:
        candidates.extend(Path(f"{base}{suffix}") for suffix in js_suffixes)
    candidates.extend(base / f"index{suffix}" for suffix in js_suffixes)
    for candidate in candidates:
        try:
            relative = candidate.relative_to(workspace_root).as_posix()
        except (OSError, ValueError):
            continue
        if relative in record_paths:
            return relative
    return ""


def _javascript_scope_candidates(caller: str, name: str) -> tuple[str, ...]:
    parts = [part for part in caller.split(".") if part]
    candidates = [
        f"{'.'.join(parts[:index])}.{name}" if index else name
        for index in range(len(parts), 0, -1)
    ]
    if name not in candidates:
        candidates.append(name)
    return tuple(dict.fromkeys(candidates))


def _resolve_javascript_imported_symbol(
    target_path: str,
    imported: str,
    remainder: str,
    records_by_path: Mapping[str, Mapping[str, Any]],
) -> str:
    target_record = records_by_path.get(target_path)
    if target_record is None:
        return ""
    symbols = {
        str(symbol["qualname"])
        for symbol in target_record.get("symbols", ())
        if isinstance(symbol, Mapping)
    }
    if imported == "default":
        qualname = str(target_record.get("default_export") or "")
        if qualname and remainder:
            qualname = f"{qualname}.{remainder}"
    elif imported == "*":
        qualname = remainder
    else:
        qualname = f"{imported}.{remainder}" if remainder else imported
    if qualname in symbols:
        return f"{target_path}:{qualname}"
    return ""


def _resolve_javascript_call(
    name: str,
    *,
    module_name: str,
    caller: str,
    owner_class: str,
    bindings: Mapping[str, tuple[str, str]],
    module_symbols: Mapping[str, set[str]],
    records_by_path: Mapping[str, Mapping[str, Any]],
) -> str:
    if not name:
        return ""
    root_name, _, remainder = name.partition(".")
    local_symbols = module_symbols.get(module_name, set())
    if root_name == "this" and owner_class and remainder:
        qualname = f"{owner_class}.{remainder}"
        return f"{module_name}:{qualname}" if qualname in local_symbols else ""
    if root_name in bindings:
        target_path, imported = bindings[root_name]
        resolved = _resolve_javascript_imported_symbol(
            target_path,
            imported,
            remainder,
            records_by_path,
        )
        if resolved:
            return resolved
    for candidate in _javascript_scope_candidates(caller, name):
        if candidate in local_symbols:
            return f"{module_name}:{candidate}"
    return ""


def build_source_graph(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    root = workspace_path(workspace, arguments.get("path") or ".", required=True)
    assert root is not None
    if not root.exists():
        raise CapabilityArgumentError("source graph path does not exist")
    extensions = _parse_extensions(arguments)
    max_files = bounded_int(
        arguments, "max_files", default=250, minimum=1, maximum=1000
    )
    max_nodes = bounded_int(
        arguments, "max_nodes", default=2000, minimum=1, maximum=5000
    )
    files, files_truncated, ignored, aggregate_bytes = _source_files(
        root, workspace, extensions, max_files
    )
    records: list[dict[str, Any]] = []
    py_modules: dict[str, str] = {}
    for path in files:
        raise_if_deadline_expired()
        if _language(path) == "python":
            module = _python_module_name(path, workspace)
            record = _python_record(path, workspace, module)
            module = str(record["module"])
            if module and not record["parse_error"]:
                py_modules[module] = record["path"]
        else:
            record = _javascript_record(
                path,
                workspace,
                max_nodes=max_nodes,
            )
        records.append(record)

    module_symbols: dict[str, set[str]] = {}
    record_paths = {str(record["path"]) for record in records}
    records_by_path = {str(record["path"]): record for record in records}
    for record in records:
        module = str(record["module"])
        if not module:
            continue
        module_symbols[module] = {
            str(symbol["qualname"]) for symbol in record["symbols"]
        }

    symbols_payload: list[dict[str, Any]] = []
    imports_payload: list[dict[str, Any]] = []
    calls_payload: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []
    external_imports: set[str] = set()
    truncated = files_truncated or any(
        bool(record.get("truncated")) for record in records
    )
    limitations: list[str] = []
    for record in records:
        raise_if_deadline_expired()
        for limitation in record.get("limitations") or ():
            if str(limitation) not in limitations:
                limitations.append(str(limitation))
        module = str(record["module"])
        path = str(record["path"])
        for symbol in record["symbols"]:
            raise_if_deadline_expired()
            symbol_id = f"{module or path}:{symbol['qualname']}"
            if len(symbols_payload) < max_nodes:
                symbols_payload.append(
                    {
                        "id": symbol_id,
                        "name": symbol["name"],
                        "kind": symbol["kind"],
                        "path": path,
                        "line": symbol["line"],
                        "end_line": symbol["end_line"],
                    }
                )
            else:
                truncated = True
        for imported in record["imports"]:
            raise_if_deadline_expired()
            target = str(imported["target"])
            resolved = ""
            if record["language"] == "python":
                resolved = _resolve_python_target(
                    target,
                    module_name=module,
                    module_symbols=module_symbols,
                    module_files=py_modules,
                )
            else:
                resolved = _resolve_javascript_module_path(
                    workspace,
                    path,
                    target,
                    record_paths,
                )
            if not resolved:
                external_imports.add(target)
            if len(imports_payload) < max_nodes:
                imports_payload.append(
                    {
                        "from": module or path,
                        "target": target,
                        "alias": imported.get("alias") or "",
                        "imported": imported.get("imported") or "",
                        "kind": imported["kind"],
                        "path": path,
                        "line": imported["line"],
                        "resolved": bool(resolved),
                        "resolved_target": resolved,
                    }
                )
                if resolved:
                    edges.append(
                        {
                            "from": module or path,
                            "to": resolved,
                            "kind": "import",
                        }
                    )
            else:
                truncated = True

        aliases = dict(record.get("aliases") or {})
        javascript_bindings: dict[str, tuple[str, str]] = {}
        for alias, raw_binding in dict(record.get("js_bindings") or {}).items():
            if not isinstance(raw_binding, Mapping):
                continue
            binding_target = str(raw_binding.get("target") or "")
            resolved_binding = _resolve_javascript_module_path(
                workspace,
                path,
                binding_target,
                record_paths,
            )
            if resolved_binding:
                javascript_bindings[str(alias)] = (
                    resolved_binding,
                    str(raw_binding.get("imported") or "*"),
                )
        for raw_call in record["calls"]:
            raise_if_deadline_expired()
            name = str(raw_call["name"])
            raw_caller = str(raw_call.get("caller") or "")
            caller = (
                f"{module or path}:{raw_caller}"
                if raw_caller
                else (module or path)
            )
            target = ""
            if record["language"] == "python":
                if name:
                    root_name, _, remainder = name.partition(".")
                    if root_name in aliases:
                        target = aliases[root_name]
                        if remainder:
                            target = f"{target}.{remainder}"
                    elif root_name == "self" and raw_call.get("owner_class"):
                        target = (
                            f"{module}.{raw_call['owner_class']}.{remainder}"
                            if remainder
                            else ""
                        )
                    elif module:
                        target = f"{module}.{name}"
                resolved = _resolve_python_target(
                    target,
                    module_name=module,
                    module_symbols=module_symbols,
                    module_files=py_modules,
                )
            else:
                resolved = _resolve_javascript_call(
                    name,
                    module_name=module or path,
                    caller=raw_caller,
                    owner_class=str(raw_call.get("owner_class") or ""),
                    bindings=javascript_bindings,
                    module_symbols=module_symbols,
                    records_by_path=records_by_path,
                )
            if len(calls_payload) < max_nodes:
                calls_payload.append(
                    {
                        "from": caller,
                        "call": name,
                        "path": path,
                        "line": raw_call["line"],
                        "call_kind": str(raw_call.get("call_kind") or "call"),
                        "resolved": bool(resolved),
                        "resolved_target": resolved,
                    }
                )
                if resolved:
                    edges.append(
                        {"from": caller, "to": resolved, "kind": "call"}
                    )
            else:
                truncated = True

    if len(edges) > max_nodes * 2 or len(external_imports) > max_nodes:
        truncated = True
    payload = {
        "root": root.relative_to(workspace).as_posix() if root != workspace else ".",
        "files": [
            {
                "path": record["path"],
                "language": record["language"],
                "module": record["module"],
                "symbol_count": len(record["symbols"]),
                "import_count": len(record["imports"]),
                "parse_error": record["parse_error"],
                "analysis_method": record.get("analysis_method") or "",
                "analysis_complete": bool(record.get("analysis_complete")),
                "limitations": list(record.get("limitations") or ()),
            }
            for record in records
        ],
        "symbols": symbols_payload,
        "imports": imports_payload,
        "calls": calls_payload,
        "edges": edges[: max_nodes * 2],
        "external_or_unresolved_imports": sorted(external_imports)[: max_nodes],
        "ignored_paths": ignored,
        "analysis_limitations": limitations,
        "limits": {
            "max_files": max_files,
            "max_nodes": max_nodes,
            "aggregate_bytes_limit": SOURCE_AGGREGATE_BYTES_LIMIT,
            "aggregate_bytes_scanned": aggregate_bytes,
        },
        "counts": {
            "files": len(records),
            "symbols": len(symbols_payload),
            "imports": len(imports_payload),
            "calls": len(calls_payload),
        },
        "truncated": truncated,
    }
    return {
        "kind": "source_graph",
        "status": "ok",
        "summary": (
            f"indexed {len(records)} source file(s), "
            f"{len(symbols_payload)} symbol(s), {len(imports_payload)} import(s)"
        ),
        "payload": payload,
    }


def build_source_graph_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return build_source_graph(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="whitebox-sourcegraph",
            domains=("whitebox", "source", "graph"),
            description=(
                "Bounded Python and JavaScript/TypeScript source relationship graph; "
                "Tree-sitter grammar parsing is used when the capabilities profile is "
                "installed, with an explicitly limited lexical fallback."
            ),
            capabilities=(
                descriptor(
                    "discovery.source.graph",
                    ("whitebox", "source", "graph"),
                    "Build a bounded source symbol/import/call graph for a workspace path. "
                    "Python uses the standard AST; JavaScript/TypeScript use Tree-sitter "
                    "grammar parsing when available and report any lexical fallback limits.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "extensions": {"type": "array", "required": False},
                        "max_files": {"type": "integer", "required": False, "minimum": 1, "maximum": 1000},
                        "max_nodes": {"type": "integer", "required": False, "minimum": 1, "maximum": 5000},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "discovery.source.graph": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            }
        },
    )
