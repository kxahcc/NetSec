"""Tree-sitter-backed JavaScript/TypeScript source graph extraction."""

from __future__ import annotations

import importlib
import re
from pathlib import Path
from typing import Any

from agent.kernel.execution_limits import raise_if_deadline_expired


_TREE_NODE_LIMIT = 100_000
_FUNCTION_NODE_TYPES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "arrow_function",
    }
)
_CLASS_NODE_TYPES = frozenset({"class_declaration", "class"})
_SIMPLE_NAME_NODE_TYPES = frozenset(
    {
        "identifier",
        "property_identifier",
        "private_property_identifier",
        "shorthand_property_identifier",
        "shorthand_property_identifier_pattern",
        "type_identifier",
    }
)
_SIMPLE_CALLEE_NODE_TYPES = frozenset(
    {
        "identifier",
        "member_expression",
        "property_identifier",
        "private_property_identifier",
        "this",
    }
)
_DEFAULT_EXPORT = re.compile(r"^\s*export\s+default\b")
_SIMPLE_CALLEE = re.compile(
    r"^(?:this|[A-Za-z_$][A-Za-z0-9_$]*)(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*$"
)


def _node_text(node: Any) -> str:
    raw = getattr(node, "text", b"")
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw or "")


def _line(node: Any) -> int:
    point = node.start_point
    return int(getattr(point, "row", point[0])) + 1


def _end_line(node: Any) -> int:
    point = node.end_point
    return int(getattr(point, "row", point[0])) + 1


def _children(node: Any) -> tuple[Any, ...]:
    return tuple(getattr(node, "named_children", ()) or ())


def _field(node: Any, name: str) -> Any | None:
    child = getattr(node, "child_by_field_name", lambda _name: None)(name)
    return child if child is not None else None


def _first_named(node: Any, *types: str) -> Any | None:
    for child in _children(node):
        if not types or child.type in types:
            return child
    return None


def _string_literal_value(node: Any | None) -> str:
    if node is None:
        return ""
    raw = _node_text(node).strip()
    if len(raw) < 2 or raw[0] != raw[-1] or raw[0] not in {"'", '"', "`"}:
        return ""
    if raw[0] == "`" and "${" in raw:
        return ""
    value = raw[1:-1]
    return (
        value.replace("\\\\", "\\")
        .replace("\\'", "'")
        .replace('\\"', '"')
        .replace("\\`", "`")
    )


def _identifier_name(node: Any | None) -> str:
    if node is None:
        return ""
    if node.type in _SIMPLE_NAME_NODE_TYPES:
        return _node_text(node).strip()
    nested = _first_named(node, *_SIMPLE_NAME_NODE_TYPES, "identifier")
    return _node_text(nested).strip() if nested is not None else ""


def _unwrap_expression(node: Any | None) -> Any | None:
    current = node
    while current is not None and current.type in {
        "parenthesized_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
    }:
        next_node = _field(current, "expression") or _first_named(current)
        if next_node is None or next_node is current:
            break
        current = next_node
    return current


def _callee_name(node: Any | None) -> str:
    current = _unwrap_expression(node)
    if current is None:
        return ""
    if current.type in {"identifier", "property_identifier", "this"}:
        return _node_text(current).strip()
    if current.type == "member_expression":
        owner = _callee_name(_field(current, "object"))
        member = _identifier_name(_field(current, "property"))
        if owner and member and _SIMPLE_CALLEE.fullmatch(f"{owner}.{member}"):
            return f"{owner}.{member}"
    return ""


def _first_argument(arguments: Any | None) -> Any | None:
    if arguments is None:
        return None
    for child in _children(arguments):
        if child.type in {"comment", "line_comment", "block_comment"}:
            continue
        return child
    return None


def _parser_for_suffix(suffix: str) -> tuple[str, str]:
    mapping = {
        ".js": ("javascript", "javascript_tree_sitter"),
        ".jsx": ("javascript", "javascript_tree_sitter"),
        ".mjs": ("javascript", "javascript_tree_sitter"),
        ".cjs": ("javascript", "javascript_tree_sitter"),
        ".ts": ("typescript", "typescript_tree_sitter"),
        ".mts": ("typescript", "typescript_tree_sitter"),
        ".cts": ("typescript", "typescript_tree_sitter"),
        ".tsx": ("tsx", "tsx_tree_sitter"),
    }
    return mapping.get(suffix.casefold(), ("javascript", "javascript_tree_sitter"))


def source_language_for_suffix(suffix: str) -> str:
    language, _method = _parser_for_suffix(suffix)
    return "typescript" if language in {"typescript", "tsx"} else "javascript"


class _AstBuilder:
    def __init__(self, *, max_nodes: int) -> None:
        self.max_nodes = max_nodes
        self.symbols: list[dict[str, Any]] = []
        self.imports: list[dict[str, Any]] = []
        self.calls: list[dict[str, Any]] = []
        self.bindings: dict[str, dict[str, str]] = {}
        self.default_export = ""
        self.truncated = False
        self.limitations: list[str] = []
        self._nodes_visited = 0

    def build(self, root: Any) -> None:
        self._visit(root)

    def _limit(self, collection: list[Any]) -> bool:
        if len(collection) < self.max_nodes:
            return False
        self.truncated = True
        limitation = "JavaScript/TypeScript graph extraction reached max_nodes"
        if limitation not in self.limitations:
            self.limitations.append(limitation)
        return True

    def _symbol(
        self,
        name: str,
        kind: str,
        node: Any,
        *,
        prefix: str = "",
    ) -> str:
        qualname = f"{prefix}.{name}" if prefix else name
        if self._limit(self.symbols):
            return qualname
        self.symbols.append(
            {
                "qualname": qualname,
                "name": name,
                "kind": kind,
                "line": _line(node),
                "end_line": _end_line(node),
            }
        )
        return qualname

    def _import(
        self,
        *,
        target: str,
        kind: str,
        alias: str,
        imported: str,
        node: Any,
    ) -> None:
        target = target.strip()
        if not target or self._limit(self.imports):
            return
        self.imports.append(
            {
                "target": target,
                "kind": kind,
                "alias": alias,
                "imported": imported,
                "line": _line(node),
            }
        )
        if alias:
            self.bindings[alias] = {"target": target, "imported": imported or "*"}

    def _call(
        self,
        name: str,
        node: Any,
        *,
        caller: str,
        owner_class: str,
        call_kind: str = "call",
    ) -> None:
        if not name or not _SIMPLE_CALLEE.fullmatch(name) or self._limit(self.calls):
            return
        self.calls.append(
            {
                "name": name,
                "line": _line(node),
                "caller": caller,
                "owner_class": owner_class,
                "call_kind": call_kind,
            }
        )

    def _binding_names(self, pattern: Any | None) -> list[tuple[str, str]]:
        if pattern is None:
            return []
        if pattern.type == "identifier":
            return [(_node_text(pattern), "*")]
        if pattern.type != "object_pattern":
            return []
        bindings: list[tuple[str, str]] = []
        for child in _children(pattern):
            if child.type == "pair_pattern":
                imported = _identifier_name(_field(child, "key"))
                local = _identifier_name(_field(child, "value"))
                if imported and local:
                    bindings.append((local, imported))
            elif child.type == "shorthand_property_identifier_pattern":
                name = _node_text(child)
                bindings.append((name, name))
            elif child.type == "object_assignment_pattern":
                local = _identifier_name(_first_named(child, "identifier"))
                if local:
                    bindings.append((local, local))
        return bindings

    def _consume_require(self, node: Any, pattern: Any | None) -> bool:
        function = _field(node, "function")
        if function is None or function.type not in {"identifier", "import"}:
            return False
        callee = "import" if function.type == "import" else _node_text(function)
        if callee not in {"require", "import"}:
            return False
        target = _string_literal_value(_first_argument(_field(node, "arguments")))
        if not target:
            return False
        kind = "require" if callee == "require" else "dynamic_import"
        bindings = self._binding_names(pattern) if pattern is not None else []
        if bindings:
            for alias, imported in bindings:
                self._import(
                    target=target,
                    kind=kind,
                    alias=alias,
                    imported=imported,
                    node=node,
                )
        else:
            self._import(
                target=target,
                kind=kind,
                alias=_identifier_name(pattern),
                imported="*",
                node=node,
            )
        return True

    def _visit_function(
        self,
        node: Any,
        *,
        prefix: str,
        owner_class: str,
        caller: str,
        name: str,
        allow_this: bool,
    ) -> None:
        qualname = self._symbol(name, "function", node, prefix=prefix) if name else caller
        body = _field(node, "body")
        if body is not None:
            self._visit(
                body,
                prefix=qualname,
                owner_class=owner_class,
                caller=qualname,
                allow_this=allow_this and node.type == "arrow_function",
            )

    def _visit_class(
        self,
        node: Any,
        *,
        prefix: str,
        name: str,
        caller: str,
    ) -> None:
        qualname = self._symbol(name, "class", node, prefix=prefix) if name else ""
        body = _field(node, "body")
        if body is not None:
            self._visit(
                body,
                prefix=qualname or prefix,
                owner_class=qualname or prefix,
                caller=caller,
                allow_this=bool(qualname or prefix),
            )

    def _visit_import(self, node: Any) -> None:
        source = _string_literal_value(_field(node, "source"))
        if not source:
            return
        clause = _first_named(node, "import_clause")
        if clause is None:
            self._import(
                target=source,
                kind="import",
                alias="",
                imported="",
                node=node,
            )
            return
        for child in _children(clause):
            if child.type == "identifier":
                alias = _node_text(child)
                self._import(
                    target=source,
                    kind="import",
                    alias=alias,
                    imported="default",
                    node=node,
                )
            elif child.type == "namespace_import":
                alias = _identifier_name(_first_named(child, "identifier"))
                self._import(
                    target=source,
                    kind="import",
                    alias=alias,
                    imported="*",
                    node=node,
                )
            elif child.type == "named_imports":
                for specifier in _children(child):
                    if specifier.type != "import_specifier":
                        continue
                    imported = _identifier_name(_field(specifier, "name"))
                    alias = _identifier_name(_field(specifier, "alias")) or imported
                    self._import(
                        target=source,
                        kind="import",
                        alias=alias,
                        imported=imported,
                        node=node,
                    )

    def _visit_export(self, node: Any) -> None:
        is_default = bool(_DEFAULT_EXPORT.match(_node_text(node)))
        source = _string_literal_value(_field(node, "source"))
        if source:
            clause = _first_named(node, "export_clause")
            if clause is None:
                self._import(
                    target=source,
                    kind="export_all",
                    alias="",
                    imported="*",
                    node=node,
                )
                return
            for specifier in _children(clause):
                if specifier.type != "export_specifier":
                    continue
                imported = _identifier_name(_field(specifier, "name"))
                alias = _identifier_name(_field(specifier, "alias")) or imported
                self._import(
                    target=source,
                    kind="export_from",
                    alias=alias,
                    imported=imported,
                    node=node,
                )
            return
        declaration = _field(node, "declaration")
        if declaration is not None:
            if is_default:
                name_node = _field(declaration, "name")
                if name_node is None and declaration.type in {"lexical_declaration", "variable_declaration"}:
                    declarator = _first_named(declaration, "variable_declarator")
                    name_node = _field(declarator, "name") if declarator is not None else None
                self.default_export = _identifier_name(name_node)
            self._visit(declaration)
            return
        value = _field(node, "value")
        if value is None:
            return
        if is_default:
            if value.type in {"function_expression", "arrow_function"}:
                self.default_export = "default"
                self._visit_function(
                    value,
                    prefix="",
                    owner_class="",
                    caller="default",
                    name="default",
                    allow_this=False,
                )
                return
            if value.type == "class":
                self.default_export = "default"
                self._visit_class(value, prefix="", name="default", caller="")
                return
            if value.type == "identifier":
                self.default_export = _node_text(value)
                return
        self._visit(value)

    def _visit(self, node: Any, *, prefix: str = "", owner_class: str = "", caller: str = "", allow_this: bool = False) -> None:
        self._nodes_visited += 1
        if self._nodes_visited > _TREE_NODE_LIMIT:
            self.truncated = True
            limitation = "JavaScript/TypeScript AST traversal node limit reached"
            if limitation not in self.limitations:
                self.limitations.append(limitation)
            return
        if self._nodes_visited % 256 == 0:
            raise_if_deadline_expired()

        node_type = node.type
        if node_type == "import_statement":
            self._visit_import(node)
            return
        if node_type == "export_statement":
            self._visit_export(node)
            return
        if node_type in _FUNCTION_NODE_TYPES:
            name = _identifier_name(_field(node, "name"))
            if name:
                self._visit_function(
                    node,
                    prefix=prefix,
                    owner_class=owner_class,
                    caller=caller,
                    name=name,
                    allow_this=False,
                )
            else:
                body = _field(node, "body")
                if body is not None:
                    self._visit(
                        body,
                        prefix=prefix,
                        owner_class=owner_class,
                        caller=caller,
                        allow_this=allow_this and node_type == "arrow_function",
                    )
            return
        if node_type in _CLASS_NODE_TYPES:
            self._visit_class(
                node,
                prefix=prefix,
                name=_identifier_name(_field(node, "name")),
                caller=caller,
            )
            return
        if node_type == "method_definition" and owner_class:
            name = _identifier_name(_field(node, "name"))
            qualname = self._symbol(name, "method", node, prefix=owner_class) if name else caller
            body = _field(node, "body")
            if body is not None:
                self._visit(
                    body,
                    prefix=qualname,
                    owner_class=owner_class,
                    caller=qualname,
                    allow_this=True,
                )
            return
        if node_type in {"public_field_definition", "field_definition"} and owner_class:
            name = _identifier_name(_field(node, "name"))
            value = _unwrap_expression(_field(node, "value"))
            if value is not None and value.type in {"arrow_function", "function_expression"} and name:
                qualname = self._symbol(name, "method", node, prefix=owner_class)
                body = _field(value, "body")
                if body is not None:
                    self._visit(
                        body,
                        prefix=qualname,
                        owner_class=owner_class,
                        caller=qualname,
                        allow_this=value.type == "arrow_function",
                    )
                return
            if value is not None:
                self._visit(
                    value,
                    prefix=prefix,
                    owner_class=owner_class,
                    caller=caller,
                    allow_this=allow_this,
                )
            return
        if node_type == "variable_declarator":
            name_node = _field(node, "name")
            value = _unwrap_expression(_field(node, "value"))
            if value is not None and self._consume_require(value, name_node):
                return
            if value is not None and value.type in {"arrow_function", "function_expression"}:
                name = _identifier_name(name_node)
                if name:
                    self._visit_function(
                        value,
                        prefix=prefix,
                        owner_class=owner_class,
                        caller=caller,
                        name=name,
                        allow_this=allow_this and value.type == "arrow_function",
                    )
                    return
            if value is not None and value.type in _CLASS_NODE_TYPES:
                name = _identifier_name(name_node)
                if name:
                    self._visit_class(
                        value,
                        prefix=prefix,
                        name=name,
                        caller=caller,
                    )
                    return
            if value is not None:
                self._visit(
                    value,
                    prefix=prefix,
                    owner_class=owner_class,
                    caller=caller,
                    allow_this=allow_this,
                )
            return
        if node_type == "call_expression":
            if self._consume_require(node, None):
                return
            function = _field(node, "function")
            name = _callee_name(function)
            self._call(
                name,
                node,
                caller=caller,
                owner_class=owner_class if allow_this else "",
            )
            if function is not None and function.type not in _SIMPLE_CALLEE_NODE_TYPES:
                self._visit(
                    function,
                    prefix=prefix,
                    owner_class=owner_class,
                    caller=caller,
                    allow_this=allow_this,
                )
            arguments = _field(node, "arguments")
            if arguments is not None:
                self._visit(
                    arguments,
                    prefix=prefix,
                    owner_class=owner_class,
                    caller=caller,
                    allow_this=allow_this,
                )
            return
        if node_type == "new_expression":
            constructor = _field(node, "constructor")
            self._call(
                _callee_name(constructor),
                node,
                caller=caller,
                owner_class=owner_class if allow_this else "",
                call_kind="new",
            )
            arguments = _field(node, "arguments")
            if arguments is not None:
                self._visit(
                    arguments,
                    prefix=prefix,
                    owner_class=owner_class,
                    caller=caller,
                    allow_this=allow_this,
                )
            return
        if node_type in {"interface_declaration", "type_alias_declaration", "enum_declaration"}:
            name = _identifier_name(_field(node, "name"))
            if name:
                kind = "enum" if node_type == "enum_declaration" else "type"
                self._symbol(name, kind, node, prefix=prefix)
            return
        for child in _children(node):
            self._visit(
                child,
                prefix=prefix,
                owner_class=owner_class,
                caller=caller,
                allow_this=allow_this,
            )


def parse_javascript_tree_sitter(
    path: Path,
    workspace: Path,
    text: str,
    *,
    max_nodes: int = 2_000,
) -> tuple[dict[str, Any] | None, str]:
    """Parse one JavaScript/TypeScript file with the optional grammar package.

    Returns ``(record, "")`` when parsing ran. When the optional dependency is
    unavailable or the parser cannot be loaded, returns ``(None, reason)`` so
    the caller can use the explicitly limited lexical fallback.
    """

    parser_language, analysis_method = _parser_for_suffix(path.suffix)
    try:
        language_pack = importlib.import_module("tree_sitter_language_pack")
        get_parser = getattr(language_pack, "get_parser", None)
        if callable(get_parser):
            parser = get_parser(parser_language)
        else:
            get_language = getattr(language_pack, "get_language", None)
            if not callable(get_language):
                raise AttributeError(
                    "tree_sitter_language_pack exposes neither get_parser nor get_language"
                )
            tree_sitter = importlib.import_module("tree_sitter")
            parser = tree_sitter.Parser(get_language(parser_language))
    except (ImportError, ModuleNotFoundError) as exc:
        return None, f"optional tree_sitter_language_pack is unavailable: {type(exc).__name__}"
    except Exception as exc:  # noqa: BLE001 - optional parser boundary must fall back honestly
        return None, (
            f"tree-sitter parser {parser_language} could not be loaded: "
            f"{type(exc).__name__}: {exc}"
        )

    try:
        tree = parser.parse(text.encode("utf-8", errors="replace"))
    except Exception as exc:  # noqa: BLE001 - malformed parser input must not crash capability
        return None, f"tree-sitter parse failed: {type(exc).__name__}: {exc}"

    root = tree.root_node
    builder = _AstBuilder(max_nodes=max(1, int(max_nodes)))
    traversal_error = ""
    try:
        builder.build(root)
    except RecursionError:
        builder.truncated = True
        traversal_error = "tree-sitter AST traversal hit Python recursion limit"
        builder.limitations.append(traversal_error)

    has_error = bool(getattr(root, "has_error", False))
    limitations = list(builder.limitations)
    limitations.append(
        "JavaScript/TypeScript type inference, bundler path aliases and dynamic member targets are not resolved"
    )
    if has_error:
        limitations.append("tree-sitter reported syntax errors; valid nodes were still indexed")
    relative = path.relative_to(workspace).as_posix()
    return (
        {
            "path": relative,
            "language": source_language_for_suffix(path.suffix),
            "module": relative,
            "imports": builder.imports,
            "aliases": {},
            "js_bindings": builder.bindings,
            "default_export": builder.default_export,
            "symbols": builder.symbols,
            "calls": builder.calls,
            "parse_error": (
                "SyntaxError: tree-sitter detected parse errors" if has_error else ""
            ),
            "analysis_method": analysis_method,
            "analysis_complete": not has_error and not traversal_error and not builder.truncated,
            "limitations": limitations,
            "truncated": builder.truncated,
        },
        "",
    )


__all__ = [
    "parse_javascript_tree_sitter",
    "source_language_for_suffix",
]
