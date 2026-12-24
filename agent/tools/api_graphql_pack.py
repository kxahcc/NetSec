from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import (
    bounded_int,
    descriptor,
    load_text_input,
)
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired


_TOP_LEVEL = {
    "schema",
    "type",
    "interface",
    "input",
    "enum",
    "union",
    "scalar",
    "directive",
    "extend",
}
_OPERATION_ROOTS = {
    "query": "Query",
    "mutation": "Mutation",
    "subscription": "Subscription",
}
_SDL_KINDS = {
    "type": "OBJECT",
    "interface": "INTERFACE",
    "input": "INPUT_OBJECT",
    "enum": "ENUM",
    "union": "UNION",
    "scalar": "SCALAR",
}


def _strip_comments(text: str) -> str:
    output: list[str] = []
    index = 0
    quote: str | None = None
    escaped = False
    while index < len(text):
        if index % 4096 == 0:
            raise_if_deadline_expired()
        character = text[index]
        if quote is not None:
            output.append(character)
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            index += 1
            continue
        if text.startswith('"""', index):
            end = text.find('"""', index + 3)
            if end < 0:
                output.append(text[index:])
                break
            output.append(text[index : end + 3])
            index = end + 3
            continue
        if character in {'"'}:
            quote = character
            output.append(character)
            index += 1
            continue
        if character == "#":
            while index < len(text) and text[index] not in "\r\n":
                index += 1
            continue
        output.append(character)
        index += 1
    return "".join(output)


def _tokenize(text: str) -> list[str]:
    source = _strip_comments(text)
    tokens: list[str] = []
    index = 0
    while index < len(source):
        if index % 4096 == 0:
            raise_if_deadline_expired()
        character = source[index]
        if character.isspace() or character == ",":
            index += 1
            continue
        if source.startswith('"""', index):
            end = source.find('"""', index + 3)
            if end < 0:
                raise CapabilityArgumentError("unterminated GraphQL block string")
            tokens.append(source[index : end + 3])
            index = end + 3
            continue
        if character == '"':
            end = index + 1
            escaped = False
            while end < len(source):
                current = source[end]
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == '"':
                    break
                end += 1
            if end >= len(source):
                raise CapabilityArgumentError("unterminated GraphQL string")
            tokens.append(source[index : end + 1])
            index = end + 1
            continue
        if (
            character in "_$"
            or character.isalpha()
            or character.isdigit()
            or (character == "-" and index + 1 < len(source) and source[index + 1].isdigit())
        ):
            end = index + 1
            while end < len(source):
                current = source[end]
                if current in "_$" or current.isalnum() or current in ".-":
                    end += 1
                else:
                    break
            tokens.append(source[index:end])
            index = end
            continue
        if character == "." and source.startswith("...", index):
            tokens.append("...")
            index += 3
            continue
        if character in "![](){}:@=|&":
            tokens.append(character)
            index += 1
            continue
        raise CapabilityArgumentError(
            f"unsupported GraphQL SDL character near offset {index}"
        )
    return tokens


class _SDLParser:
    def __init__(self, text: str, *, limit: int) -> None:
        self.tokens = _tokenize(text)
        self.index = 0
        self.limit = max(1, int(limit))
        self.truncated = False
        self.schema_directives: list[dict[str, Any]] = []
        self._pop_count = 0

    def peek(self) -> str | None:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def pop(self) -> str:
        self._pop_count += 1
        if self._pop_count % 4096 == 0:
            raise_if_deadline_expired()
        token = self.peek()
        if token is None:
            raise CapabilityArgumentError("unexpected end of GraphQL SDL")
        self.index += 1
        return token

    def expect(self, expected: str) -> None:
        actual = self.pop()
        if actual != expected:
            raise CapabilityArgumentError(
                f"GraphQL SDL expected {expected}, found {actual}"
            )

    def skip_description(self) -> None:
        while (self.peek() or "").startswith('"'):
            self.pop()

    def _parse_type(self) -> str:
        token = self.pop()
        if token == "[":
            value = f"[{self._parse_type()}]"
            self.expect("]")
        else:
            value = token
        if self.peek() == "!":
            self.pop()
            value += "!"
        return value

    def _skip_value(self) -> None:
        token = self.pop()
        if token == "[":
            depth = 1
            while depth:
                current = self.pop()
                depth += 1 if current == "[" else -1 if current == "]" else 0
        elif token == "{":
            depth = 1
            while depth:
                current = self.pop()
                depth += 1 if current == "{" else -1 if current == "}" else 0

    def _parse_directives(self) -> list[dict[str, Any]]:
        directives: list[dict[str, Any]] = []
        while self.peek() == "@":
            self.pop()
            name = self.pop()
            args: list[str] = []
            if self.peek() == "(":
                self.pop()
                depth = 1
                while depth:
                    token = self.pop()
                    if token == "(":
                        depth += 1
                    elif token == ")":
                        depth -= 1
                    if depth:
                        args.append(token)
            if len(args) > 64:
                self.truncated = True
            reason = ""
            for position, token in enumerate(args):
                if token == "reason" and position + 2 < len(args):
                    if args[position + 1] == ":" and args[position + 2].startswith('"'):
                        reason = _decode_string(args[position + 2])
            directives.append(
                {
                    "name": name,
                    "arguments": args[:64],
                    "arguments_truncated": len(args) > 64,
                    "reason": reason,
                }
            )
        if len(directives) > self.limit:
            self.truncated = True
        return directives

    def _parse_arguments(self) -> list[dict[str, Any]]:
        arguments: list[dict[str, Any]] = []
        if self.peek() != "(":
            return arguments
        self.pop()
        while self.peek() is not None and self.peek() != ")":
            self.skip_description()
            name = self.pop()
            self.expect(":")
            type_name = self._parse_type()
            default: str | None = None
            if self.peek() == "=":
                self.pop()
                token = self.peek()
                default = token
                self._skip_value()
            directives = self._parse_directives()
            if len(arguments) < self.limit:
                arguments.append(
                    {
                        "name": name,
                        "type": type_name,
                        "default": default,
                        "directives": directives[: self.limit],
                        "deprecated": any(
                            item["name"] == "deprecated" for item in directives
                        ),
                    }
                )
            else:
                self.truncated = True
        self.expect(")")
        return arguments

    def _parse_fields(self, kind: str) -> list[dict[str, Any]]:
        fields: list[dict[str, Any]] = []
        if self.peek() != "{":
            return fields
        self.pop()
        while self.peek() is not None and self.peek() != "}":
            self.skip_description()
            if self.peek() == "}":
                break
            name = self.pop()
            if kind == "enum":
                directives = self._parse_directives()
                if len(fields) < self.limit:
                    fields.append(
                        {
                            "name": name,
                            "directives": directives[: self.limit],
                            "deprecated": any(
                                item["name"] == "deprecated" for item in directives
                            ),
                            "reason": next(
                                (
                                    item["reason"]
                                    for item in directives
                                    if item["name"] == "deprecated"
                                ),
                                "",
                            ),
                        }
                    )
                else:
                    self.truncated = True
                continue
            arguments = self._parse_arguments() if kind != "input" else []
            self.expect(":")
            return_type = self._parse_type()
            default: str | None = None
            if self.peek() == "=":
                self.pop()
                default = self.peek()
                self._skip_value()
            directives = self._parse_directives()
            deprecated = next(
                (item for item in directives if item["name"] == "deprecated"),
                None,
            )
            if len(fields) < self.limit:
                fields.append(
                    {
                        "name": name,
                        "arguments": arguments,
                        "type": return_type,
                        "default": default,
                        "directives": directives[: self.limit],
                        "deprecated": deprecated is not None,
                        "reason": deprecated["reason"] if deprecated else "",
                    }
                )
            else:
                self.truncated = True
        self.expect("}")
        return fields

    def _parse_union_members(self) -> list[str]:
        members: list[str] = []
        if self.peek() != "=":
            return members
        self.pop()
        while self.peek() is not None and self.peek() not in _TOP_LEVEL:
            token = self.pop()
            if token != "|":
                if len(members) < self.limit:
                    members.append(token)
                else:
                    self.truncated = True
        return members

    def parse(self) -> tuple[dict[str, str], list[dict[str, Any]]]:
        roots: dict[str, str] = {}
        definitions: list[dict[str, Any]] = []
        while self.peek() is not None:
            self.skip_description()
            if self.peek() is None:
                break
            extended = False
            if self.peek() == "extend":
                self.pop()
                extended = True
            keyword = self.pop()
            if keyword == "schema":
                directives = self._parse_directives()
                self.schema_directives.extend(directives)
                if len(self.schema_directives) > self.limit:
                    self.schema_directives = self.schema_directives[: self.limit]
                    self.truncated = True
                if self.peek() == "{":
                    self.pop()
                    while self.peek() is not None and self.peek() != "}":
                        operation = self.pop()
                        self.expect(":")
                        roots[operation] = self.pop()
                    self.expect("}")
                elif not extended or not directives:
                    raise CapabilityArgumentError(
                        "GraphQL schema definition requires operation roots"
                    )
                continue
            if keyword == "directive":
                if extended:
                    raise CapabilityArgumentError(
                        "GraphQL directive definitions cannot be extended"
                    )
                self.expect("@")
                name = self.pop()
                arguments = self._parse_arguments()
                repeatable = False
                if self.peek() == "repeatable":
                    self.pop()
                    repeatable = True
                self.expect("on")
                locations: list[str] = []
                while self.peek() is not None and self.peek() not in _TOP_LEVEL:
                    token = self.pop()
                    if token == "|":
                        continue
                    if token not in {"_9"} and not token.replace("_", "").isalnum():
                        raise CapabilityArgumentError(
                            f"invalid GraphQL directive location: {token}"
                        )
                    if len(locations) < self.limit:
                        locations.append(token)
                    else:
                        self.truncated = True
                if not locations:
                    raise CapabilityArgumentError(
                        "GraphQL directive definition requires at least one location"
                    )
                definitions.append(
                    {
                        "name": name,
                        "kind": "DIRECTIVE",
                        "fields": [],
                        "members": [],
                        "arguments": arguments,
                        "locations": locations,
                        "repeatable": repeatable,
                    }
                )
                continue
            if keyword not in {"type", "interface", "input", "enum", "union", "scalar"}:
                raise CapabilityArgumentError(
                    f"unsupported GraphQL SDL definition: {keyword}"
                )
            name = self.pop()
            type_directives: list[dict[str, Any]] = []
            while self.peek() in {"implements", "@"}:
                if self.peek() == "implements":
                    self.pop()
                    while (
                        self.peek() is not None
                        and self.peek() not in {"@", "{", "="}
                        and self.peek() not in _TOP_LEVEL
                    ):
                        if self.pop() == "&":
                            continue
                else:
                    type_directives.extend(self._parse_directives())
            fields: list[dict[str, Any]] = []
            members: list[str] = []
            if keyword == "union":
                members = self._parse_union_members()
            elif keyword != "scalar":
                fields = self._parse_fields(keyword)
            kind = _SDL_KINDS[keyword]
            existing = next(
                (item for item in definitions if item["name"] == name),
                None,
            )
            if existing is not None and existing["kind"] == kind:
                existing["fields"].extend(fields)
                existing["members"].extend(members)
                existing["directives"].extend(type_directives)
                if len(existing["fields"]) > self.limit:
                    existing["fields"] = existing["fields"][: self.limit]
                    self.truncated = True
                if len(existing["members"]) > self.limit:
                    existing["members"] = existing["members"][: self.limit]
                    self.truncated = True
                if len(existing["directives"]) > self.limit:
                    existing["directives"] = existing["directives"][: self.limit]
                    self.truncated = True
            else:
                definitions.append(
                    {
                        "name": name,
                        "kind": kind,
                        "fields": fields,
                        "members": members,
                        "directives": type_directives[: self.limit],
                    }
                )
                if len(type_directives) > self.limit:
                    self.truncated = True
        return roots, definitions


def _decode_string(token: str) -> str:
    try:
        return str(json.loads(token))
    except (TypeError, ValueError):
        return token.strip('"')


def _type_ref(value: Mapping[str, Any] | None) -> str:
    if not isinstance(value, Mapping):
        return ""
    kind = str(value.get("kind") or "")
    name = str(value.get("name") or "")
    nested = _type_ref(value.get("ofType") if isinstance(value.get("ofType"), Mapping) else None)
    if kind == "NON_NULL":
        return f"{nested}!"
    if kind == "LIST":
        return f"[{nested}]"
    return name or nested


def _introspection_schema(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    candidate = payload.get("data") if isinstance(payload.get("data"), Mapping) else payload
    schema = candidate.get("__schema") if isinstance(candidate, Mapping) else None
    if not isinstance(schema, Mapping):
        raise CapabilityArgumentError("GraphQL JSON does not contain __schema")
    return schema


def _parse_introspection(payload: Mapping[str, Any], limit: int) -> dict[str, Any]:
    schema = _introspection_schema(payload)
    root_objects = {
        "query": schema.get("queryType"),
        "mutation": schema.get("mutationType"),
        "subscription": schema.get("subscriptionType"),
    }
    roots = {
        operation: str(value.get("name") or "")
        for operation, value in root_objects.items()
        if isinstance(value, Mapping) and value.get("name")
    }
    raw_types = [
        item for item in schema.get("types") or () if isinstance(item, Mapping)
    ]
    types: list[dict[str, Any]] = []
    operations: dict[str, list[dict[str, Any]]] = {
        "query": [],
        "mutation": [],
        "subscription": [],
    }
    deprecated: list[dict[str, str]] = []
    counts: dict[str, int] = {}
    truncated = False
    for raw in raw_types:
        name = str(raw.get("name") or "")
        if not name or name.startswith("__"):
            continue
        kind = str(raw.get("kind") or "")
        counts[kind] = counts.get(kind, 0) + 1
        type_record: dict[str, Any] = {"name": name, "kind": kind}
        if kind in {"OBJECT", "INTERFACE"}:
            fields: list[dict[str, Any]] = []
            raw_fields = [
                field
                for field in raw.get("fields") or ()
                if isinstance(field, Mapping)
            ]
            if len(raw_fields) > limit:
                truncated = True
            for field in raw_fields[:limit]:
                field_name = str(field.get("name") or "")
                raw_arguments = [
                    argument
                    for argument in field.get("args") or ()
                    if isinstance(argument, Mapping)
                ]
                if len(raw_arguments) > limit:
                    truncated = True
                record = {
                    "name": field_name,
                    "return_type": _type_ref(field.get("type")),
                    "arguments": [
                        {
                            "name": str(argument.get("name") or ""),
                            "type": _type_ref(argument.get("type")),
                            "default": argument.get("defaultValue"),
                        }
                        for argument in raw_arguments[:limit]
                    ],
                    "deprecated": bool(field.get("isDeprecated")),
                }
                if record["deprecated"]:
                    deprecated.append(
                        {
                            "owner": name,
                            "name": field_name,
                            "reason": str(field.get("deprecationReason") or ""),
                        }
                    )
                fields.append(record)
                for operation, root_name in roots.items():
                    if root_name == name:
                        if len(operations[operation]) < limit:
                            operations[operation].append(record)
                        else:
                            truncated = True
            type_record["fields"] = fields
        elif kind == "INPUT_OBJECT":
            raw_input_fields = [
                field
                for field in raw.get("inputFields") or ()
                if isinstance(field, Mapping)
            ]
            if len(raw_input_fields) > limit:
                truncated = True
            type_record["input_fields"] = [
                {
                    "name": str(field.get("name") or ""),
                    "type": _type_ref(field.get("type")),
                    "default": field.get("defaultValue"),
                }
                for field in raw_input_fields[:limit]
            ]
        elif kind == "ENUM":
            raw_values = [
                value
                for value in raw.get("enumValues") or ()
                if isinstance(value, Mapping)
            ]
            if len(raw_values) > limit:
                truncated = True
            type_record["enum_values"] = [
                {
                    "name": str(value.get("name") or ""),
                    "deprecated": bool(value.get("isDeprecated")),
                }
                for value in raw_values[:limit]
            ]
        types.append(type_record)
    if len(types) > limit or len(deprecated) > limit:
        truncated = True
    return {
        "format": "introspection_json",
        "roots": roots,
        "operations": operations,
        "types": types[:limit],
        "deprecated": deprecated[:limit],
        "counts": {
            "type_total": sum(counts.values()),
            "by_kind": counts,
        },
        "truncated": truncated,
    }


def _parse_sdl(text: str, limit: int) -> dict[str, Any]:
    parser = _SDLParser(text, limit=limit)
    roots, definitions = parser.parse()
    type_definitions = [item for item in definitions if item["kind"] != "DIRECTIVE"]
    directive_definitions = [item for item in definitions if item["kind"] == "DIRECTIVE"]
    roots = {
        operation: roots.get(operation, default)
        for operation, default in _OPERATION_ROOTS.items()
        if operation in roots or roots.get(operation, default) in {
            item["name"] for item in type_definitions
        }
    }
    operations: dict[str, list[dict[str, Any]]] = {
        "query": [],
        "mutation": [],
        "subscription": [],
    }
    deprecated: list[dict[str, str]] = []
    for definition in type_definitions:
        for field in definition["fields"]:
            if field.get("deprecated"):
                deprecated.append(
                    {
                        "owner": definition["name"],
                        "name": field["name"],
                        "reason": field.get("reason", ""),
                    }
                )
    by_name = {item["name"]: item for item in type_definitions}
    for operation, root_name in roots.items():
        root = by_name.get(root_name)
        if root is None:
            continue
        operations[operation] = [
            {
                "name": field["name"],
                "return_type": field.get("type", ""),
                "arguments": [
                    {
                        "name": argument["name"],
                        "type": argument["type"],
                        "default": argument.get("default"),
                    }
                    for argument in field.get("arguments") or ()
                ],
                "directives": field.get("directives") or [],
                "deprecated": bool(field.get("deprecated")),
            }
            for field in root["fields"][:limit]
        ]
    counts: dict[str, int] = {}
    normalized_types: list[dict[str, Any]] = []
    for definition in type_definitions:
        counts[definition["kind"]] = counts.get(definition["kind"], 0) + 1
        type_record: dict[str, Any] = {
            "name": definition["name"],
            "kind": definition["kind"],
            "directives": definition.get("directives") or [],
        }
        if definition["kind"] in {"OBJECT", "INTERFACE"}:
            type_record["fields"] = [
                {
                    "name": field["name"],
                    "return_type": field.get("type", ""),
                    "arguments": field.get("arguments") or [],
                    "directives": field.get("directives") or [],
                    "deprecated": bool(field.get("deprecated")),
                }
                for field in definition["fields"][:limit]
            ]
        elif definition["kind"] == "INPUT_OBJECT":
            type_record["input_fields"] = [
                {
                    "name": field["name"],
                    "type": field.get("type", ""),
                    "default": field.get("default"),
                    "directives": field.get("directives") or [],
                    "deprecated": bool(field.get("deprecated")),
                }
                for field in definition["fields"][:limit]
            ]
        elif definition["kind"] == "ENUM":
            type_record["enum_values"] = [
                {
                    "name": field["name"],
                    "directives": field.get("directives") or [],
                    "deprecated": bool(field.get("deprecated")),
                    "reason": field.get("reason", ""),
                }
                for field in definition["fields"][:limit]
            ]
        elif definition["kind"] == "UNION":
            type_record["members"] = definition["members"][:limit]
        normalized_types.append(type_record)
    directive_rows = [
        {
            "name": item["name"],
            "arguments": item.get("arguments") or [],
            "locations": item.get("locations") or [],
            "repeatable": bool(item.get("repeatable")),
        }
        for item in directive_definitions[:limit]
    ]
    truncated = (
        parser.truncated
        or len(type_definitions) > limit
        or len(deprecated) > limit
        or len(directive_definitions) > limit
    )
    return {
        "format": "sdl",
        "roots": roots,
        "schema_directives": parser.schema_directives[:limit],
        "operations": operations,
        "types": normalized_types[:limit],
        "directives": directive_rows,
        "deprecated": deprecated[:limit],
        "counts": {
            "type_total": len(type_definitions),
            "directive_total": len(directive_definitions),
            "by_kind": counts,
        },
        "truncated": truncated,
    }


def api_graphql_inspect(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    text, source = load_text_input(arguments, workspace, label="GraphQL schema")
    limit = bounded_int(arguments, "limit", default=200, minimum=1, maximum=500)
    stripped = text.lstrip()
    if not stripped:
        raise CapabilityArgumentError("GraphQL schema input is empty")
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if isinstance(parsed, Mapping):
        model = _parse_introspection(parsed, limit)
    else:
        model = _parse_sdl(text, limit)
    model["source"] = source
    return {
        "kind": "api_graphql_schema",
        "status": "ok",
        "summary": (
            f"GraphQL schema: {len(model['operations']['query'])} query, "
            f"{len(model['operations']['mutation'])} mutation, "
            f"{len(model['operations']['subscription'])} subscription operation(s)"
        ),
        "payload": model,
    }


def build_api_graphql_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return api_graphql_inspect(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="api-graphql",
            domains=("api", "graphql", "schema"),
            description="GraphQL SDL and introspection schema analysis.",
            capabilities=(
                descriptor(
                    "api.graphql.inspect",
                    ("api", "graphql", "schema"),
                    "Parse GraphQL SDL or introspection JSON into operations, types, arguments and deprecation metadata.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": 500},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "api.graphql.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            }
        },
    )
