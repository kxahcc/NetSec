from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import bounded_int, bounded_text, load_text_input
from agent.kernel.execution_limits import raise_if_deadline_expired


PROTO_TEXT_LIMIT = 4 * 1024 * 1024
PROTO_TOKEN_LIMIT = 250000
PROTO_NODE_LIMIT = 5000


def _proto_tokens(text: str) -> list[str]:
    tokens: list[str] = []
    index = 0
    while index < len(text):
        if len(tokens) > PROTO_TOKEN_LIMIT:
            raise CapabilityArgumentError("proto input exceeds token limit")
        if index % 4096 == 0:
            raise_if_deadline_expired()
        character = text[index]
        following = text[index + 1] if index + 1 < len(text) else ""
        if character.isspace():
            index += 1
            continue
        if character == "/" and following == "/":
            end = text.find("\n", index + 2)
            index = len(text) if end < 0 else end + 1
            continue
        if character == "/" and following == "*":
            end = text.find("*/", index + 2)
            if end < 0:
                raise CapabilityArgumentError("proto block comment is unterminated")
            index = end + 2
            continue
        if character in {'"', "'"}:
            quote = character
            end = index + 1
            escaped = False
            while end < len(text):
                current = text[end]
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == quote:
                    end += 1
                    break
                end += 1
            if end > len(text) or (end and text[end - 1] != quote):
                raise CapabilityArgumentError("proto string literal is unterminated")
            tokens.append(text[index:end])
            index = end
            continue
        if character.isalpha() or character == "_":
            end = index + 1
            while end < len(text) and (text[end].isalnum() or text[end] == "_"):
                end += 1
            tokens.append(text[index:end])
            index = end
            continue
        if character.isdigit() or (character == "-" and following.isdigit()):
            end = index + 1
            while end < len(text) and (text[end].isalnum() or text[end] in "._"):
                end += 1
            tokens.append(text[index:end])
            index = end
            continue
        if character in "{}()[];=,<>.+-:":
            tokens.append(character)
            index += 1
            continue
        raise CapabilityArgumentError(
            f"unsupported proto character near offset {index}"
        )
    return tokens


def _unquote(token: str) -> str:
    if token.startswith(("'", '"')):
        if token.startswith("'"):
            token = '"' + token[1:-1].replace('"', '\\"') + '"'
        try:
            return str(json.loads(token))
        except ValueError:
            return token[1:-1]
    return token


class _ProtoParser:
    def __init__(self, text: str, *, limit: int) -> None:
        self.tokens = _proto_tokens(text)
        self.position = 0
        self.limit = limit
        self.syntax = ""
        self.package = ""
        self.imports: list[dict[str, str]] = []
        self.services: list[dict[str, Any]] = []
        self.messages: list[dict[str, Any]] = []
        self.enums: list[dict[str, Any]] = []
        self.truncated = False
        self.progress_count = 0

    def peek(self) -> str | None:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def pop(self) -> str:
        self.progress_count += 1
        if self.progress_count % 4096 == 0:
            raise_if_deadline_expired()
        token = self.peek()
        if token is None:
            raise CapabilityArgumentError("unexpected end of proto input")
        self.position += 1
        return token

    def match(self, token: str) -> bool:
        if self.peek() == token:
            self.position += 1
            return True
        return False

    def expect(self, token: str) -> None:
        actual = self.pop()
        if actual != token:
            raise CapabilityArgumentError(
                f"proto parser expected {token}, found {actual}"
            )

    def _type_name(self) -> str:
        prefix = "." if self.match(".") else ""
        parts = [self.pop()]
        while self.match("."):
            parts.append(self.pop())
        return prefix + ".".join(parts)

    def _skip_balanced(self, opening: str, closing: str) -> None:
        self.expect(opening)
        depth = 1
        while depth:
            token = self.pop()
            if token == opening:
                depth += 1
            elif token == closing:
                depth -= 1

    def _skip_statement(self) -> None:
        paren = bracket = 0
        while self.peek() is not None:
            token = self.pop()
            if token == "(":
                paren += 1
            elif token == ")":
                paren = max(0, paren - 1)
            elif token == "[":
                bracket += 1
            elif token == "]":
                bracket = max(0, bracket - 1)
            elif token == "{" and paren == 0 and bracket == 0:
                self.position -= 1
                self._skip_balanced("{", "}")
                self.match(";")
                return
            elif token == ";" and paren == 0 and bracket == 0:
                return

    def _option_value(self) -> Any:
        token = self.peek()
        if token == "{":
            self.pop()
            mapping: dict[str, Any] = {}
            while self.peek() not in {None, "}"}:
                key = self.pop()
                if self.peek() == ":":
                    self.pop()
                value = self._option_value()
                mapping[key] = value
                self.match(",")
                self.match(";")
            self.expect("}")
            return mapping
        if token == "[":
            self.pop()
            values: list[Any] = []
            while self.peek() not in {None, "]"}:
                values.append(self._option_value())
                self.match(",")
            self.expect("]")
            return values
        if token == "{":
            return {}
        token = self.pop()
        if token in {"-", "+"}:
            return token + self.pop()
        if token.startswith(("'", '"')):
            return _unquote(token)
        if token.isdigit() or token.lstrip("-").isdigit():
            return int(token) if token.lstrip("-").isdigit() else token
        if token in {"true", "false"}:
            return token == "true"
        while self.match("."):
            token += "." + self.pop()
        return token

    def _parse_option(self) -> tuple[str, Any]:
        self.expect("option")
        if self.match("("):
            name = self._type_name()
            self.expect(")")
        else:
            name = self._type_name()
        self.expect("=")
        value = self._option_value()
        self.expect(";")
        return name, value

    def _skip_field_options(self) -> None:
        if self.peek() == "[":
            self._skip_balanced("[", "]")

    def _parse_field(self, oneof: str = "") -> dict[str, Any] | None:
        label = ""
        if self.peek() in {"optional", "required", "repeated"}:
            label = self.pop()
        if self.peek() == "map":
            self.pop()
            self.expect("<")
            key_type = self.pop()
            self.expect(",")
            value_type = self._type_name()
            self.expect(">")
            type_name = f"map<{key_type},{value_type}>"
            label = "map"
        else:
            type_name = self._type_name()
        name = self.pop()
        self.expect("=")
        number = self.pop()
        self._skip_field_options()
        self.expect(";")
        if len(self.messages) >= PROTO_NODE_LIMIT:
            self.truncated = True
            return None
        return {
            "name": bounded_text(name, 256),
            "number": bounded_text(number, 32),
            "type": bounded_text(type_name, 512),
            "label": bounded_text(oneof or label, 128),
        }

    def _parse_enum(self, prefix: str) -> None:
        name = self.pop()
        full_name = f"{prefix}.{name}" if prefix else name
        self.expect("{")
        values: list[dict[str, str]] = []
        while self.peek() not in {None, "}"}:
            token = self.peek() or ""
            if token in {"option", "reserved"}:
                self._skip_statement()
                continue
            if token == ";":
                self.pop()
                continue
            value_name = self.pop()
            self.expect("=")
            number = self.pop()
            self._skip_field_options()
            self.expect(";")
            if len(values) < self.limit:
                values.append({"name": bounded_text(value_name, 256), "number": bounded_text(number, 32)})
            else:
                self.truncated = True
        self.expect("}")
        if len(self.enums) < self.limit:
            self.enums.append({"name": bounded_text(name, 256), "full_name": bounded_text(full_name, 512), "values": values})
        else:
            self.truncated = True

    def _parse_message(self, prefix: str) -> None:
        name = self.pop()
        full_name = f"{prefix}.{name}" if prefix else name
        self.expect("{")
        fields: list[dict[str, Any]] = []
        while self.peek() not in {None, "}"}:
            token = self.peek() or ""
            if token == ";":
                self.pop()
            elif token == "message":
                self.pop()
                self._parse_message(full_name)
            elif token == "enum":
                self.pop()
                self._parse_enum(full_name)
            elif token == "oneof":
                self.pop()
                group = self.pop()
                self.expect("{")
                while self.peek() not in {None, "}"}:
                    if self.peek() == "option":
                        self._skip_statement()
                        continue
                    field = self._parse_field(oneof=f"oneof:{group}")
                    if field:
                        if len(fields) < self.limit:
                            fields.append(field)
                        else:
                            self.truncated = True
                self.expect("}")
            elif token in {"option", "reserved", "extensions"}:
                self._skip_statement()
            else:
                field = self._parse_field()
                if field:
                    if len(fields) < self.limit:
                        fields.append(field)
                    else:
                        self.truncated = True
        self.expect("}")
        if len(self.messages) < self.limit:
            self.messages.append({"name": bounded_text(name, 256), "full_name": bounded_text(full_name, 512), "fields": fields})
        else:
            self.truncated = True

    def _parse_rpc(self, service_name: str) -> dict[str, Any]:
        self.expect("rpc")
        name = self.pop()
        self.expect("(")
        client_streaming = self.match("stream")
        request_type = self._type_name()
        self.expect(")")
        self.expect("returns")
        self.expect("(")
        server_streaming = self.match("stream")
        response_type = self._type_name()
        self.expect(")")
        options: dict[str, Any] = {}
        if self.match("{"):
            while self.peek() not in {None, "}"}:
                if self.peek() == "option":
                    option_name, option_value = self._parse_option()
                    options[option_name] = option_value
                elif self.peek() == ";":
                    self.pop()
                else:
                    self._skip_statement()
            self.expect("}")
            self.match(";")
        else:
            self._skip_field_options()
            self.expect(";")
        http = options.get("google.api.http")
        http_annotation = http if isinstance(http, Mapping) else None
        return {
            "name": bounded_text(name, 256),
            "full_name": bounded_text(f"{service_name}.{name}", 512),
            "request_type": bounded_text(request_type, 512),
            "response_type": bounded_text(response_type, 512),
            "client_streaming": client_streaming,
            "server_streaming": server_streaming,
            "http": http_annotation,
            "option_names": sorted(bounded_text(key, 256) for key in options),
        }

    def _parse_service(self, prefix: str) -> None:
        self.expect("service")
        name = self.pop()
        full_name = f"{prefix}.{name}" if prefix else name
        self.expect("{")
        rpcs: list[dict[str, Any]] = []
        while self.peek() not in {None, "}"}:
            token = self.peek() or ""
            if token == "rpc":
                if len(rpcs) < self.limit:
                    rpcs.append(self._parse_rpc(full_name))
                else:
                    self.truncated = True
                    self._skip_statement()
            elif token == "option":
                self._skip_statement()
            elif token == ";":
                self.pop()
            else:
                self._skip_statement()
        self.expect("}")
        if len(self.services) < self.limit:
            self.services.append({"name": bounded_text(name, 256), "full_name": bounded_text(full_name, 512), "rpcs": rpcs})
        else:
            self.truncated = True

    def parse(self) -> None:
        while self.peek() is not None:
            token = self.peek()
            if token == ";":
                self.pop()
            elif token == "syntax":
                self.pop()
                self.expect("=")
                self.syntax = _unquote(self.pop())
                self.expect(";")
            elif token == "package":
                self.pop()
                self.package = self._type_name()
                self.expect(";")
            elif token == "import":
                self.pop()
                modifier = ""
                if self.peek() in {"public", "weak"}:
                    modifier = self.pop()
                path = _unquote(self.pop())
                self.expect(";")
                if len(self.imports) < self.limit:
                    self.imports.append({"path": bounded_text(path, 1024), "modifier": modifier})
                else:
                    self.truncated = True
            elif token == "service":
                self._parse_service(self.package)
            elif token == "message":
                self.pop()
                self._parse_message(self.package)
            elif token == "enum":
                self.pop()
                self._parse_enum(self.package)
            elif token in {"option", "extend"}:
                self._skip_statement()
            else:
                self._skip_statement()


def inspect_proto(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    text, source = load_text_input(
        arguments,
        workspace,
        max_bytes=PROTO_TEXT_LIMIT,
        label="gRPC proto",
    )
    limit = bounded_int(arguments, "limit", default=1000, minimum=1, maximum=PROTO_NODE_LIMIT)
    parser = _ProtoParser(text, limit=limit)
    parser.parse()
    rpc_count = sum(len(service["rpcs"]) for service in parser.services)
    return {
        "kind": "api_grpc_proto",
        "status": "ok",
        "summary": (
            f"proto defines {len(parser.services)} service(s), {rpc_count} RPC(s), "
            f"{len(parser.messages)} message(s) and {len(parser.enums)} enum(s)"
        ),
        "payload": {
            "source": source,
            "syntax": parser.syntax,
            "package": parser.package,
            "imports": parser.imports,
            "services": parser.services,
            "messages": parser.messages,
            "enums": parser.enums,
            "counts": {
                "services": len(parser.services),
                "rpcs": rpc_count,
                "messages": len(parser.messages),
                "enums": len(parser.enums),
            },
            "analysis_method": "proto_subset_parser",
            "limits": {"nodes": limit, "tokens": PROTO_TOKEN_LIMIT},
            "truncated": parser.truncated,
        },
    }
