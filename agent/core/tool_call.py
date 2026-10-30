from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from agent.core.models import ToolCall


CONTROL_ACTION_NAMES = {"continue", "phase_change", "request_human_gate", "report", "stop"}
_EXTERNAL_MCP_PROVIDER_PREFIX = "external_mcp__"
_NATIVE_PROVIDER_PREFIX = "native__"
_HASHED_PROVIDER_ALIAS_PREFIX = "h_"
_PROVIDER_FUNCTION_NAME_LIMIT = 64
_PROVIDER_ALIASES: dict[str, str] = {}
_PROVIDER_ALIASES_BY_TOOL_ID: dict[str, str] = {}


def _encode_provider_component(value: str) -> str:
    """Percent-style encode bytes using only the function-name safe alphabet."""

    encoded: list[str] = []
    for byte in value.encode("utf-8"):
        character = chr(byte)
        if character.isascii() and (character.isalnum() or character == "-"):
            encoded.append(character)
        else:
            encoded.append(f"_{byte:02x}")
    return "".join(encoded)


def _decode_provider_component(value: str) -> str | None:
    decoded = bytearray()
    index = 0
    while index < len(value):
        character = value[index]
        if character != "_":
            if not character.isascii() or not (character.isalnum() or character == "-"):
                return None
            decoded.extend(character.encode("ascii"))
            index += 1
            continue
        if index + 2 >= len(value):
            return None
        try:
            decoded.append(int(value[index + 1 : index + 3], 16))
        except ValueError:
            return None
        index += 3
    try:
        return decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _remember_provider_alias(alias: str, tool_id: str) -> str:
    _PROVIDER_ALIASES[alias] = tool_id
    _PROVIDER_ALIASES_BY_TOOL_ID[tool_id] = alias
    return alias


def _hashed_provider_alias(prefix: str, tool_id: str) -> str:
    existing = _PROVIDER_ALIASES_BY_TOOL_ID.get(tool_id)
    if existing:
        return existing
    digest = hashlib.sha256(tool_id.encode("utf-8")).hexdigest()[:32]
    return _remember_provider_alias(
        f"{prefix}{_HASHED_PROVIDER_ALIAS_PREFIX}{digest}",
        tool_id,
    )


def provider_tool_function_name(tool_id: str) -> str:
    """Encode an internal tool id for strict provider function-name grammars."""

    value = str(tool_id or "").strip()
    if value.startswith("external_mcp:"):
        server_id, separator, tool_name = value.removeprefix("external_mcp:").partition(":")
        if not separator or not server_id or not tool_name:
            return _hashed_provider_alias(_EXTERNAL_MCP_PROVIDER_PREFIX, value)
        alias = (
            _EXTERNAL_MCP_PROVIDER_PREFIX
            + _encode_provider_component(server_id)
            + "__"
            + _encode_provider_component(tool_name)
        )
        if len(alias) <= _PROVIDER_FUNCTION_NAME_LIMIT:
            return _remember_provider_alias(alias, value)
        return _hashed_provider_alias(_EXTERNAL_MCP_PROVIDER_PREFIX, value)
    if re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", value):
        return value
    encoded = _NATIVE_PROVIDER_PREFIX + _encode_provider_component(value)
    if len(encoded) <= _PROVIDER_FUNCTION_NAME_LIMIT:
        return _remember_provider_alias(encoded, value)
    return _hashed_provider_alias(_NATIVE_PROVIDER_PREFIX, value)


def internal_tool_id_from_function_name(function_name: str) -> str:
    """Decode a provider-safe function name back to its internal tool id."""

    value = str(function_name or "").strip()
    remembered = _PROVIDER_ALIASES.get(value)
    if remembered:
        return remembered
    if value.startswith(_EXTERNAL_MCP_PROVIDER_PREFIX):
        server_id, separator, tool_name = value.removeprefix(
            _EXTERNAL_MCP_PROVIDER_PREFIX
        ).partition("__")
        if not separator or not server_id or not tool_name:
            return value
        decoded_server_id = _decode_provider_component(server_id)
        decoded_tool_name = _decode_provider_component(tool_name)
        if decoded_server_id is None or decoded_tool_name is None:
            return value
        return f"external_mcp:{decoded_server_id}:{decoded_tool_name}"
    if value.startswith(_NATIVE_PROVIDER_PREFIX):
        decoded = _decode_provider_component(
            value.removeprefix(_NATIVE_PROVIDER_PREFIX)
        )
        return decoded if decoded is not None else value
    return value


def tool_call_function_name(raw_tool_call: dict[str, Any]) -> str:
    function = raw_tool_call.get("function") or {}
    return internal_tool_id_from_function_name(str(function.get("name") or ""))


def tool_call_arguments(raw_tool_call: dict[str, Any]) -> dict[str, Any]:
    function = raw_tool_call.get("function") or {}
    raw_arguments = function.get("arguments") or "{}"
    if isinstance(raw_arguments, str):
        try:
            parsed = json.loads(raw_arguments)
        except json.JSONDecodeError:
            try:
                return parse_tool_arguments_lenient(raw_arguments)
            except ValueError as repaired_exc:
                raise ValueError(f"Tool call arguments are not valid JSON: {raw_arguments}") from repaired_exc
        if not isinstance(parsed, dict):
            raise ValueError(f"Tool call arguments must decode to an object: {raw_arguments}")
        return parsed
    if isinstance(raw_arguments, dict):
        return dict(raw_arguments)
    raise ValueError(f"Unsupported tool call arguments: {raw_arguments!r}")


def parse_control_action(text: Any) -> str | None:
    if text is None:
        return None
    if not isinstance(text, str):
        text = str(text)
    stripped = text.strip()
    if not stripped:
        return None
    if stripped in CONTROL_ACTION_NAMES:
        return stripped
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    action = str(payload.get("action") or "").strip()
    if action in CONTROL_ACTION_NAMES:
        return action
    return None


def parse_tool_arguments_lenient(raw_arguments: Any) -> dict[str, Any]:
    """Decode model-supplied tool arguments with small JSON repair tolerance.

    The primary DeepSeek function-calling path should already provide valid
    JSON. This helper is for the dynamic `tool_call` wrapper, where the model
    may nest another JSON string or use a near-JSON object while recovering from
    earlier feedback.
    """

    if raw_arguments is None:
        return {}
    if isinstance(raw_arguments, dict):
        return dict(raw_arguments)
    if isinstance(raw_arguments, str):
        text = raw_arguments.strip()
        if not text:
            return {}
        for candidate in _argument_json_candidates(text):
            try:
                parsed = json.loads(candidate)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return dict(parsed)
            raise ValueError(f"Tool arguments JSON must decode to an object: {raw_arguments}")
        raise ValueError(_invalid_json_message(raw_arguments))
    raise ValueError(f"Unsupported tool arguments: {raw_arguments!r}")


def _invalid_json_message(raw_arguments: Any) -> str:
    text = str(raw_arguments)
    position_hint = _json_error_position_hint(text)
    hint = (
        "Tool arguments are not valid JSON. Return compact JSON only. "
        "Do not inline multiline Python, PowerShell, shell scripts, or payloads inside a JSON string; "
        "write multiline code with local_file_write_artifact, then execute the saved artifact with "
        "kali_bash_exec, python_probe_runner, local_shell_command, or target_shell_command. "
        "If a shell command must contain double quotes, backslashes, or newlines, JSON-escape them, use single quotes "
        "inside the shell command where possible, or pass a script_ref/artifact path. Common causes include unescaped "
        "double quotes in command=..., raw newlines inside a JSON string, truncated JSON, or wrapping the nested tool "
        "arguments in the wrong outer object."
    )
    preview = text[:1000] + ("...[truncated]" if len(text) > 1000 else "")
    return f"{hint} {position_hint} Raw arguments preview: {preview}".strip()


def _json_error_position_hint(text: str) -> str:
    try:
        json.loads(text)
    except json.JSONDecodeError as exc:
        start = max(0, exc.pos - 120)
        end = min(len(text), exc.pos + 120)
        nearby = text[start:end]
        pointer = " " * max(0, exc.pos - start) + "^"
        return (
            f"JSON parser error at char {exc.pos} line {exc.lineno} column {exc.colno}: {exc.msg}. "
            f"Nearby snippet:\n{nearby}\n{pointer}"
        )
    return ""


def normalize_dynamic_tool_call_arguments(arguments: dict[str, Any]) -> tuple[str, dict[str, Any], str]:
    """Return `(nested_tool_id, nested_arguments, reason)` for `tool_call`.

    Accepts the strict shape:
      {"tool_id": "...", "arguments": {...}, "reason": "..."}

    And common model variants:
      {"tool": "...", "args": {...}}
      {"name": "...", "input": "{...}"}
      {"id": "...", ...flat tool args...}
      {"function": {"name": "...", "arguments": "{...}"}}
    """

    data = dict(arguments or {})
    nested_tool_id = ""
    nested_arguments: dict[str, Any] = {}
    reason = str(data.get("reason") or "").strip()

    function = data.get("function")
    if isinstance(function, dict):
        nested_tool_id = _normalize_control_action_id(function.get("name") or function.get("tool_id") or "")
        nested_arguments = parse_tool_arguments_lenient(function.get("arguments"))
        if not reason:
            reason = str(nested_arguments.pop("reason", "") or "").strip()

    if not nested_tool_id:
        for key in ("tool_id", "tool", "name", "id"):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                nested_tool_id = _normalize_control_action_id(value.strip())
                break

    raw_nested_args = None
    for key in ("arguments", "args", "input", "parameters", "params"):
        if key in data:
            raw_nested_args = data.get(key)
            break
    if raw_nested_args is not None:
        nested_arguments = parse_tool_arguments_lenient(raw_nested_args)
    elif nested_tool_id:
        wrapper_keys = {
            "tool_id",
            "tool",
            "name",
            "id",
            "arguments",
            "args",
            "input",
            "parameters",
            "params",
            "function",
            "reason",
        }
        nested_arguments = {key: value for key, value in data.items() if key not in wrapper_keys}

    if not reason:
        reason = str(nested_arguments.pop("reason", "") or data.get("why") or "dynamic native tool_call").strip()
    return nested_tool_id, nested_arguments, reason


def normalize_control_tool_call(raw_tool_call: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
    function = raw_tool_call.get("function") or {}
    function_name = str(function.get("name") or "")
    action = parse_control_action(function_name)
    try:
        arguments = tool_call_arguments(raw_tool_call)
    except ValueError:
        arguments = _control_arguments_from_raw(function.get("arguments"))
    if action is None:
        for key in ("action", "control_action", "value", "content", "text", "tool_id", "tool", "name", "id"):
            candidate = arguments.get(key)
            action = parse_control_action(candidate)
            if action:
                break
    if action is None and function_name in {"action", "control", "control_action"}:
        for candidate in arguments.values():
            action = parse_control_action(candidate)
            if action:
                break
    if action:
        arguments = dict(arguments)
        arguments["action"] = action
    return action, arguments


def _control_arguments_from_raw(raw_arguments: Any) -> dict[str, Any]:
    if raw_arguments is None:
        return {}
    if isinstance(raw_arguments, dict):
        return dict(raw_arguments)
    if not isinstance(raw_arguments, str):
        return {"value": str(raw_arguments)}
    text = raw_arguments.strip()
    if not text:
        return {}
    for candidate in _argument_json_candidates(text):
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return dict(parsed)
        if isinstance(parsed, str):
            return {"value": parsed}
    return {"value": text}


def _normalize_control_action_id(value: Any) -> str:
    action = parse_control_action(value)
    if action:
        return action
    if value is None:
        return ""
    # The dynamic ``tool_call`` wrapper receives the same provider-safe names
    # that direct function calling exposes.  Decode them here as well, otherwise
    # the direct path resolves ``external_mcp__server__tool`` while the nested
    # path reports that exact provider name as an unknown tool.
    return internal_tool_id_from_function_name(str(value).strip())


def _argument_json_candidates(text: str) -> list[str]:
    candidates = [text]
    if text.startswith("```"):
        stripped = text.strip("`").strip()
        if "\n" in stripped:
            stripped = stripped.split("\n", 1)[1].strip()
        candidates.append(stripped)
    first = text.find("{")
    last = text.rfind("}")
    if first >= 0 and last > first:
        candidates.append(text[first : last + 1])
    repaired_backslashes = _escape_invalid_json_string_backslashes(text)
    if repaired_backslashes != text:
        candidates.append(repaired_backslashes)
    if first >= 0 and last > first:
        repaired_object = _escape_invalid_json_string_backslashes(text[first : last + 1])
        if repaired_object != text[first : last + 1]:
            candidates.append(repaired_object)
    # Models frequently paste multi-line narrative (especially a "reason"
    # field) with bare newlines inside a JSON string. JSON forbids raw
    # newlines there; escape them so the object parses.
    repaired_newlines = _escape_bare_newlines_in_json_strings(text)
    if repaired_newlines != text:
        candidates.append(repaired_newlines)
    repaired = text.replace("'", '"')
    if repaired != text:
        candidates.append(repaired)
    # Preserve order while removing duplicates.
    return list(dict.fromkeys(candidates))


def _escape_invalid_json_string_backslashes(text: str) -> str:
    r"""Repair common model-produced shell regex backslashes inside JSON strings.

    JSON only allows a small escape set after a backslash. Shell, PCRE,
    PowerShell, and Windows snippets often contain values such as ``\K`` or
    ``\d`` inside a function argument string. The model sometimes emits those
    as a single backslash, which makes the wrapper JSON invalid even though the
    intended command is reasonable. This repair leaves valid JSON escapes alone
    and doubles only invalid backslashes while scanning inside JSON strings.
    """

    result: list[str] = []
    in_string = False
    escaped = False
    valid_escapes = {'"', "\\", "/", "b", "f", "n", "r", "t", "u"}
    for index, char in enumerate(text):
        if not in_string:
            result.append(char)
            if char == '"':
                in_string = True
            continue

        if escaped:
            if char not in valid_escapes:
                result.append("\\")
            result.append(char)
            escaped = False
            continue

        if char == "\\":
            escaped = True
            result.append(char)
            continue
        if char == '"':
            in_string = False
        result.append(char)

    if escaped:
        result.append("\\")
    return "".join(result)


def _escape_bare_newlines_in_json_strings(text: str) -> str:
    """Escape raw newlines that appear inside JSON string literals.

    ``json.loads`` rejects a literal line break inside a quoted string. DeepSeek
    sometimes emits ``"reason": "line one
line two"`` with a real newline
    instead of the ``\n`` escape. This scanner walks the text, tracks whether
    it is inside a string, and replaces bare ``\r``/``\n`` with ``\n``.
    Newlines outside strings (whitespace between tokens) are legal JSON and are
    left untouched.
    """
    result: list[str] = []
    in_string = False
    escaped = False
    for index, char in enumerate(text):
        if in_string:
            if escaped:
                result.append(char)
                escaped = False
                continue
            if char == "\\":
                escaped = True
                result.append(char)
                continue
            if char == '"':
                in_string = False
                result.append(char)
                continue
            if char in ("\r", "\n"):
                result.append("\\n")
                continue
            result.append(char)
            continue
        result.append(char)
        if char == '"':
            in_string = True
    return "".join(result)


def tool_call_from_deepseek(raw_tool_call: dict[str, Any]) -> ToolCall:
    name = tool_call_function_name(raw_tool_call)
    if not name:
        raise ValueError(f"Tool call has no function name: {raw_tool_call}")

    arguments = tool_call_arguments(raw_tool_call)
    reason = str(arguments.pop("reason", ""))
    return ToolCall(tool_id=str(name), arguments=arguments, reason=reason)


def tool_call_from_json(tool_id: str, raw_arguments: str | dict[str, Any]) -> ToolCall:
    if isinstance(raw_arguments, str):
        arguments = json.loads(raw_arguments)
    else:
        arguments = dict(raw_arguments)
    reason = str(arguments.pop("reason", "manual CLI request"))
    return ToolCall(tool_id=tool_id, arguments=arguments, reason=reason)
