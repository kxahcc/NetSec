from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import bounded_int, bounded_text, descriptor
from agent.tools.capability_packs import CapabilityPack
from agent.verification.evidence_artifact_support import (
    is_sensitive_key,
    load_utf_text_input,
    redact_evidence_text,
    redact_evidence_value,
)


VOLATILITY_TEXT_LIMIT = 16 * 1024 * 1024
VOLATILITY_ROW_LIMIT = 5000
VOLATILITY_FIELDS_PER_ROW = 64
VOLATILITY_COLUMNS_LIMIT = 128
VOLATILITY_FIELD_TEXT_LIMIT = 1024
REG_TEXT_LIMIT = 8 * 1024 * 1024
REG_KEY_LIMIT = 512
REG_VALUE_LIMIT = 10000
REG_STRING_LIMIT = 1024
REG_ISSUE_LIMIT = 64
_PLUGIN_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,96}$")
_REG_DWORD = re.compile(r"^dword:([0-9A-Fa-f]{8})$")
_REG_HEX = re.compile(r"^hex(?:\(([0-9A-Fa-f]+)\))?:(.*)$")


def _row_document(text: str) -> tuple[list[Mapping[str, Any]], str]:
    try:
        document = json.loads(text)
    except (TypeError, ValueError):
        rows: list[Mapping[str, Any]] = []
        for line_number, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except (TypeError, ValueError) as exc:
                raise CapabilityArgumentError(
                    f"Volatility NDJSON line {line_number} is invalid JSON"
                ) from exc
            if not isinstance(item, Mapping):
                raise CapabilityArgumentError(
                    f"Volatility NDJSON line {line_number} must be an object"
                )
            rows.append(item)
        if not rows:
            raise CapabilityArgumentError("Volatility input contains no JSON rows")
        return rows, "ndjson"
    if isinstance(document, Mapping) and isinstance(document.get("rows"), list):
        document = document["rows"]
    if not isinstance(document, list):
        raise CapabilityArgumentError("Volatility JSON must be a row list or NDJSON")
    if any(not isinstance(item, Mapping) for item in document):
        raise CapabilityArgumentError("every Volatility row must be an object")
    return list(document), "json"


def _contains_truncation_marker(value: Any) -> bool:
    if isinstance(value, Mapping):
        if any(
            key in value
            for key in ("_omitted_fields", "_omitted_items", "omitted_items", "truncated")
        ):
            return True
        return any(_contains_truncation_marker(item) for item in value.values())
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return any(_contains_truncation_marker(item) for item in value)
    return False


def inspect_volatility(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    text, source = load_utf_text_input(
        arguments,
        workspace,
        max_bytes=VOLATILITY_TEXT_LIMIT,
        label="Volatility JSON",
    )
    plugin = bounded_text(arguments.get("plugin"), 96)
    if plugin and not _PLUGIN_PATTERN.match(plugin):
        raise CapabilityArgumentError("plugin must use only letters, digits, dot, underscore or hyphen")
    rows_raw, parse_mode = _row_document(text)
    limit = bounded_int(
        arguments,
        "limit",
        default=500,
        minimum=1,
        maximum=VOLATILITY_ROW_LIMIT,
    )
    rows: list[dict[str, Any]] = []
    columns: set[str] = set()
    truncated = len(rows_raw) > limit
    for index, raw_row in enumerate(rows_raw[:limit]):
        keys = sorted(str(key) for key in raw_row)
        row_truncated = len(keys) > VOLATILITY_FIELDS_PER_ROW
        fields: dict[str, Any] = {}
        for key in keys[:VOLATILITY_FIELDS_PER_ROW]:
            value = raw_row.get(key)
            if value is None and key not in raw_row:
                match = next((raw_key for raw_key in raw_row if str(raw_key) == key), None)
                value = raw_row.get(match) if match is not None else None
            projected = redact_evidence_value(
                value,
                key=key,
                max_items=16,
                max_text=VOLATILITY_FIELD_TEXT_LIMIT,
            )
            fields[key] = projected
            columns.add(key)
            row_truncated = row_truncated or _contains_truncation_marker(projected)
        rows.append(
            {
                "row_index": index,
                "fields": fields,
                "truncated": row_truncated,
            }
        )
        truncated = truncated or row_truncated
    if len(columns) > VOLATILITY_COLUMNS_LIMIT:
        truncated = True
    payload = {
        "source": source,
        "plugin": plugin,
        "parse_mode": parse_mode,
        "row_count": len(rows_raw),
        "projected_rows": len(rows),
        "columns": sorted(columns)[:VOLATILITY_COLUMNS_LIMIT],
        "rows": rows,
        "limits": {
            "rows": limit,
            "fields_per_row": VOLATILITY_FIELDS_PER_ROW,
            "field_text_chars": VOLATILITY_FIELD_TEXT_LIMIT,
        },
        "truncated": truncated,
    }
    return {
        "kind": "forensics_volatility_export",
        "status": "ok",
        "summary": (
            f"Volatility {plugin or 'JSON'} export contains {len(rows_raw)} row(s); "
            f"projected {len(rows)} bounded redacted row(s)"
        ),
        "payload": payload,
    }


def _unescape_reg_string(value: str) -> str:
    result: list[str] = []
    index = 0
    while index < len(value):
        character = value[index]
        if character != "\\" or index + 1 >= len(value):
            result.append(character)
            index += 1
            continue
        escaped = value[index + 1]
        result.append(
            {
                "\\": "\\",
                '"': '"',
                "n": "\n",
                "r": "\r",
                "t": "\t",
                "0": "\x00",
            }.get(escaped, escaped)
        )
        index += 2
    return "".join(result)


def _parse_reg_quoted(text: str, start: int) -> tuple[str, int]:
    if start >= len(text) or text[start] != '"':
        raise ValueError("quoted value must start with a quote")
    index = start + 1
    escaped = False
    while index < len(text):
        character = text[index]
        if escaped:
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == '"':
            return _unescape_reg_string(text[start + 1:index]), index + 1
        index += 1
    raise ValueError("quoted value is not terminated")


def _split_reg_value(line: str) -> tuple[str, str]:
    stripped = line.strip()
    if stripped.startswith("@"):
        remainder = stripped[1:].lstrip()
        if not remainder.startswith("="):
            raise ValueError("default value must use @=")
        return "@", remainder[1:].strip()
    if not stripped.startswith('"'):
        raise ValueError("value name must be quoted or @")
    name, end = _parse_reg_quoted(stripped, 0)
    remainder = stripped[end:].lstrip()
    if not remainder.startswith("="):
        raise ValueError("value assignment is missing =")
    return name, remainder[1:].strip()


def _parse_reg_bytes(raw: str) -> bytes:
    text = raw.strip()
    if not text:
        return b""
    output = bytearray()
    for token in text.split(","):
        cleaned = token.strip()
        if not cleaned or len(cleaned) > 2:
            raise ValueError("hex byte token is invalid")
        value = int(cleaned, 16)
        if not 0 <= value <= 255:
            raise ValueError("hex byte is outside 0..255")
        output.append(value)
    return bytes(output)


def _decode_utf16z(data: bytes, *, multi: bool = False) -> str | list[str]:
    text = data.decode("utf-16-le", "replace")
    if multi:
        return [part for part in text.split("\x00") if part]
    return text.split("\x00", 1)[0]


def _project_reg_value(name: str, value: Any) -> tuple[Any, bool, bool]:
    sensitive = is_sensitive_key(name)
    if sensitive and value is not None:
        return "[REDACTED]", True, False
    if isinstance(value, str):
        projected = redact_evidence_text(value, REG_STRING_LIMIT)
        return projected, False, len(value) > REG_STRING_LIMIT
    if isinstance(value, list):
        projected = [
            redact_evidence_text(item, REG_STRING_LIMIT)
            for item in value[:64]
        ]
        return projected, False, len(value) > 64
    return value, False, False


def _parse_reg_value(name: str, raw_value: str) -> tuple[dict[str, Any], str]:
    if raw_value == "-":
        return {
            "name": name,
            "type": "DELETE",
            "value": None,
            "redacted": False,
            "truncated": False,
        }, ""
    if raw_value.startswith('"'):
        try:
            value, end = _parse_reg_quoted(raw_value, 0)
        except ValueError as exc:
            return {}, str(exc)
        if raw_value[end:].strip():
            return {}, "unexpected text after quoted registry value"
        projected, redacted, truncated = _project_reg_value(name, value)
        return {
            "name": name,
            "type": "REG_SZ",
            "value": projected,
            "redacted": redacted,
            "truncated": truncated,
        }, ""
    dword = _REG_DWORD.match(raw_value)
    if dword is not None:
        return {
            "name": name,
            "type": "REG_DWORD",
            "value": int(dword.group(1), 16),
            "redacted": False,
            "truncated": False,
        }, ""
    hexadecimal = _REG_HEX.match(raw_value)
    if hexadecimal is None:
        return {}, "registry value uses an unsupported format"
    type_token = (hexadecimal.group(1) or "").casefold()
    try:
        data = _parse_reg_bytes(hexadecimal.group(2))
    except ValueError as exc:
        return {}, str(exc)
    if not type_token:
        return {
            "name": name,
            "type": "REG_BINARY",
            "value": {"byte_length": len(data)},
            "redacted": False,
            "truncated": False,
        }, ""
    if type_token in {"1", "2"}:
        value = _decode_utf16z(data)
        projected, redacted, truncated = _project_reg_value(name, value)
        return {
            "name": name,
            "type": "REG_SZ" if type_token == "1" else "REG_EXPAND_SZ",
            "value": projected,
            "redacted": redacted,
            "truncated": truncated,
        }, ""
    if type_token == "7":
        value = _decode_utf16z(data, multi=True)
        projected, redacted, truncated = _project_reg_value(name, value)
        return {
            "name": name,
            "type": "REG_MULTI_SZ",
            "value": projected,
            "redacted": redacted,
            "truncated": truncated,
        }, ""
    if type_token == "4" and len(data) == 4:
        value = int.from_bytes(data, "little")
    elif type_token == "b" and len(data) == 8:
        value = int.from_bytes(data, "little")
    else:
        return {
            "name": name,
            "type": f"REG_HEX_{type_token}",
            "value": {"byte_length": len(data)},
            "redacted": False,
            "truncated": False,
        }, ""
    projected, redacted, truncated = _project_reg_value(name, value)
    return {
        "name": name,
        "type": "REG_DWORD" if type_token == "4" else "REG_QWORD",
        "value": projected,
        "redacted": redacted,
        "truncated": truncated,
    }, ""


def _logical_reg_lines(text: str) -> list[str]:
    logical: list[str] = []
    pending = ""
    for raw_line in text.splitlines():
        line = pending + raw_line.lstrip() if pending else raw_line
        pending = ""
        if line.rstrip().endswith("\\"):
            pending = line.rstrip()[:-1]
            continue
        logical.append(line)
    if pending:
        logical.append(pending)
    return logical


def inspect_registry_reg(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    text, source = load_utf_text_input(
        arguments,
        workspace,
        max_bytes=REG_TEXT_LIMIT,
        label="registry export",
        allow_utf16=True,
    )
    logical_lines = _logical_reg_lines(text)
    header_index = next(
        (index for index, line in enumerate(logical_lines) if line.strip()),
        None,
    )
    if header_index is None:
        raise CapabilityArgumentError("registry export is empty")
    header = logical_lines[header_index].strip()
    if header == "Windows Registry Editor Version 5.00":
        format_name = "regedit5"
    elif header == "REGEDIT4":
        format_name = "regedit4"
    else:
        raise CapabilityArgumentError("unsupported registry export header")
    limit = bounded_int(
        arguments,
        "limit",
        default=2000,
        minimum=1,
        maximum=REG_VALUE_LIMIT,
    )
    keys: list[dict[str, Any]] = []
    issues: list[str] = []
    current: dict[str, Any] | None = None
    key_active = False
    key_count = 0
    value_count = 0
    projected_value_count = 0
    truncated = False
    for line_number, raw_line in enumerate(
        logical_lines[header_index + 1:],
        start=header_index + 2,
    ):
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            path_text = line[1:-1].strip()
            deleted = path_text.startswith("-")
            path_text = path_text[1:] if deleted else path_text
            if not path_text:
                if len(issues) < REG_ISSUE_LIMIT:
                    issues.append(f"line {line_number}: empty registry key")
                else:
                    truncated = True
                current = None
                key_active = False
                continue
            key_count += 1
            key_active = True
            if len(keys) < REG_KEY_LIMIT:
                current = {
                    "path": redact_evidence_text(path_text, 1024),
                    "deleted": deleted,
                    "source_value_count": 0,
                    "values": [],
                }
                keys.append(current)
            else:
                current = None
                truncated = True
            continue
        try:
            name, raw_value = _split_reg_value(line)
        except ValueError as exc:
            if len(issues) < REG_ISSUE_LIMIT:
                issues.append(f"line {line_number}: {exc}")
            else:
                truncated = True
            continue
        value_count += 1
        if not key_active:
            if len(issues) < REG_ISSUE_LIMIT:
                issues.append(f"line {line_number}: value has no preceding registry key")
            else:
                truncated = True
            continue
        if current is None:
            truncated = True
            continue
        current["source_value_count"] += 1
        row, issue = _parse_reg_value(name, raw_value)
        if issue:
            if len(issues) < REG_ISSUE_LIMIT:
                issues.append(f"line {line_number}: {issue}")
            else:
                truncated = True
            continue
        if (
            projected_value_count >= limit
            or len(current["values"]) >= REG_VALUE_LIMIT
        ):
            truncated = True
            continue
        current["values"].append(row)
        projected_value_count += 1
        truncated = truncated or bool(row.get("truncated"))
    if key_count > len(keys):
        truncated = True
    payload = {
        "source": source,
        "format": format_name,
        "key_count": key_count,
        "value_count": value_count,
        "projected_key_count": len(keys),
        "projected_value_count": projected_value_count,
        "keys": keys,
        "issues": issues,
        "limits": {
            "keys": REG_KEY_LIMIT,
            "values": limit,
            "string_chars": REG_STRING_LIMIT,
        },
        "truncated": truncated,
    }
    return {
        "kind": "forensics_registry_export",
        "status": "ok",
        "summary": (
            f"Registry export records {key_count} key(s) and {value_count} value(s); "
            f"projected {projected_value_count} redacted value(s)"
        ),
        "payload": payload,
    }


def build_forensics_export_pack(workspace: Path) -> CapabilityPack:
    def volatility_handler(arguments, task, provider):
        del task, provider
        return inspect_volatility(arguments, workspace)

    def registry_handler(arguments, task, provider):
        del task, provider
        return inspect_registry_reg(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="forensics-artifacts",
            domains=("forensics", "memory", "registry", "volatility", "artifact"),
            description="Bounded memory-forensics JSON and Windows registry export normalization with redaction.",
            capabilities=(
                descriptor(
                    "forensics.volatility.inspect",
                    ("forensics", "memory", "volatility", "process", "network", "artifact"),
                    "Inspect Volatility JSON or NDJSON plugin exports as bounded, redacted row observations without automatic malware or exploit conclusions.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "plugin": {"type": "string", "required": False},
                        "limit": {
                            "type": "integer",
                            "required": False,
                            "minimum": 1,
                            "maximum": VOLATILITY_ROW_LIMIT,
                        },
                    },
                ),
                descriptor(
                    "forensics.registry.reg.inspect",
                    ("forensics", "registry", "windows", "artifact", "configuration"),
                    "Inspect Windows Registry Editor text exports, typed values and deletion markers with bounded redacted projections.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "limit": {
                            "type": "integer",
                            "required": False,
                            "minimum": 1,
                            "maximum": REG_VALUE_LIMIT,
                        },
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "forensics.volatility.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: volatility_handler,
            },
            "forensics.registry.reg.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: registry_handler,
            },
        },
    )
