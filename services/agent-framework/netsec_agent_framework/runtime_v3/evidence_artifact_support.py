from __future__ import annotations

import io
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .arguments import CapabilityArgumentError
from .capability_pack_support import bounded_text, safe_url, workspace_path


_XML_FORBIDDEN = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE)
_URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_TRAILING_URL_PUNCTUATION = ".,;:!?)]}"
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?P<name>(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,64}"
    r"(?:api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key|"
    r"authorization|cookie|password|passwd|secret|token|credential)"
    r"[A-Za-z0-9_.-]{0,64})(?P<separator>\s*[:=]\s*)"
    r"(?P<value>(?:(?:bearer|basic)\s+)?[^\s,;]+)"
)
_SECRET_CLI_FLAG = re.compile(
    r"(?i)(?P<name>--?[A-Za-z0-9_-]{0,64}"
    r"(?:api[-_]?key|access[-_]?key|private[-_]?key|secret[-_]?key|"
    r"authorization|cookie|password|passwd|secret|token|credential)"
    r"[A-Za-z0-9_-]{0,64})(?P<separator>\s+|=)(?P<value>[^\s,;]+)"
)
_SENSITIVE_KEY_PARTS = (
    "apikey",
    "accesskey",
    "privatekey",
    "secretkey",
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "credential",
)


def is_sensitive_key(value: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "", str(value or "").casefold())
    return any(part in normalized for part in _SENSITIVE_KEY_PARTS)


def _redact_url(match: re.Match[str]) -> str:
    raw = match.group(0)
    trailing = ""
    while raw and raw[-1] in _TRAILING_URL_PUNCTUATION:
        trailing = raw[-1] + trailing
        raw = raw[:-1]
    return safe_url(raw) + trailing


def redact_evidence_text(value: Any, limit: int = 1024) -> str:
    text = str(value or "")
    if not text:
        return ""
    text = _URL_PATTERN.sub(_redact_url, text)
    text = _SECRET_ASSIGNMENT.sub(
        lambda match: (
            f"{match.group('name')}{match.group('separator')}[REDACTED]"
        ),
        text,
    )
    text = _SECRET_CLI_FLAG.sub(
        lambda match: (
            f"{match.group('name')}{match.group('separator')}[REDACTED]"
        ),
        text,
    )
    return bounded_text(text, limit)


def redact_evidence_value(
    value: Any,
    *,
    key: str = "",
    max_items: int = 32,
    max_text: int = 1024,
    depth: int = 0,
) -> Any:
    if key and is_sensitive_key(key):
        return "[REDACTED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_evidence_text(value, max_text)
    if isinstance(value, Mapping):
        if depth >= 4:
            return {"truncated": True, "field_count": len(value)}
        result: dict[str, Any] = {}
        keys = sorted(str(item) for item in value)
        for child_key in keys[:max_items]:
            child = value.get(child_key)
            if child is None and child_key not in value:
                matches = [raw for raw in value if str(raw) == child_key]
                child = value[matches[0]] if matches else None
            result[child_key] = redact_evidence_value(
                child,
                key=child_key,
                max_items=max_items,
                max_text=max_text,
                depth=depth + 1,
            )
        if len(keys) > max_items:
            result["_omitted_fields"] = len(keys) - max_items
        return result
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        projected = [
            redact_evidence_value(
                item,
                max_items=max_items,
                max_text=max_text,
                depth=depth + 1,
            )
            for item in value[:max_items]
        ]
        if len(value) > max_items:
            return {"items": projected, "omitted_items": len(value) - max_items}
        return projected
    return redact_evidence_text(value, max_text)


def _decode_input_bytes(
    data: bytes,
    *,
    allow_utf16: bool,
    label: str,
) -> str:
    if allow_utf16 and data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise CapabilityArgumentError(f"{label} is not valid UTF-16 text") from exc
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        if allow_utf16 and b"\x00" in data[:128]:
            try:
                return data.decode("utf-16-le")
            except UnicodeDecodeError:
                pass
        raise CapabilityArgumentError(f"{label} must be UTF-8 text") from exc


def load_utf_text_input(
    arguments: Mapping[str, Any],
    workspace: Path,
    *,
    max_bytes: int,
    label: str,
    allow_utf16: bool = False,
) -> tuple[str, str]:
    raw_data = arguments.get("data")
    if raw_data is not None:
        if not isinstance(raw_data, str):
            raise CapabilityArgumentError(f"{label} data must be text")
        if len(raw_data.encode("utf-8")) > max_bytes:
            raise CapabilityArgumentError(f"{label} exceeds {max_bytes} bytes")
        return raw_data, "inline"
    raw_path = str(arguments.get("path") or "").strip()
    if not raw_path:
        raise CapabilityArgumentError(f"{label} requires data or path")
    path = workspace_path(workspace, raw_path)
    if path is None or not path.is_file():
        raise CapabilityArgumentError(f"{label} path must be a workspace file")
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise CapabilityArgumentError(f"{label} could not be read") from exc
    if len(data) > max_bytes:
        raise CapabilityArgumentError(f"{label} exceeds {max_bytes} bytes")
    source = f"workspace:{path.relative_to(workspace.resolve()).as_posix()}"
    return (
        _decode_input_bytes(data, allow_utf16=allow_utf16, label=label),
        source,
    )


def parse_json_document(text: str, label: str) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError) as exc:
        raise CapabilityArgumentError(f"{label} must be valid JSON") from exc


def parse_bounded_xml(
    text: str,
    label: str,
    *,
    max_depth: int = 64,
    max_elements: int = 200_000,
) -> ET.Element:
    if _XML_FORBIDDEN.search(text):
        raise CapabilityArgumentError(f"{label} must not contain a DOCTYPE or ENTITY declaration")
    depth = 0
    elements = 0
    root: ET.Element | None = None
    try:
        for event, element in ET.iterparse(
            io.StringIO(text), events=("start", "end")
        ):
            if event == "start":
                depth += 1
                elements += 1
                if root is None:
                    root = element
                if depth > max_depth or elements > max_elements:
                    raise CapabilityArgumentError(
                        f"{label} exceeds the bounded XML structure limits"
                    )
            else:
                depth -= 1
    except ET.ParseError as exc:
        raise CapabilityArgumentError(f"{label} must be valid XML") from exc
    if root is None:
        raise CapabilityArgumentError(f"{label} XML root is missing")
    return root
