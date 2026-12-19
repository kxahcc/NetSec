from __future__ import annotations

import io
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import workspace_path
from agent.verification.evidence_redaction import (
    is_sensitive_key as is_sensitive_key,
    redact_evidence_text as redact_evidence_text,
    redact_evidence_value as redact_evidence_value,
)


_XML_FORBIDDEN = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE)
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
