from __future__ import annotations

import base64
import binascii
import re
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
)

from agent.kernel.arguments import CapabilityArgumentError


TEXT_INPUT_LIMIT = 2 * 1024 * 1024
BINARY_INPUT_LIMIT = 32 * 1024 * 1024
_SENSITIVE_QUERY_KEY_FRAGMENTS = (
    "apikey",
    "accesskey",
    "privatekey",
    "secretkey",
    "authorization",
    "password",
    "passwd",
    "credential",
    "sessionid",
    "cookie",
    "secret",
    "token",
)
_SENSITIVE_QUERY_EXACT_KEYS = frozenset(
    {"auth", "key", "sig", "signature", "session", "sid"}
)


def bounded_text(value: Any, limit: int = 512) -> str:
    return str(value or "").strip()[:limit]


def _is_sensitive_query_key(name: str) -> bool:
    decoded = unquote_plus(str(name or "")).strip()
    normalized = re.sub(r"[^a-z0-9]+", "", decoded.casefold())
    return normalized in _SENSITIVE_QUERY_EXACT_KEYS or any(
        fragment in normalized for fragment in _SENSITIVE_QUERY_KEY_FRAGMENTS
    )


def _redact_query(query: str) -> str:
    if not query:
        return ""
    parts: list[str] = []
    for part in query.split("&"):
        name, separator, _value = part.partition("=")
        if separator and _is_sensitive_query_key(name):
            parts.append(f"{name}=[REDACTED]")
        else:
            parts.append(part)
    return "&".join(parts)


def safe_url(
    value: Any,
    limit: int = 2048,
    *,
    preserve_query: bool = False,
) -> str:
    raw = bounded_text(value, limit)
    if not raw:
        return ""
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
            host = parsed.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = f":{parsed.port}" if parsed.port else ""
            query = _redact_query(parsed.query) if preserve_query else ""
            return urlunsplit(
                (parsed.scheme, f"{host}{port}", parsed.path, query, "")
            )[:limit]
        except ValueError:
            return "[redacted-url]"
    if "@" in raw:
        prefix, _, host = raw.rpartition("@")
        if ":" in prefix and prefix.casefold() != "git":
            return f"[redacted]@{host}"[:512]
    return raw[:512]


def descriptor(
    capability_id: str,
    domains: tuple[str, ...],
    description: str,
    *,
    input_schema: Mapping[str, Any],
    scope_type: str = "none",
    metadata: Mapping[str, Any] | None = None,
) -> CapabilityDescriptor:
    return CapabilityDescriptor(
        capability_id=capability_id,
        domains=domains,
        description=description,
        input_schema=dict(input_schema),
        requires_scope=scope_type != "none",
        scope_type=scope_type,
        effect_class=EffectClass.READ_ONLY,
        supports_cleanup=False,
        risk="low",
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        metadata=dict(metadata or {}),
    )


def workspace_path(
    workspace: Path,
    value: Any,
    *,
    required: bool = True,
) -> Path | None:
    raw = str(value or "").strip()
    if not raw:
        if required:
            raise CapabilityArgumentError("path is required")
        return None
    root = workspace.resolve()
    normalized = raw.replace("\\", "/")
    if normalized.startswith("/workspace/"):
        normalized = normalized.split("/workspace/", 1)[1]
    candidate = Path(normalized)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise CapabilityArgumentError("path is outside the task workspace") from exc
    return resolved


def load_text_input(
    arguments: Mapping[str, Any],
    workspace: Path,
    *,
    max_bytes: int = TEXT_INPUT_LIMIT,
    label: str = "text input",
) -> tuple[str, str]:
    raw_data = arguments.get("data")
    if raw_data is not None:
        if not isinstance(raw_data, str):
            raise CapabilityArgumentError(f"{label} data must be text")
        if len(raw_data) > max_bytes:
            raise CapabilityArgumentError(f"{label} exceeds {max_bytes} bytes")
        if len(raw_data.encode("utf-8")) > max_bytes:
            raise CapabilityArgumentError(f"{label} exceeds {max_bytes} bytes")
        return raw_data, "inline"
    raw_path = str(arguments.get("path") or "").strip()
    if not raw_path:
        raise CapabilityArgumentError(f"{label} requires data or path")
    path = workspace_path(workspace, raw_path)
    if path is None or not path.is_file():
        raise CapabilityArgumentError(f"{label} path must be a workspace file")
    data = _read_bounded_file(path, max_bytes=max_bytes, label=label)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CapabilityArgumentError(f"{label} must be UTF-8 text") from exc
    return text, f"workspace:{path.relative_to(workspace.resolve()).as_posix()}"


def load_binary_input(
    arguments: Mapping[str, Any],
    workspace: Path,
    *,
    max_bytes: int = BINARY_INPUT_LIMIT,
    label: str = "binary input",
) -> tuple[bytes, str]:
    encoded = arguments.get("base64")
    if encoded is not None:
        if not isinstance(encoded, str):
            raise CapabilityArgumentError(f"{label} base64 must be text")
        max_encoded_chars = 4 * ((max_bytes + 2) // 3)
        if len(encoded) > max_encoded_chars:
            raise CapabilityArgumentError(f"{label} exceeds {max_bytes} bytes")
        try:
            data = base64.b64decode(encoded, validate=True)
        except (binascii.Error, TypeError, ValueError) as exc:
            raise CapabilityArgumentError(f"{label} base64 is invalid") from exc
        if len(data) > max_bytes:
            raise CapabilityArgumentError(f"{label} exceeds {max_bytes} bytes")
        return data, "inline"
    raw_path = str(arguments.get("path") or "").strip()
    if not raw_path:
        raise CapabilityArgumentError(f"{label} requires base64 or path")
    path = workspace_path(workspace, raw_path)
    if path is None or not path.is_file():
        raise CapabilityArgumentError(f"{label} path must be a workspace file")
    data = _read_bounded_file(path, max_bytes=max_bytes, label=label)
    return data, f"workspace:{path.relative_to(workspace.resolve()).as_posix()}"


def _read_bounded_file(path: Path, *, max_bytes: int, label: str) -> bytes:
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise CapabilityArgumentError(f"{label} could not be read") from exc
    if len(data) > max_bytes:
        raise CapabilityArgumentError(f"{label} exceeds {max_bytes} bytes")
    return data


def bounded_int(
    arguments: Mapping[str, Any],
    name: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    raw = arguments.get(name, default)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise CapabilityArgumentError(f"{name} must be an integer")
    if raw < minimum or raw > maximum:
        raise CapabilityArgumentError(
            f"{name} must be between {minimum} and {maximum}"
        )
    return raw
