"""Dynamic payload generation engine (self-built tool surface).

Instead of shipping one giant wordlist, the engine produces a bounded,
context-aware payload set per vulnerability class (SQLi, XSS, command
injection, SSTI, path traversal, XXE, SSRF, open redirect, upload, IDOR, JWT).
Encoding variants (url, unicode, upper) are generated on demand so fuzzing is
not limited to literal payloads.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


PAYLOAD_SCHEMA_VERSION = "netsec.payload_generator/1"
# The reviewed payload baseline and learned candidates are external data files
# (configs/ and runtime/state/), resolved from the repository root so the code
# never carries a second embedded copy that can drift from the data.
_PROJECT_ROOT = Path(__file__).resolve().parents[3]
PAYLOAD_LIBRARY_PATH = _PROJECT_ROOT / "configs" / "payload-library.json"
LEARNED_PAYLOAD_PATH = _PROJECT_ROOT / "runtime" / "state" / "payload-learned.json"
_payload_library_cache: (
    tuple[
        str,
        str,
        int,
        dict[str, tuple[tuple[str, str, str], ...]],
    ]
    | None
) = None
PayloadClass = Literal[
    "sqli",
    "xss",
    "command_injection",
    "ssti",
    "path_traversal",
    "lfi",
    "xxe",
    "ssrf",
    "open_redirect",
    "file_upload",
    "idor",
    "jwt_none",
]
Encoding = Literal["none", "url", "upper", "unicode"]


class PayloadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    # Not a fixed Literal: learned candidates can introduce new vulnerability
    # classes at runtime, so any bounded class name is accepted and normalized.
    payload_class: str = Field(min_length=1, max_length=100)
    limit: int = Field(default=20, ge=1, le=100)
    encoding: Encoding = "none"
    reason: str = Field(default="", max_length=1200)

    @field_validator("payload_class")
    @classmethod
    def _check_payload_class(cls, value: str) -> str:
        text = str(value or "").strip().lower().replace(" ", "_")
        if not text or len(text) > 100:
            raise ValueError("payload_class must be 1-100 characters")
        return text


def _validate_payload_value(value: str) -> str:
    """Candidate admission standard for learned payloads.

    Rejects empty/whitespace-only values, NUL and control characters, and
    degenerate repeats (e.g. 'aaaa...') that carry no probe signal."""
    text = str(value or "").strip()
    if not text:
        raise ValueError("payload value cannot be empty")
    if len(text) > 2000:
        raise ValueError("payload value exceeds 2000 characters")
    if any(ch in text for ch in ("\x00",)):
        raise ValueError("payload value contains NUL byte")
    if any(ord(ch) < 32 and ch not in ("\n", "\r", "\t") for ch in text):
        raise ValueError("payload value contains control characters")
    if len(text) >= 4 and len(set(text)) == 1:
        raise ValueError("payload value is a degenerate repeat")
    return text


class PayloadLearnRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload_class: str = Field(min_length=1, max_length=100)
    value: str = Field(min_length=1, max_length=2000)
    name: str = Field(default="", max_length=200)
    source: str = Field(default="operator", max_length=200)
    reason: str = Field(default="", max_length=1200)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)

    @field_validator("payload_class")
    @classmethod
    def _check_class(cls, value: str) -> str:
        text = str(value or "").strip().lower().replace(" ", "_")
        if not text or len(text) > 100:
            raise ValueError("payload_class must be 1-100 characters")
        return text

    @field_validator("value")
    @classmethod
    def _check_value(cls, value: str) -> str:
        return _validate_payload_value(value)


class PayloadResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = PAYLOAD_SCHEMA_VERSION
    payload_class: str
    encoding: str
    payloads: tuple[dict[str, str], ...] = Field(default_factory=tuple)
    count: int = 0


def _library_path() -> Path:
    override = os.environ.get("NETSEC_PAYLOAD_LIBRARY_PATH")
    return Path(override).expanduser() if override else PAYLOAD_LIBRARY_PATH


def _learned_payload_path() -> Path:
    override = os.environ.get("NETSEC_PAYLOAD_LEARNED_PATH")
    return Path(override).expanduser() if override else LEARNED_PAYLOAD_PATH


def _load_payload_library() -> dict[str, tuple[tuple[str, str, str], ...]]:
    """Load the reviewed per-class payload baseline from the data file."""
    global _payload_library_cache
    path = _library_path()
    try:
        payload_bytes = path.read_bytes()
    except OSError as exc:
        raise FileNotFoundError(
            f"payload library baseline missing at {path}; "
            f"set NETSEC_PAYLOAD_LIBRARY_PATH to an existing data file"
        ) from exc
    # mtime_ns can be coarser than rapid same-size rewrites. Hash exact bytes so
    # a valid cache hit can never serve a stale payload library.
    signature = (
        str(path),
        hashlib.sha256(payload_bytes).hexdigest(),
        len(payload_bytes),
    )
    if _payload_library_cache is not None:
        cached_path, cached_digest, cached_size, library = _payload_library_cache
        if (
            cached_path == signature[0]
            and cached_digest == signature[1]
            and cached_size == signature[2]
        ):
            return library
    try:
        payload_text = payload_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"payload library baseline {path} is not UTF-8") from exc
    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"payload library baseline {path} is not valid JSON: {exc}") from exc
    classes = payload.get("classes") if isinstance(payload, dict) else None
    if not isinstance(classes, dict):
        raise ValueError(f"payload library baseline {path} must contain a 'classes' object")
    # A valid (possibly empty) data file is the authoritative baseline; an
    # empty file means an empty baseline, never an embedded fallback.
    library: dict[str, tuple[tuple[str, str, str], ...]] = {}
    for cls, items in classes.items():
        rows = []
        for item in items if isinstance(items, list) else ():
            if isinstance(item, dict) and str(item.get("value") or ""):
                name = str(item.get("name") or "p")
                source = str(item.get("source") or "")
                if not source and (name.startswith("learned:") or name.startswith("agent-validated-")):
                    source = "learned"
                rows.append((name, str(item["value"]), source or "baseline"))
        if rows:
            library[str(cls)] = tuple(rows)
    _payload_library_cache = (*signature, library)
    return library


def _read_learned_payloads() -> list[dict[str, Any]]:
    path = _learned_payload_path()
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [item for item in (payload if isinstance(payload, list) else []) if isinstance(item, dict)]


def _write_learned_payloads(entries: list[dict[str, Any]]) -> None:
    path = _learned_payload_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(f"{path.suffix}.tmp")
    temporary.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        temporary.replace(path)
    except PermissionError:
        path.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")


def _merge_into_payload_library(payload_class: str, entries: list[dict[str, Any]]) -> None:
    """Persist approved learned payloads into the reviewed baseline file."""
    path = _library_path()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        payload = {"schema_version": "netsec.payload_library/1", "classes": {}}
    classes = payload.get("classes") if isinstance(payload, dict) else {}
    if not isinstance(classes, dict):
        classes = {}
    current = classes.get(payload_class, [])
    existing_values = {str(item.get("value") or "") for item in current if isinstance(item, dict)}
    for entry in entries:
        value = str(entry.get("value") or "")
        if not value or value in existing_values:
            continue
        current.append(
            {
                "name": str(entry.get("name") or f"learned-{len(current)+1}"),
                "value": value,
                "source": "learned",
            }
        )
        existing_values.add(value)
    classes[payload_class] = current
    payload["classes"] = classes
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(f"{path.suffix}.tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        temporary.replace(path)
    except PermissionError:
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def auto_learn_payload_candidates(candidates: Any) -> int:
    """Persist model-validated payloads as learned candidates.

    System grows with real use: a confirmed validation that recorded the
    payload it used becomes a candidate here; admin approval persists it into
    the reviewed baseline file."""
    items = candidates if isinstance(candidates, list) else []
    if not items:
        return 0
    entries = _read_learned_payloads()
    existing = {
        _learned_entry_id(str(e.get("payload_class") or ""), str(e.get("value") or ""))
        for e in entries
    }
    added = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        value = str(item.get("value") or "")
        try:
            value = _validate_payload_value(value)
        except ValueError:
            continue
        payload_class = str(item.get("payload_class") or "custom").strip().lower()[:100] or "custom"
        entry_id = _learned_entry_id(payload_class, value)
        if entry_id in existing:
            continue
        entries.append(
            {
                "entry_id": entry_id,
                "payload_class": payload_class,
                "name": f"agent-validated-{payload_class}",
                "value": value,
                "source": str(item.get("source") or "agent_validation"),
                # Provenance of the declaration: which parameter carried it and which
                # recorded reference the model read it from.  A learned payload whose
                # origin cannot be pointed at is a claim, not experience.
                "parameter": str(item.get("parameter") or "")[:120],
                "evidence_ref": str(item.get("evidence_ref") or "")[:200],
                "status": "candidate",
                "learned_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        existing.add(entry_id)
        added += 1
    if added:
        _write_learned_payloads(entries)
    return added


def _learned_entry_id(payload_class: str, value: str) -> str:
    return f"learned-payload-{hashlib.sha256(f'{payload_class}:{value}'.encode()).hexdigest()[:16]}"


def generate_payloads(
    payload_class: str,
    *,
    limit: int = 20,
    encoding: str = "none",
) -> tuple[dict[str, str], ...]:
    """Return bounded named payloads for a vulnerability class with encoding.

    The reviewed baseline is merged with approved learned payloads so the
    system grows with actual use (admin approval persists into the library)."""

    raw: list[tuple[str, str, str]] = list(_load_payload_library().get(payload_class, ()))
    baseline_values = {value for _name, value, _source in raw}
    for entry in _read_learned_payloads():
        if str(entry.get("status") or "") != "approved":
            continue
        if str(entry.get("payload_class") or "") != payload_class:
            continue
        value = str(entry.get("value") or "")
        if value in baseline_values:
            continue  # already merged into the baseline on approval
        name = str(entry.get("name") or "learned")
        if not name.startswith("learned:"):
            name = "learned:" + name
        raw.append((name, value, "learned"))
    result: list[dict[str, str]] = []
    for name, value, source in raw:
        encoded = _encode(value, encoding)
        result.append({"name": f"{name}:{encoding}", "value": encoded, "source": source})
        if len(result) >= limit:
            break
    return tuple(result)


def _encode(value: str, encoding: str) -> str:
    if encoding == "url":
        return urllib.parse.quote(value, safe="")
    if encoding == "upper":
        return value.upper()
    if encoding == "unicode":
        return "".join(
            f"\\u{ord(ch):04x}" if ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" else ch
            for ch in value
        )
    return value


