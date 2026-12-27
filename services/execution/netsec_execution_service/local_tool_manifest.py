"""Read the operator-managed local tool installation manifest."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Mapping


LOCAL_TOOL_MANIFEST_SCHEMA = "netsec.local_tool_installations/1"
DEFAULT_LOCAL_TOOL_MANIFEST_RELATIVE = Path(
    ".local/share/netsec-tools/installations.json"
)


def local_tool_manifest_path(path: str | Path | None = None) -> Path:
    explicit = str(path or "").strip()
    if explicit:
        return Path(explicit).expanduser()
    configured = os.environ.get("NETSEC_TOOL_INSTALLATIONS_MANIFEST", "").strip()
    if configured:
        return Path(configured).expanduser()
    return Path.home() / DEFAULT_LOCAL_TOOL_MANIFEST_RELATIVE


def _record_display_value(record: Mapping[str, Any], key: str) -> str:
    value = record.get(key)
    return str(value or "").strip()


def _normalized_record(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    tool = _record_display_value(raw, "tool")
    if not tool:
        return None
    profiles = raw.get("environment_profiles")
    if isinstance(profiles, str):
        profile_values = (profiles,)
    elif isinstance(profiles, (list, tuple)):
        profile_values = tuple(str(item).strip() for item in profiles if str(item).strip())
    else:
        profile_values = ()
    return {
        "tool": tool,
        "version": _record_display_value(raw, "version") or "unknown",
        "installation_origin": _record_display_value(raw, "installation_origin") or "unknown",
        "upstream": _record_display_value(raw, "upstream"),
        "entrypoint": _record_display_value(raw, "entrypoint"),
        "resolved_path": _record_display_value(raw, "resolved_path"),
        "managed_root": _record_display_value(raw, "managed_root"),
        "managed": bool(raw.get("managed", False)),
        "kind": _record_display_value(raw, "kind"),
        "environment_profiles": profile_values,
    }


def load_local_tool_installations(path: str | Path | None = None) -> dict[str, Any]:
    manifest_path = local_tool_manifest_path(path)
    result: dict[str, Any] = {
        "schema_version": LOCAL_TOOL_MANIFEST_SCHEMA,
        "manifest_path": str(manifest_path),
        "loaded": False,
        "installations": (),
        "by_tool": {},
        "warnings": [],
    }
    if not manifest_path.is_file():
        return result
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        result["warnings"] = [f"local tool manifest is unreadable: {exc}"]
        return result
    if not isinstance(raw, Mapping):
        result["warnings"] = ["local tool manifest must be an object"]
        return result
    if str(raw.get("schema_version") or "") != LOCAL_TOOL_MANIFEST_SCHEMA:
        result["warnings"] = ["local tool manifest has an unsupported schema version"]
        return result
    raw_rows = raw.get("installations")
    if not isinstance(raw_rows, list):
        result["warnings"] = ["local tool manifest requires an installations list"]
        return result
    records: list[dict[str, Any]] = []
    by_tool: dict[str, dict[str, Any]] = {}
    for raw_record in raw_rows:
        record = _normalized_record(raw_record)
        if record is None:
            result["warnings"].append("local tool manifest contains an invalid record")
            continue
        if record["tool"] in by_tool:
            result["warnings"].append(
                f"local tool manifest contains duplicate tool {record['tool']!r}"
            )
            continue
        by_tool[record["tool"]] = record
        records.append(record)
    result.update(
        {
            "loaded": True,
            "installations": tuple(records),
            "by_tool": by_tool,
        }
    )
    return result


__all__ = [
    "DEFAULT_LOCAL_TOOL_MANIFEST_RELATIVE",
    "LOCAL_TOOL_MANIFEST_SCHEMA",
    "load_local_tool_installations",
    "local_tool_manifest_path",
]
