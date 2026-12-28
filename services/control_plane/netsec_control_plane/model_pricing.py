"""Operator-reviewed model pricing baseline and runtime override loader."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import discover_project_root


_PROJECT_ROOT = discover_project_root(Path(__file__))


def load_model_pricing() -> dict[str, Any]:
    override = os.environ.get("NETSEC_MODEL_PRICING_PATH")
    path = (
        Path(override).expanduser()
        if override
        else _PROJECT_ROOT / "configs" / "shared" / "model-pricing.json"
    )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise FileNotFoundError(
            f"model pricing file missing at {path}; set NETSEC_MODEL_PRICING_PATH"
        ) from exc
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"model pricing file {path} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != "netsec.model_pricing/1":
        raise ValueError(
            "model pricing file must declare schema_version netsec.model_pricing/1"
        )
    runtime_override = _PROJECT_ROOT / "runtime" / "config" / "model-pricing.json"
    if runtime_override.is_file():
        try:
            overlay = json.loads(runtime_override.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            overlay = {}
        if isinstance(overlay, dict):
            payload = _deep_merge_pricing(payload, overlay)
    return _merge_pricing_archive(payload)


def _merge_pricing_archive(payload: dict[str, Any]) -> dict[str, Any]:
    override = os.environ.get("NETSEC_MODEL_PRICING_ARCHIVE_PATH")
    archive_path = (
        Path(override).expanduser()
        if override
        else _PROJECT_ROOT / "configs" / "shared" / "model-pricing-archive.json"
    )
    try:
        archive = json.loads(archive_path.read_text(encoding="utf-8"))
    except OSError:
        return payload
    if not isinstance(archive, dict):
        raise ValueError("model pricing archive must contain a JSON object")
    if archive.get("schema_version") != "netsec.model_pricing_archive/1":
        raise ValueError(
            "model pricing archive must declare schema_version netsec.model_pricing_archive/1"
        )
    models = archive.get("models")
    target = payload.get("models")
    if not isinstance(models, dict) or not isinstance(target, dict):
        raise ValueError("model pricing archive and baseline must declare models objects")
    for name, entry in models.items():
        if name not in target and isinstance(entry, dict):
            target[name] = entry
    return payload


def _deep_merge_pricing(
    base: dict[str, Any],
    override: dict[str, Any],
) -> dict[str, Any]:
    merged = dict(base)
    for key in ("default", "provider_family", "models"):
        if not isinstance(override.get(key), dict):
            continue
        target = dict(merged.get(key) or {})
        for name, value in override[key].items():
            if isinstance(value, dict) and isinstance(target.get(name), dict):
                target[name] = {**target[name], **value}
            else:
                target[name] = value
        merged[key] = target
    return merged

