"""External policy data loader.

Runtime/operational policy that used to live as large Python literals
(tool ordering, per-node tool blocking, node model hints, skill family
rules, stage gate requirements) now lives in committed data files under
``configs/``.  Each loader resolves the repository-root path, supports an
environment override for installations/tests, caches by path+mtime, and
fails fast when the file is missing or malformed instead of silently
degrading to an embedded copy.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import yaml


_PROJECT_ROOT = Path(__file__).resolve().parents[3]


class _Cache:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[float, dict[str, Any]]] = {}

    def get(self, path: Path) -> dict[str, Any] | None:
        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = 0.0
        with self._lock:
            entry = self._entries.get(str(path))
            if entry is None:
                return None
            loaded_at, payload = entry
            if time.time() - loaded_at < 60.0 and mtime <= loaded_at:
                return payload
        return None

    def set(self, path: Path, payload: dict[str, Any]) -> None:
        with self._lock:
            self._entries[str(path)] = (time.time(), payload)


_CACHE = _Cache()


def _config_path(env_var: str, default_name: str) -> Path:
    override = os.environ.get(env_var)
    if override:
        return Path(override).expanduser()
    return _PROJECT_ROOT / "configs" / default_name


def load_policy_yaml(*, env_var: str, default_name: str, schema_version: str) -> dict[str, Any]:
    path = _config_path(env_var, default_name)
    cached = _CACHE.get(path)
    if cached is not None:
        return cached
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise FileNotFoundError(
            f"policy data file missing at {path}; set {env_var} to an existing file"
        ) from exc
    try:
        payload = yaml.safe_load(text)
    except Exception as exc:  # noqa: BLE001 - surface malformed YAML clearly
        raise ValueError(f"policy data file {path} is not valid YAML: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"policy data file {path} must contain a YAML mapping")
    actual = str(payload.get("schema_version") or "")
    if actual != schema_version:
        raise ValueError(
            f"policy data file {path} has schema_version {actual!r}, expected {schema_version!r}"
        )
    _CACHE.set(path, payload)
    return payload


def load_tool_policy() -> dict[str, Any]:
    return load_policy_yaml(
        env_var="NETSEC_TOOL_POLICY_PATH",
        default_name="tool-policy.yaml",
        schema_version="netsec.tool_policy/1",
    )


def load_model_hints() -> dict[str, Any]:
    return load_policy_yaml(
        env_var="NETSEC_MODEL_HINTS_PATH",
        default_name="model-hints.yaml",
        schema_version="netsec.model_hints/1",
    )


def load_skill_family_rules() -> dict[str, Any]:
    return load_policy_yaml(
        env_var="NETSEC_SKILL_FAMILY_RULES_PATH",
        default_name="skill-family-rules.yaml",
        schema_version="netsec.skill_family_rules/1",
    )


def load_stage_gate_requirements() -> dict[str, Any]:
    return load_policy_yaml(
        env_var="NETSEC_STAGE_GATES_PATH",
        default_name="stage-gates.yaml",
        schema_version="netsec.stage_gates/1",
    )


def load_model_pricing() -> dict[str, Any]:
    """Load the reviewed model pricing baseline and merge any operator
    override at runtime/config/model-pricing.json on top.

    The baseline is committed data (configs/model-pricing.json); operators can
    override individual providers/models without touching the repository by
    copying the file to runtime/config/model-pricing.json and editing it.  An
    explicit NETSEC_MODEL_PRICING_PATH replaces both locations.
    """
    path = _config_path("NETSEC_MODEL_PRICING_PATH", "model-pricing.json")
    cached = _CACHE.get(path)
    if cached is not None:
        return cached
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise FileNotFoundError(
            f"model pricing file missing at {path}; set NETSEC_MODEL_PRICING_PATH to an existing file"
        ) from exc
    try:
        payload = json.loads(text)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"model pricing file {path} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != "netsec.model_pricing/1":
        raise ValueError(f"model pricing file {path} must declare schema_version netsec.model_pricing/1")
    override_path = _PROJECT_ROOT / "runtime" / "config" / "model-pricing.json"
    if override_path.is_file():
        try:
            override = json.loads(override_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            override = {}
        if isinstance(override, dict):
            payload = _deep_merge_pricing(payload, override)
    payload = _merge_pricing_archive(payload)
    _CACHE.set(path, payload)
    return payload


def _merge_pricing_archive(payload: dict[str, Any]) -> dict[str, Any]:
    """Merge historical pricing entries kept out of the active catalog.

    ``configs/model-pricing.json`` intentionally contains only models that
    are currently offered in the Web picker.  Retired/legacy entries live in
    ``configs/model-pricing-archive.json`` so past-run cost attribution can
    still resolve their exact rates; the archive is never exposed through the
    Web catalog.  A missing archive is fine (no history); a malformed one
    fails fast so operators notice corrupt data instead of misattributing.
    """
    archive_path = _config_path("NETSEC_MODEL_PRICING_ARCHIVE_PATH", "model-pricing-archive.json")
    try:
        archive = json.loads(archive_path.read_text(encoding="utf-8"))
    except OSError:
        return payload
    if not isinstance(archive, dict):
        raise ValueError(f"model pricing archive {archive_path} must contain a JSON object")
    if archive.get("schema_version") != "netsec.model_pricing_archive/1":
        raise ValueError(
            f"model pricing archive {archive_path} must declare schema_version netsec.model_pricing_archive/1"
        )
    models = archive.get("models")
    if not isinstance(models, dict):
        raise ValueError(f"model pricing archive {archive_path} must declare a models object")
    target = payload.get("models")
    if not isinstance(target, dict):
        raise ValueError(f"model pricing file must declare a models object")
    for name, entry in models.items():
        if name not in target and isinstance(entry, dict):
            target[name] = entry
    return payload


def _deep_merge_pricing(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = {key: value for key, value in base.items()}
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
