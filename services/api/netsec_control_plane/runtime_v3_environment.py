from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from netsec_runtime_v3_contracts import (
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
)


ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG = ROOT / "configs" / "runtime-v3.defaults.yaml"
DEFAULT_PROFILES = ROOT / "configs" / "runtime-v3-environment-profiles.yaml"


def load_execution_environment(
    path: str | Path | None = None,
) -> ExecutionEnvironmentSpec:
    config_path = Path(
        path
        or os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_CONFIG")
        or DEFAULT_CONFIG
    )
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8-sig")) or {}
    runtime = payload.get("runtime") if isinstance(payload, Mapping) else None
    raw = runtime.get("environment") if isinstance(runtime, Mapping) else None
    raw = dict(raw) if isinstance(raw, Mapping) else {}
    profile_name = str(raw.get("profile") or "").strip()
    if profile_name:
        profiles_path = Path(
            os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES")
            or config_path.parent / DEFAULT_PROFILES.name
        )
        profile_payload = (
            yaml.safe_load(profiles_path.read_text(encoding="utf-8-sig")) or {}
            if profiles_path.exists()
            else {}
        )
        profiles = (
            profile_payload.get("profiles")
            if isinstance(profile_payload, Mapping)
            else {}
        )
        profile = profiles.get(profile_name) if isinstance(profiles, Mapping) else None
        if not isinstance(profile, Mapping):
            raise ValueError(f"unknown runtime environment profile: {profile_name}")
        raw = {**dict(profile), **raw}
    kind_value = str(raw.get("kind") or "local_vm").strip().lower()
    try:
        kind = ExecutionEnvironmentKind(kind_value)
    except ValueError as exc:
        raise ValueError(
            f"unsupported runtime environment: {kind_value}"
        ) from exc

    defaults = _kind_defaults(kind)
    limits = dict(raw.get("limits") or {})
    for key in ("detect_capabilities", "allow_provider_fallback"):
        if key in raw:
            limits[key] = bool(raw[key])
    available = raw.get("available_providers")
    if isinstance(available, (list, tuple, set)):
        limits["available_providers"] = [
            str(item).strip().lower()
            for item in available
            if str(item).strip()
        ]
    allowed_packs = raw.get("allowed_packs")
    if allowed_packs is None:
        # Compatibility for existing deployment configs. Profiles use the
        # explicit ``allowed_packs`` name so an allow-list is never confused
        # with the active pack set for a task.
        allowed_packs = raw.get("capability_packs")
    if isinstance(allowed_packs, (list, tuple, set)):
        limits["allowed_packs"] = [
            str(item).strip()
            for item in allowed_packs
            if str(item).strip()
        ]
    return ExecutionEnvironmentSpec(
        environment_id=str(
            raw.get("environment_id")
            or f"runtime-v3-{kind_value.replace('_', '-')}"
        ),
        kind=kind,
        workspace=str(raw.get("workspace") or ""),
        network_policy=str(raw.get("network_policy") or ""),
        filesystem_policy=str(raw.get("filesystem_policy") or ""),
        supports_shell=bool(raw.get("supports_shell", defaults["supports_shell"])),
        supports_browser=bool(
            raw.get("supports_browser", defaults["supports_browser"])
        ),
        supports_binary_execution=bool(
            raw.get(
                "supports_binary_execution",
                defaults["supports_binary_execution"],
            )
        ),
        supports_long_running_process=bool(
            raw.get(
                "supports_long_running_process",
                defaults["supports_long_running_process"],
            )
        ),
        supports_persistent_workspace=bool(
            raw.get(
                "supports_persistent_workspace",
                defaults["supports_persistent_workspace"],
            )
        ),
        limits=limits,
    )


def _kind_defaults(kind: ExecutionEnvironmentKind) -> dict[str, Any]:
    if kind in {
        ExecutionEnvironmentKind.LOCAL_VM,
        ExecutionEnvironmentKind.CONTAINER,
    }:
        return {
            "supports_shell": True,
            "supports_browser": True,
            "supports_binary_execution": True,
            "supports_long_running_process": True,
            "supports_persistent_workspace": True,
        }
    if kind == ExecutionEnvironmentKind.HYBRID:
        return {
            "supports_shell": True,
            "supports_browser": True,
            "supports_binary_execution": True,
            "supports_long_running_process": True,
            "supports_persistent_workspace": True,
        }
    return {
        "supports_shell": False,
        "supports_browser": False,
        "supports_binary_execution": False,
        "supports_long_running_process": False,
        "supports_persistent_workspace": False,
    }
