"""Load declarative Runtime V3 execution-environment profiles."""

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
DEFAULT_CONFIG = ROOT / "configs" / "runtime-v3" / "defaults.yaml"
DEFAULT_PROFILES = ROOT / "configs" / "runtime-v3" / "environment-profiles.yaml"


def _config_path(path: str | Path | None = None) -> Path:
    return Path(
        path
        or os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_CONFIG")
        or DEFAULT_CONFIG
    )


def _kind_defaults(kind: ExecutionEnvironmentKind) -> dict[str, bool]:
    if kind in {
        ExecutionEnvironmentKind.LOCAL_VM,
        ExecutionEnvironmentKind.CONTAINER,
        ExecutionEnvironmentKind.HYBRID,
    }:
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


def _environment_from_raw(raw: Mapping[str, Any]) -> ExecutionEnvironmentSpec:
    kind_value = str(raw.get("kind") or "local_vm").strip().lower()
    try:
        kind = ExecutionEnvironmentKind(kind_value)
    except ValueError as exc:
        raise ValueError(
            f"unsupported runtime environment: {kind_value}"
        ) from exc

    defaults = _kind_defaults(kind)
    limits = dict(raw.get("limits") or {})
    container = limits.get("container")
    if isinstance(container, Mapping):
        normalized_container = dict(container)
        image_env = str(normalized_container.get("image_env") or "").strip()
        if image_env:
            resolved_image = str(os.environ.get(image_env) or "").strip()
            if resolved_image:
                normalized_container["image"] = resolved_image
        limits["container"] = normalized_container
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


def _profile_path(config_path: Path) -> Path:
    return Path(
        os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES")
        or config_path.parent / DEFAULT_PROFILES.name
    )


def _profile_mappings(config_path: Path) -> Mapping[str, Any]:
    profiles_path = _profile_path(config_path)
    payload = (
        yaml.safe_load(profiles_path.read_text(encoding="utf-8-sig")) or {}
        if profiles_path.exists()
        else {}
    )
    profiles = payload.get("profiles") if isinstance(payload, Mapping) else None
    return profiles if isinstance(profiles, Mapping) else {}


def default_execution_environment() -> ExecutionEnvironmentSpec:
    return ExecutionEnvironmentSpec(
        environment_id="runtime-v3-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        supports_binary_execution=True,
        supports_long_running_process=True,
        supports_persistent_workspace=True,
        network_policy="operator_trusted",
        filesystem_policy="run_workspace",
    )


def load_execution_environment(
    path: str | Path | None = None,
) -> ExecutionEnvironmentSpec:
    config_path = _config_path(path)
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8-sig")) or {}
    runtime = payload.get("runtime") if isinstance(payload, Mapping) else None
    raw = runtime.get("environment") if isinstance(runtime, Mapping) else None
    raw = dict(raw) if isinstance(raw, Mapping) else {}
    profile_name = str(raw.get("profile") or "").strip()
    if profile_name:
        profile = _profile_mappings(config_path).get(profile_name)
        if not isinstance(profile, Mapping):
            raise ValueError(f"unknown runtime environment profile: {profile_name}")
        raw = {**dict(profile), **raw}
    return _environment_from_raw(raw)


def load_runtime_v3_environment_profile(
    profile_name: str,
    path: str | Path | None = None,
) -> ExecutionEnvironmentSpec:
    name = str(profile_name or "").strip()
    if not name:
        raise ValueError("environment profile name is required")
    config_path = _config_path(path)
    profile = _profile_mappings(config_path).get(name)
    if not isinstance(profile, Mapping):
        raise ValueError(f"unknown runtime environment profile: {name}")
    return _environment_from_raw({**dict(profile), "profile": name})


def environment_profile_name_for_id(
    environment_id: str,
    path: str | Path | None = None,
) -> str:
    """Resolve a stable environment_id back to its configured profile name."""

    wanted = str(environment_id or "").strip()
    if not wanted:
        raise ValueError("environment profile name is required")
    config_path = _config_path(path)
    matches = [
        str(name)
        for name, profile in _profile_mappings(config_path).items()
        if isinstance(profile, Mapping)
        and _environment_from_raw(
            {**dict(profile), "profile": str(name)}
        ).environment_id
        == wanted
    ]
    if not matches:
        raise ValueError(f"unknown runtime environment profile: {wanted}")
    if len(matches) > 1:
        raise ValueError(
            f"ambiguous runtime environment profile: {wanted} "
            f"({','.join(sorted(matches))})"
        )
    return matches[0]


def load_runtime_v3_environment_by_id(
    environment_id: str,
    path: str | Path | None = None,
) -> ExecutionEnvironmentSpec:
    name = environment_profile_name_for_id(environment_id, path)
    return load_runtime_v3_environment_profile(name, path)


def load_runtime_v3_environment_profiles(
    path: str | Path | None = None,
) -> tuple[tuple[str, ExecutionEnvironmentSpec], ...]:
    config_path = _config_path(path)
    return tuple(
        (
            str(name),
            _environment_from_raw({**dict(profile), "profile": str(name)}),
        )
        for name, profile in _profile_mappings(config_path).items()
        if isinstance(profile, Mapping)
    )


def resolve_execution_environment(
    *,
    task_environment: Mapping[str, Any] | ExecutionEnvironmentSpec | None = None,
    requested_profile: str = "",
    requested_environment: ExecutionEnvironmentSpec | None = None,
    default_environment: ExecutionEnvironmentSpec | None = None,
) -> ExecutionEnvironmentSpec:
    """Resolve one Run environment without letting request fields conflict."""

    if isinstance(task_environment, ExecutionEnvironmentSpec):
        return task_environment
    if isinstance(task_environment, Mapping):
        return ExecutionEnvironmentSpec.model_validate(task_environment)
    profile_name = str(requested_profile or "").strip()
    if profile_name:
        if requested_environment is not None:
            raise ValueError(
                "request must declare either environment or environment_profile, not both"
            )
        return load_runtime_v3_environment_profile(profile_name)
    if requested_environment is not None:
        return requested_environment
    if default_environment is not None:
        return default_environment
    return default_execution_environment()
