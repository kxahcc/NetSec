from __future__ import annotations

import os
from functools import lru_cache
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG = ROOT / "configs" / "runtime-v3" / "defaults.yaml"
DEFAULT_PROFILES = ROOT / "configs" / "runtime-v3" / "environment-profiles.yaml"


@dataclass(frozen=True)
class RuntimeV3ContextDefaults:
    recent_observation_limit: int = 12
    evidence_pointer_limit: int = 24
    summary_chars: int = 800
    output_excerpt_chars: int = 600
    memory_record_limit: int = 8


@dataclass(frozen=True)
class RuntimeV3Defaults:
    database_path: str
    workspace_directory: str
    package_directory: str
    artifact_directory: str
    memory_enabled: bool
    memory_backend: str
    memory_path: str
    context: RuntimeV3ContextDefaults
    default_capability_packs: tuple[str, ...]


def _runtime_config(path: str | Path | None = None) -> Mapping[str, Any]:
    config_path = Path(
        path
        or os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_CONFIG")
        or DEFAULT_CONFIG
    )
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8-sig")) or {}
    runtime = payload.get("runtime") if isinstance(payload, Mapping) else None
    if not isinstance(runtime, Mapping):
        raise ValueError("runtime configuration must contain a runtime mapping")
    return runtime


@lru_cache(maxsize=8)
def load_runtime_v3_defaults(path: str | Path | None = None) -> RuntimeV3Defaults:
    """Load the single product source for V3 behavior and deployment defaults."""

    runtime = _runtime_config(path)
    database = runtime.get("database")
    workspace = runtime.get("workspace")
    packages = runtime.get("packages") or {
        "directory": "runtime/runtime-v3-packages"
    }
    artifacts = runtime.get("artifacts")
    memory = runtime.get("memory")
    context = runtime.get("context")
    capabilities = runtime.get("capabilities")
    for name, value in (
        ("runtime.database", database),
        ("runtime.workspace", workspace),
        ("runtime.packages", packages),
        ("runtime.artifacts", artifacts),
        ("runtime.memory", memory),
        ("runtime.context", context),
        ("runtime.capabilities", capabilities),
    ):
        if not isinstance(value, Mapping):
            raise ValueError(f"{name} must be a mapping")
    backend = str(database.get("backend") or "").strip().lower()
    if backend != "sqlite":
        raise ValueError("runtime.database.backend must be sqlite")
    memory_backend = str(memory.get("backend") or "sqlite").strip().lower()
    if memory_backend not in {"sqlite", "none"}:
        raise ValueError("runtime.memory.backend must be sqlite or none")
    raw_packs = capabilities.get("default_packs")
    if not isinstance(raw_packs, (list, tuple)) or not raw_packs:
        raise ValueError("runtime.capabilities.default_packs must be a non-empty list")
    packs = tuple(
        dict.fromkeys(str(item).strip() for item in raw_packs if str(item).strip())
    )
    if not packs:
        raise ValueError("runtime capability default list is empty")
    paths = {
        "runtime.database.path": str(database.get("path") or "").strip(),
        "runtime.workspace.directory": str(workspace.get("directory") or "").strip(),
        "runtime.packages.directory": str(packages.get("directory") or "").strip(),
        "runtime.artifacts.directory": str(artifacts.get("directory") or "").strip(),
        "runtime.memory.path": str(memory.get("path") or "").strip(),
    }
    for name, value in paths.items():
        if not value:
            raise ValueError(f"{name} must be non-empty")
    context_defaults = RuntimeV3ContextDefaults(
        recent_observation_limit=int(context.get("recent_observation_limit", 12)),
        evidence_pointer_limit=int(context.get("evidence_pointer_limit", 24)),
        summary_chars=int(context.get("summary_chars", 800)),
        output_excerpt_chars=int(context.get("output_excerpt_chars", 600)),
        memory_record_limit=int(context.get("memory_record_limit", 8)),
    )
    if any(
        value < 1
        for value in (
            context_defaults.recent_observation_limit,
            context_defaults.evidence_pointer_limit,
            context_defaults.summary_chars,
            context_defaults.output_excerpt_chars,
            context_defaults.memory_record_limit,
        )
    ):
        raise ValueError("runtime.context numeric limits must be positive")
    return RuntimeV3Defaults(
        database_path=paths["runtime.database.path"],
        workspace_directory=paths["runtime.workspace.directory"],
        package_directory=paths["runtime.packages.directory"],
        artifact_directory=paths["runtime.artifacts.directory"],
        memory_enabled=bool(memory.get("enabled", False))
        and memory_backend != "none",
        memory_backend=memory_backend,
        memory_path=paths["runtime.memory.path"],
        context=context_defaults,
        default_capability_packs=packs,
    )


def _environment_from_raw(raw: Mapping[str, Any]) -> Any:
    from netsec_runtime_v3_contracts import (
        ExecutionEnvironmentKind,
        ExecutionEnvironmentSpec,
    )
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


def load_execution_environment(
    path: str | Path | None = None,
) -> Any:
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
        profile = _profile_mappings(config_path).get(profile_name)
        if not isinstance(profile, Mapping):
            raise ValueError(f"unknown runtime environment profile: {profile_name}")
        raw = {**dict(profile), **raw}
    return _environment_from_raw(raw)


def load_runtime_v3_environment_profile(
    profile_name: str,
    path: str | Path | None = None,
) -> Any:
    name = str(profile_name or "").strip()
    if not name:
        raise ValueError("environment profile name is required")
    config_path = Path(
        path
        or os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_CONFIG")
        or DEFAULT_CONFIG
    )
    profile = _profile_mappings(config_path).get(name)
    if not isinstance(profile, Mapping):
        raise ValueError(f"unknown runtime environment profile: {name}")
    raw = {**dict(profile), "profile": name}
    return _environment_from_raw(raw)


def load_runtime_v3_environment_profiles(
    path: str | Path | None = None,
) -> tuple[tuple[str, Any], ...]:
    config_path = Path(
        path
        or os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_CONFIG")
        or DEFAULT_CONFIG
    )
    return tuple(
        (
            str(name),
            _environment_from_raw({**dict(profile), "profile": str(name)}),
        )
        for name, profile in _profile_mappings(config_path).items()
        if isinstance(profile, Mapping)
    )


@lru_cache(maxsize=8)
def load_runtime_capability_defaults(
    path: str | Path | None = None,
) -> tuple[str, ...]:
    return load_runtime_v3_defaults(path).default_capability_packs


def _kind_defaults(kind: Any) -> dict[str, Any]:
    from netsec_runtime_v3_contracts import ExecutionEnvironmentKind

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
