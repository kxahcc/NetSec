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



def discover_project_root() -> Path:
    """Find the checkout or portable bundle that owns Runtime V3 configs."""

    explicit = os.environ.get("NETSEC_PROJECT_ROOT", "").strip()
    if explicit:
        return Path(explicit).expanduser().resolve()
    candidates = [*Path(__file__).resolve().parents, Path.cwd().resolve()]
    for candidate in candidates:
        for parent in (candidate, *candidate.parents):
            if (
                parent / "configs" / "runtime-v3" / "environment-profiles.yaml"
            ).is_file():
                return parent
    return Path(__file__).resolve().parents[3]


ROOT = discover_project_root()
DEFAULT_CONFIG = ROOT / "configs" / "runtime-v3" / "defaults.yaml"
DEFAULT_PROFILES = ROOT / "configs" / "runtime-v3" / "environment-profiles.yaml"
OPERATOR_PROFILES = ROOT / "runtime" / "config" / "environment-profiles.yaml"
ENVIRONMENT_PROFILES_SCHEMA_VERSION = "netsec.runtime_v3_environment_profiles/1"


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
    }:
        return {
            "supports_shell": True,
            "supports_browser": True,
            "supports_binary_execution": True,
            "supports_long_running_process": True,
            "supports_persistent_workspace": True,
        }
    if kind is ExecutionEnvironmentKind.HYBRID:
        return {
            "supports_shell": True,
            "supports_browser": False,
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
    declared_supports_browser = bool(
        raw.get("supports_browser", defaults["supports_browser"])
    )
    limits = dict(raw.get("limits") or {})
    remote_shell = limits.get("remote_shell")
    browser_worker = False
    if remote_shell is not None:
        if kind is not ExecutionEnvironmentKind.HYBRID:
            raise ValueError("remote_shell requires environment kind=hybrid")
        if not isinstance(remote_shell, Mapping):
            raise ValueError("remote_shell environment limit must be an object")
        allowed_keys = {
            "host",
            "user",
            "port",
            "known_hosts_file",
            "identity_file",
            "certificate_file",
            "proxy_jump",
            "identities_only",
            "remote_workspace",
            "timeout_seconds",
            "capability_worker",
            "python_binary",
            "browser_worker",
            "browser_executable",
        }
        unknown = sorted(str(key) for key in remote_shell if key not in allowed_keys)
        if unknown:
            raise ValueError(
                "remote_shell accepts declared connection paths only; unexpected: "
                + ",".join(unknown)
            )
        host = str(remote_shell.get("host") or "").strip()
        user = str(remote_shell.get("user") or "").strip()
        known_hosts = str(remote_shell.get("known_hosts_file") or "").strip()
        identity_file = str(remote_shell.get("identity_file") or "").strip()
        certificate_file = str(remote_shell.get("certificate_file") or "").strip()
        proxy_jump = str(remote_shell.get("proxy_jump") or "").strip()
        if not host or any(char in host for char in " \t\r\n\x00"):
            raise ValueError("remote_shell.host is required")
        if any(char in user for char in " \t\r\n\x00"):
            raise ValueError("remote_shell.user must not contain whitespace")
        if not known_hosts or any(char in known_hosts for char in "\r\n\x00"):
            raise ValueError("remote_shell.known_hosts_file is required")
        if any(char in identity_file for char in "\r\n\x00"):
            raise ValueError("remote_shell.identity_file must not contain control characters")
        if any(char in certificate_file for char in "\r\n\x00"):
            raise ValueError("remote_shell.certificate_file must not contain control characters")
        if proxy_jump and (
            proxy_jump.startswith("-")
            or any(char in proxy_jump for char in " \t\r\n\x00")
        ):
            raise ValueError("remote_shell.proxy_jump must be a host chain without whitespace")
        identities_only = remote_shell.get("identities_only", False)
        if not isinstance(identities_only, bool):
            raise ValueError("remote_shell.identities_only must be boolean")
        port = int(remote_shell.get("port") or 22)
        if port < 1 or port > 65535:
            raise ValueError("remote_shell.port must be between 1 and 65535")
        remote_workspace = str(remote_shell.get("remote_workspace") or "/workspace").strip()
        if not remote_workspace.startswith("/") or remote_workspace.rstrip("/") == "":
            raise ValueError("remote_shell.remote_workspace must be a non-root absolute path")
        browser_worker = remote_shell.get("browser_worker", False)
        if not isinstance(browser_worker, bool):
            raise ValueError("remote_shell.browser_worker must be boolean")
        if declared_supports_browser and not browser_worker:
            raise ValueError(
                "remote_shell browser support requires remote_shell.browser_worker=true; "
                "host browser fallback is forbidden"
            )
        if browser_worker and not declared_supports_browser:
            raise ValueError(
                "remote_shell.browser_worker=true requires supports_browser=true"
            )
        browser_executable = str(remote_shell.get("browser_executable") or "").strip()
        if browser_executable and (
            browser_executable.startswith("-")
            or any(char in browser_executable for char in "\x00\r\n")
        ):
            raise ValueError(
                "remote_shell.browser_executable must be a plain executable path"
            )
        timeout = float(remote_shell.get("timeout_seconds") or 120)
        if timeout <= 0:
            raise ValueError("remote_shell.timeout_seconds must be positive")
        capability_worker = remote_shell.get("capability_worker", False)
        if not isinstance(capability_worker, bool):
            raise ValueError("remote_shell.capability_worker must be boolean")
        python_binary = str(remote_shell.get("python_binary") or "python3").strip()
        if (
            not python_binary
            or python_binary.startswith("-")
            or any(char in python_binary for char in "\x00\r\n")
        ):
            raise ValueError("remote_shell.python_binary must be a non-empty argv executable")
    local_browser_executable = str(limits.get("browser_executable") or "").strip()
    if local_browser_executable and (
        local_browser_executable.startswith("-")
        or any(char in local_browser_executable for char in "\x00\r\n")
    ):
        raise ValueError("browser_executable must be a plain executable path")
    if local_browser_executable:
        limits["browser_executable"] = local_browser_executable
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
    configured_providers = limits.get("available_providers")
    if (
        browser_worker
        and isinstance(configured_providers, list)
        and "python_runtime" not in configured_providers
    ):
        raise ValueError(
            "remote_shell.browser_worker=true requires python_runtime in available_providers"
        )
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
        title=str(raw.get("title") or "").strip(),
        description=str(raw.get("description") or "").strip(),
        kind=kind,
        workspace=str(raw.get("workspace") or ""),
        network_policy=str(raw.get("network_policy") or ""),
        filesystem_policy=str(raw.get("filesystem_policy") or ""),
        supports_shell=bool(raw.get("supports_shell", defaults["supports_shell"])),
        supports_browser=declared_supports_browser,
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


def runtime_v3_environment_operator_profiles_path() -> Path:
    explicit = os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES", "").strip()
    if explicit:
        return Path(explicit)
    overlay = os.environ.get(
        "NETSEC_RUNTIME_V3_ENVIRONMENT_OPERATOR_PROFILES",
        "",
    ).strip()
    return Path(overlay or OPERATOR_PROFILES)


def _profile_paths(config_path: Path) -> tuple[Path, ...]:
    explicit = os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES", "").strip()
    if explicit:
        return (Path(explicit),)
    base = config_path.parent / DEFAULT_PROFILES.name
    overlay = runtime_v3_environment_operator_profiles_path()
    if overlay.resolve() == base.resolve():
        return (base,)
    return (base, overlay)


def _read_profile_file(path: Path, *, required: bool) -> Mapping[str, Any]:
    if not path.exists():
        if required:
            raise ValueError(f"environment profile config is missing: {path}")
        return {}
    payload = yaml.safe_load(path.read_text(encoding="utf-8-sig")) or {}
    if not isinstance(payload, Mapping):
        raise ValueError("environment profile config must be an object")
    schema = str(payload.get("schema_version") or "").strip()
    if schema != ENVIRONMENT_PROFILES_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported environment profile schema: {schema or 'missing'}"
        )
    profiles = payload.get("profiles")
    if not isinstance(profiles, Mapping):
        raise ValueError("environment profile config requires a profiles mapping")
    return profiles


def load_environment_profile_mappings(
    path: str | Path,
    *,
    required: bool = False,
) -> dict[str, Any]:
    """Load one schema-checked profile mapping without implicit env overlays."""

    return dict(_read_profile_file(Path(path), required=required))


def _profile_mappings(config_path: Path) -> Mapping[str, Any]:
    paths = _profile_paths(config_path)
    merged: dict[str, Any] = {}
    for index, profiles_path in enumerate(paths):
        merged.update(
            _read_profile_file(
                profiles_path,
                required=index == 0 or len(paths) == 1,
            )
        )
    return merged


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


def validate_runtime_v3_environment_profile(
    raw: Mapping[str, Any],
    *,
    profile_name: str = "",
) -> ExecutionEnvironmentSpec:
    """Validate one operator profile without writing or starting a process."""

    if not isinstance(raw, Mapping):
        raise ValueError("environment profile must be an object")
    return _environment_from_raw(
        {**dict(raw), "profile": str(profile_name or "").strip()}
    )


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
