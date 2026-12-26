"""CLI operations for local, SSH, Docker and Remote MCP environments."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from agent.runtime import build_domain_pack_registry
from netsec_execution_service import (
    OperatorEnvironmentProfilePayload,
    OperatorEnvironmentProfileUpdate,
)
from netsec_runtime_v3_contracts import ExecutionEnvironmentKind

from .onboarding import check_environment_profile, environment_profile_store
from .runtime_home import RuntimeHome


DEFAULT_LOCAL_PACKS = (
    "web-api",
    "exec-whitebox",
    "recon",
    "assessment-planning",
)
DEFAULT_SSH_PACKS = (
    "web-api",
    "exec-whitebox",
    "recon",
    "assessment-planning",
)
DEFAULT_DOCKER_PACKS = (
    "web-api",
    "exec-whitebox",
    "assessment-planning",
)
DEFAULT_MCP_PACKS = ("mcp", "assessment-planning")
OPTIONAL_RUNTIME_PACK_IDS = frozenset({"mcp", "assessment-planning"})


def _values(raw: Iterable[str] | None) -> tuple[str, ...]:
    values: list[str] = []
    for item in raw or ():
        values.extend(
            part.strip()
            for part in str(item).split(",")
            if part.strip()
        )
    return tuple(dict.fromkeys(values))


def _pack_values(
    home: RuntimeHome,
    raw: Iterable[str] | None,
    *,
    defaults: tuple[str, ...],
) -> tuple[str, ...]:
    selected = _values(raw) or defaults
    workspace = (home.workspaces_dir / "_catalog").resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    registry = build_domain_pack_registry(workspace=workspace)
    try:
        installed = set(registry.installed_pack_ids)
    finally:
        registry.cleanup_runtime()
    unknown = sorted(set(selected) - installed - OPTIONAL_RUNTIME_PACK_IDS)
    if unknown:
        raise ValueError(
            "unknown capability packs: " + ", ".join(unknown)
        )
    return selected


def _environment_id(profile_id: str) -> str:
    return f"runtime-v3-cli-{profile_id}"


def _common_limits(args: Any) -> dict[str, Any]:
    limits: dict[str, Any] = {
        "approval_policy": str(getattr(args, "approval_policy", "manual") or "manual"),
    }
    if float(getattr(args, "timeout_seconds", 0) or 0) > 0:
        limits["timeout_seconds"] = float(args.timeout_seconds)
    return limits


def _local_payload(home: RuntimeHome, profile_id: str, args: Any) -> OperatorEnvironmentProfilePayload:
    limits = _common_limits(args)
    if getattr(args, "browser_executable", ""):
        limits["browser_executable"] = str(args.browser_executable).strip()
    if float(getattr(args, "browser_timeout_ms", 0) or 0) > 0:
        limits["browser_timeout_ms"] = int(args.browser_timeout_ms)
    return OperatorEnvironmentProfilePayload(
        title=args.title or profile_id,
        description=args.description or "Operator-created local Runtime V3 environment.",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        environment_id=args.environment_id or _environment_id(profile_id),
        workspace=str(Path(args.workspace).expanduser().resolve() if args.workspace else home.workspaces_dir),
        network_policy=args.network_policy or "operator_trusted",
        filesystem_policy="run_workspace",
        supports_shell=True,
        supports_browser=bool(args.browser),
        supports_binary_execution=True,
        supports_long_running_process=True,
        supports_persistent_workspace=True,
        allowed_packs=_pack_values(home, args.packs, defaults=DEFAULT_LOCAL_PACKS),
        available_providers=(
            "internal_service",
            "native_process",
            "python_runtime",
            "quickjs_runtime",
        ),
        limits=limits,
    )


def _ssh_payload(home: RuntimeHome, profile_id: str, args: Any) -> OperatorEnvironmentProfilePayload:
    def local_path(value: str) -> str:
        raw = str(value or "").strip()
        return str(Path(raw).expanduser().resolve()) if raw else ""

    remote_shell: dict[str, Any] = {
        "host": str(args.host or "").strip(),
        "user": str(args.user or "").strip(),
        "port": int(args.port or 22),
        "known_hosts_file": local_path(args.known_hosts),
        "identity_file": local_path(args.identity),
        "certificate_file": local_path(args.certificate),
        "proxy_jump": str(args.proxy_jump or "").strip(),
        "identities_only": bool(args.identities_only),
        "remote_workspace": str(args.remote_workspace or "/workspace").strip(),
        "capability_worker": bool(args.capability_worker),
        "python_binary": str(args.python_binary or "python3").strip(),
        "browser_worker": bool(args.browser_worker),
        "browser_executable": str(args.browser_executable or "").strip(),
    }
    limits = _common_limits(args)
    limits["remote_shell"] = remote_shell
    if float(getattr(args, "browser_timeout_ms", 0) or 0) > 0:
        limits["browser_timeout_ms"] = int(args.browser_timeout_ms)
    return OperatorEnvironmentProfilePayload(
        title=args.title or profile_id,
        description=args.description or "Operator-created SSH execution environment.",
        kind=ExecutionEnvironmentKind.HYBRID,
        environment_id=args.environment_id or _environment_id(profile_id),
        network_policy=args.network_policy or "operator_trusted",
        filesystem_policy="run_workspace",
        supports_shell=True,
        supports_browser=bool(args.browser_worker),
        supports_binary_execution=True,
        supports_long_running_process=True,
        supports_persistent_workspace=True,
        allowed_packs=_pack_values(home, args.packs, defaults=DEFAULT_SSH_PACKS),
        available_providers=("internal_service", "native_process", "python_runtime"),
        limits=limits,
    )


def _docker_payload(home: RuntimeHome, profile_id: str, args: Any) -> OperatorEnvironmentProfilePayload:
    limits = _common_limits(args)
    limits["container"] = {
        "mode": "docker",
        "engine": str(args.engine or "docker"),
        "image": str(args.image or "").strip(),
        "network_mode": str(args.network_mode or "none"),
        "workspace_mount": str(args.workspace_mount or "/workspace"),
        "user": str(args.container_user or "65532:65532"),
        "memory": str(args.memory or "1g"),
        "cpus": str(args.cpus or "2"),
        "pids_limit": int(args.pids_limit or 512),
        "tmpfs_size": str(args.tmpfs_size or "128m"),
        "timeout_seconds": float(args.timeout_seconds or 120),
        "output_limit": int(args.output_limit or 1_000_000),
        "env_allowlist": [],
    }
    limits["resource_reservation"] = {
        "cpu_cores": float(args.cpus or 2),
        "memory_mb": 1024,
        "workspace_mb": float(args.workspace_mb or 2048),
    }
    return OperatorEnvironmentProfilePayload(
        title=args.title or profile_id,
        description=args.description or "Operator-created Docker execution environment.",
        kind=ExecutionEnvironmentKind.CONTAINER,
        environment_id=args.environment_id or _environment_id(profile_id),
        workspace=str(Path(args.workspace).expanduser().resolve() if args.workspace else home.workspaces_dir),
        network_policy="isolated_container",
        filesystem_policy="container_workspace",
        supports_shell=True,
        supports_browser=False,
        supports_binary_execution=True,
        supports_long_running_process=True,
        supports_persistent_workspace=True,
        allowed_packs=_pack_values(home, args.packs, defaults=DEFAULT_DOCKER_PACKS),
        available_providers=("internal_service", "container_process", "python_runtime"),
        limits=limits,
    )


def _mcp_payload(home: RuntimeHome, profile_id: str, args: Any) -> OperatorEnvironmentProfilePayload:
    return OperatorEnvironmentProfilePayload(
        title=args.title or profile_id,
        description=args.description or "Remote MCP execution boundary using approved connectors.",
        kind=ExecutionEnvironmentKind.REMOTE_MCP,
        environment_id=args.environment_id or _environment_id(profile_id),
        network_policy="platform_policy",
        filesystem_policy="platform_workspace",
        supports_shell=False,
        supports_browser=False,
        supports_binary_execution=False,
        supports_long_running_process=False,
        supports_persistent_workspace=False,
        allowed_packs=_pack_values(home, args.packs, defaults=DEFAULT_MCP_PACKS),
        available_providers=("internal_service", "remote_mcp"),
        limits=_common_limits(args),
    )


def add_environment(home: RuntimeHome, kind: str, profile_id: str, args: Any) -> dict[str, Any]:
    builders = {
        "local": _local_payload,
        "ssh": _ssh_payload,
        "docker": _docker_payload,
        "mcp": _mcp_payload,
    }
    builder = builders.get(kind)
    if builder is None:
        raise ValueError(f"unsupported environment kind: {kind}")
    store = environment_profile_store(home)
    if not getattr(args, "environment_id", ""):
        try:
            existing = store.get_profile(profile_id)
        except ValueError:
            args.environment_id = _environment_id(profile_id)
        else:
            args.environment_id = existing.environment_id
    response = store.upsert(
        profile_id,
        OperatorEnvironmentProfileUpdate(
            profile=builder(home, profile_id, args),
            actor_id=str(getattr(args, "actor_id", "operator") or "operator"),
            reason=f"CLI added {kind} execution environment",
        ),
    )
    saved = next(
        item for item in response.profiles if item.profile_id == profile_id
    )
    return {
        "schema_version": "netsec.runtime_v3_environment_saved/1",
        "profiles_path": response.profiles_path,
        "profile": saved.model_dump(mode="json"),
    }


def list_environments(home: RuntimeHome) -> dict[str, Any]:
    response = environment_profile_store(home).response()
    return {
        "schema_version": "netsec.runtime_v3_environment_list/1",
        "profiles_path": response.profiles_path,
        "profiles": [
            {
                "profile_id": item.profile_id,
                "source": item.source,
                "title": item.title,
                "kind": item.kind,
                "environment_id": item.environment_id,
                "remote_access": item.remote_access,
                "supports_browser": item.supports_browser,
                "allowed_pack_count": len(item.allowed_packs),
            }
            for item in response.profiles
        ],
    }


def show_environment(home: RuntimeHome, profile_id: str) -> dict[str, Any]:
    store = environment_profile_store(home)
    spec = store.get_profile(profile_id)
    view = next(
        item for item in store.list_profiles() if item.profile_id == profile_id
    )
    return {
        "schema_version": "netsec.operator_environment_profile/1",
        "profile": view.model_dump(mode="json"),
        "spec": spec.model_dump(mode="json"),
    }


def remove_environment(home: RuntimeHome, profile_id: str) -> dict[str, Any]:
    response = environment_profile_store(home).delete(profile_id)
    return {
        "schema_version": "netsec.runtime_v3_environment_removed/1",
        "profile_id": profile_id,
        "profiles_path": response.profiles_path,
        "remaining_profiles": [item.profile_id for item in response.profiles],
    }


__all__ = [
    "add_environment",
    "check_environment_profile",
    "list_environments",
    "remove_environment",
    "show_environment",
]
