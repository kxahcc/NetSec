"""Select Runtime V3 process and browser adapters from an environment profile."""

from __future__ import annotations

import importlib.util
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agent.providers.providers import (
    ContainerProcessRunner,
    LocalProcessRunner,
    PlaywrightBrowserDriver,
    SshProcessRunner,
)
from agent.providers.remote_browser import RemotePlaywrightBrowserDriver
from netsec_runtime_v3_contracts import (
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    execution_environment_isolation_reason,
)


ProcessRunner = SshProcessRunner | ContainerProcessRunner | LocalProcessRunner


def remote_python_runtime_binary(environment: ExecutionEnvironmentSpec) -> str:
    """Return the remote capability-worker interpreter when explicitly enabled."""

    raw = environment.limits.get("remote_shell")
    if not isinstance(raw, Mapping) or raw.get("capability_worker") is not True:
        return ""
    return str(raw.get("python_binary") or "python3").strip()


def workspace_runtime_is_local(environment: ExecutionEnvironmentSpec) -> bool:
    """Return whether workspace-scoped Python handlers may run in this process."""

    if environment.limits.get("remote_shell") is not None:
        return False
    if environment.kind == ExecutionEnvironmentKind.CONTAINER:
        raw = environment.limits.get("container")
        if isinstance(raw, Mapping):
            return str(raw.get("mode") or "current").strip().lower() != "docker"
    return True


def create_process_runner(
    environment: ExecutionEnvironmentSpec,
    *,
    workspace: str | Path | None = None,
) -> ProcessRunner | None:
    raw = environment.limits.get("remote_shell")
    if raw is not None:
        if not isinstance(raw, Mapping):
            raise ValueError("remote_shell environment limit must be an object")
        reservation = environment.limits.get("resource_reservation")
        reservation = reservation if isinstance(reservation, Mapping) else {}
        workspace_mb = float(reservation.get("workspace_mb") or 2048)
        return SshProcessRunner(
            host=str(raw.get("host") or ""),
            user=str(raw.get("user") or ""),
            port=int(raw.get("port") or 22),
            known_hosts_file=str(raw.get("known_hosts_file") or ""),
            identity_file=str(raw.get("identity_file") or ""),
            certificate_file=str(raw.get("certificate_file") or ""),
            proxy_jump=str(raw.get("proxy_jump") or ""),
            identities_only=bool(raw.get("identities_only", False)),
            workspace=workspace,
            remote_workspace=str(raw.get("remote_workspace") or "/workspace"),
            timeout_seconds=float(raw.get("timeout_seconds") or 120),
            isolate_run_workspace=workspace is not None,
            workspace_limit_bytes=max(1, int(workspace_mb * 1024 * 1024)),
        )
    if environment.kind != ExecutionEnvironmentKind.CONTAINER:
        return None
    raw = environment.limits.get("container")
    if not isinstance(raw, Mapping):
        return None
    mode = str(raw.get("mode") or "current").strip().lower()
    if mode == "current":
        return LocalProcessRunner(
            timeout_seconds=float(raw.get("timeout_seconds") or 120),
            output_limit=int(raw.get("output_limit") or 1_000_000),
        )
    if mode != "docker":
        raise ValueError("container mode must be current or docker")
    engine = str(raw.get("engine") or "docker").strip()
    image = str(raw.get("image") or "").strip()
    if not engine or not image or shutil.which(engine) is None:
        return None
    mount_workspace = Path(workspace).resolve() if workspace else Path(
        environment.workspace or "."
    ).resolve()
    return ContainerProcessRunner(
        engine=engine,
        image=image,
        workspace=mount_workspace,
        workspace_mount=str(raw.get("workspace_mount") or "/workspace"),
        network_mode=str(raw.get("network_mode") or "none"),
        user=str(raw.get("user") or "65532:65532"),
        memory=str(raw.get("memory") or "1g"),
        cpus=str(raw.get("cpus") or "2"),
        pids_limit=int(raw.get("pids_limit") or 512),
        tmpfs_size=str(raw.get("tmpfs_size") or "128m"),
        timeout_seconds=float(raw.get("timeout_seconds") or 120),
        output_limit=int(raw.get("output_limit") or 1_000_000),
        env_allowlist=tuple(
            str(item)
            for item in raw.get("env_allowlist", ())
            if str(item)
        ),
    )


def process_provider_kind(
    environment: ExecutionEnvironmentSpec,
) -> CapabilityProviderKind:
    if environment.kind == ExecutionEnvironmentKind.CONTAINER:
        return CapabilityProviderKind.CONTAINER_PROCESS
    return CapabilityProviderKind.NATIVE_PROCESS


def ephemeral_execution_boundary_reason(
    environment: ExecutionEnvironmentSpec,
    process_runner: ProcessRunner | None,
) -> str:
    """Verify that an ephemeral target Run has a concrete isolated boundary."""

    reason = execution_environment_isolation_reason(environment)
    if reason:
        return reason
    if not isinstance(process_runner, ContainerProcessRunner):
        return (
            "ephemeral target requires a live container process runner; "
            "host or remote-shell execution is not permitted"
        )
    if process_runner.network_mode == "host":
        return "ephemeral target container cannot use host networking"
    if process_runner.env_allowlist:
        return "ephemeral target container must not receive an environment allowlist"
    if str(process_runner.workspace_mount).rstrip("/") == "":
        return "ephemeral target container workspace mount is invalid"
    return ""


def create_browser_driver(
    environment: ExecutionEnvironmentSpec,
    *,
    policy: Any | None = None,
    process_runner: ProcessRunner | None = None,
) -> PlaywrightBrowserDriver | RemotePlaywrightBrowserDriver | None:
    if not environment.supports_browser:
        return None
    remote_shell = environment.limits.get("remote_shell")
    if remote_shell is not None:
        if (
            not isinstance(remote_shell, Mapping)
            or remote_shell.get("browser_worker") is not True
        ):
            return None
        runner = process_runner or create_process_runner(environment)
        if not isinstance(runner, SshProcessRunner):
            return None
        scope_targets: tuple[str, ...] | None = None
        if policy is not None:
            scope = getattr(policy, "scope", None)
            export_targets = getattr(scope, "export_targets", None)
            scope_targets = (
                tuple(str(item) for item in export_targets())
                if callable(export_targets)
                else ()
            )
        return RemotePlaywrightBrowserDriver(
            runner=runner,
            python_binary=str(remote_shell.get("python_binary") or "python3"),
            headless=bool(environment.limits.get("headless_browser", True)),
            timeout_ms=int(environment.limits.get("browser_timeout_ms") or 30_000),
            executable_path=str(remote_shell.get("browser_executable") or ""),
            scope_targets=scope_targets,
        )
    if environment.kind in {
        ExecutionEnvironmentKind.PLATFORM_SANDBOX,
        ExecutionEnvironmentKind.REMOTE_MCP,
    }:
        return None
    if importlib.util.find_spec("playwright") is None:
        return None
    return PlaywrightBrowserDriver(
        headless=bool(environment.limits.get("headless_browser", True)),
        timeout_ms=int(environment.limits.get("browser_timeout_ms") or 30_000),
        executable_path=str(environment.limits.get("browser_executable") or ""),
        request_guard=(
            None
            if policy is None
            else lambda url: (
                url.casefold().startswith(("about:", "data:", "blob:"))
                or policy.scope.authorize(url).allowed
            )
        ),
    )
