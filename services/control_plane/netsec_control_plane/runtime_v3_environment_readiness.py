"""Unified readiness projection for one Runtime V3 execution environment."""

from __future__ import annotations

import inspect
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from agent.providers.providers import (
    ContainerProcessRunner,
    LocalProcessRunner,
    SshProcessRunner,
)
from netsec_execution_service import create_browser_driver, create_process_runner
from netsec_runtime_v3_contracts import (
    CapabilityPreflightItem,
    ExecutionEnvironmentSpec,
)


ENVIRONMENT_READINESS_SCHEMA = "netsec.operator_environment_readiness/1"


class EnvironmentReadinessCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    check_id: str
    category: Literal["process", "browser", "remote_python"]
    provider: str
    status: Literal["available", "unverified", "unavailable", "disabled"]
    required: bool = False
    detail: str = ""
    repair_hint: str = ""


class EnvironmentCapabilityIssue(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    capability_id: str
    status: Literal["unavailable", "unverified"]
    provider: str = ""
    reason: str = ""


class OperatorEnvironmentReadinessResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = ENVIRONMENT_READINESS_SCHEMA
    profile_id: str
    environment_id: str
    kind: str
    remote_access: str
    status: Literal["ready", "unverified", "degraded", "blocked"]
    checked_at: datetime
    probe: bool = False
    checks: tuple[EnvironmentReadinessCheck, ...] = ()
    capability_counts: dict[str, int] = {}
    capability_issues: tuple[EnvironmentCapabilityIssue, ...] = ()
    warnings: tuple[str, ...] = ()


def _remote_access(environment: ExecutionEnvironmentSpec) -> str:
    if isinstance(environment.limits.get("remote_shell"), Mapping):
        return "ssh_remote_vm"
    if environment.kind.value == "container":
        return "container"
    if environment.kind.value == "remote_mcp":
        return "remote_mcp"
    if environment.kind.value == "platform_sandbox":
        return "platform_sandbox"
    return "local"


def invoke_capability_preflight(
    provider: Callable[..., Any] | None,
    environment_profile: str,
) -> tuple[CapabilityPreflightItem, ...]:
    """Call either the legacy zero-argument or profile-aware preflight provider."""

    if not callable(provider):
        return ()
    try:
        supports_profile = len(inspect.signature(provider).parameters) > 0
    except (TypeError, ValueError):
        supports_profile = False
    raw = (
        provider(environment_profile)
        if environment_profile and supports_profile
        else provider()
    )
    return tuple(raw or ())


def _process_check(
    environment: ExecutionEnvironmentSpec,
    runner: Any,
    *,
    probe: bool,
) -> EnvironmentReadinessCheck:
    required = bool(
        environment.supports_shell
        or environment.supports_binary_execution
        or environment.supports_long_running_process
    )
    if not required:
        return EnvironmentReadinessCheck(
            check_id="process_runner",
            category="process",
            provider="disabled",
            status="disabled",
            detail="the environment does not advertise process execution",
        )
    if runner is None:
        return EnvironmentReadinessCheck(
            check_id="process_runner",
            category="process",
            provider="unavailable",
            status="unavailable",
            required=True,
            detail="no process runner could be constructed for the selected environment",
            repair_hint="verify the container engine/image or the SSH connection profile",
        )
    provider = (
        "ssh_remote"
        if isinstance(runner, SshProcessRunner)
        else "container_docker"
        if isinstance(runner, ContainerProcessRunner)
        else "local_process"
    )
    if isinstance(runner, LocalProcessRunner):
        return EnvironmentReadinessCheck(
            check_id="process_runner",
            category="process",
            provider=provider,
            status="available",
            required=True,
            detail="local process execution is available",
        )
    if not probe:
        return EnvironmentReadinessCheck(
            check_id="process_runner",
            category="process",
            provider=provider,
            status="unverified",
            required=True,
            detail="process provider is configured but has not been probed",
            repair_hint="run readiness with probe=true to verify the effective execution boundary",
        )
    try:
        if isinstance(runner, SshProcessRunner):
            completed = runner.run(["sh", "-c", "exit 0"])
        else:
            completed = runner.runner.run(
                [runner.engine, "image", "inspect", runner.image]
            )
    except Exception as exc:  # noqa: BLE001 - readiness must return structured status
        return EnvironmentReadinessCheck(
            check_id="process_runner",
            category="process",
            provider=provider,
            status="unavailable",
            required=True,
            detail=f"process readiness probe failed: {type(exc).__name__}: {exc}"[:800],
            repair_hint="verify network access, credentials, engine daemon and configured image",
        )
    available = int(completed.exit_code) == 0
    detail = (
        "the selected execution boundary accepted a bounded no-op probe"
        if available
        else str(completed.stderr or completed.stdout or "probe command failed").strip()[:800]
    )
    return EnvironmentReadinessCheck(
        check_id="process_runner",
        category="process",
        provider=provider,
        status="available" if available else "unavailable",
        required=True,
        detail=detail,
        repair_hint=(
            ""
            if available
            else "verify network access, credentials, engine daemon and configured image"
        ),
    )


def _browser_check(
    environment: ExecutionEnvironmentSpec,
    driver: Any,
    *,
    probe: bool,
) -> EnvironmentReadinessCheck:
    if not environment.supports_browser:
        return EnvironmentReadinessCheck(
            check_id="browser_runtime",
            category="browser",
            provider="disabled",
            status="disabled",
            detail="browser capability is disabled for this environment",
        )
    remote_shell = environment.limits.get("remote_shell")
    remote = isinstance(remote_shell, Mapping)
    provider = "playwright_remote_worker" if remote else "playwright_local"
    configured_providers = environment.limits.get("available_providers")
    if (
        remote
        and isinstance(configured_providers, list)
        and "python_runtime" not in configured_providers
    ):
        return EnvironmentReadinessCheck(
            check_id="browser_runtime",
            category="browser",
            provider=provider,
            status="unavailable",
            required=True,
            detail="remote browser worker is enabled but python_runtime is not advertised by this profile",
            repair_hint="add python_runtime to available_providers so browser capability resolution can select its handler",
        )
    if driver is None:
        return EnvironmentReadinessCheck(
            check_id="browser_runtime",
            category="browser",
            provider=provider,
            status="unavailable",
            required=True,
            detail=(
                "remote browser support requires remote_shell.browser_worker=true and an SSH runner"
                if remote
                else "local Playwright browser support is not installed or not constructible"
            ),
            repair_hint=(
                "enable remote_shell.browser_worker, install the Runtime package and Playwright in the remote VM, and include python_runtime in available_providers"
                if remote
                else "install the browser optional dependency and Chromium"
            ),
        )
    if not probe:
        return EnvironmentReadinessCheck(
            check_id="browser_runtime",
            category="browser",
            provider=provider,
            status="unverified" if remote else "available",
            required=True,
            detail=(
                "remote browser worker is configured but has not been probed"
                if remote
                else "Playwright package is installed; probe=true performs a real Chromium launch"
            ),
            repair_hint=(
                "run readiness with probe=true to start the remote worker and verify Chromium"
                if remote
                else ""
            ),
        )
    result = driver.probe()
    status = str(result.get("status") or "unavailable")
    if status not in {"available", "unavailable"}:
        status = "unavailable"
    return EnvironmentReadinessCheck(
        check_id="browser_runtime",
        category="browser",
        provider=str(result.get("provider") or provider),
        status=status,
        required=True,
        detail=str(result.get("detail") or "")[:800],
        repair_hint=(
            ""
            if status == "available"
            else "verify Playwright, Chromium and remote worker dependencies in the selected environment"
        ),
    )


def _remote_python_check(
    environment: ExecutionEnvironmentSpec,
    runner: Any,
    *,
    probe: bool,
) -> EnvironmentReadinessCheck:
    remote_shell = environment.limits.get("remote_shell")
    if not isinstance(remote_shell, Mapping):
        return EnvironmentReadinessCheck(
            check_id="remote_python_worker",
            category="remote_python",
            provider="disabled",
            status="disabled",
            detail="remote Python capability worker is only applicable to SSH environments",
        )
    if remote_shell.get("capability_worker") is not True:
        return EnvironmentReadinessCheck(
            check_id="remote_python_worker",
            category="remote_python",
            provider="remote_capability_worker",
            status="disabled",
            detail="workspace-scoped Python capabilities remain unavailable without an explicit remote worker opt-in",
        )
    python_binary = str(remote_shell.get("python_binary") or "python3")
    if not isinstance(runner, SshProcessRunner):
        return EnvironmentReadinessCheck(
            check_id="remote_python_worker",
            category="remote_python",
            provider="remote_capability_worker",
            status="unavailable",
            detail="remote capability worker is enabled but no SSH runner is available",
            repair_hint="verify the SSH profile and runtime package installation",
        )
    if not probe:
        return EnvironmentReadinessCheck(
            check_id="remote_python_worker",
            category="remote_python",
            provider="remote_capability_worker",
            status="unverified",
            detail="remote Python worker is configured but has not been probed",
            repair_hint="run readiness with probe=true to verify the remote interpreter and package",
        )
    try:
        completed = runner.run(
            [python_binary, "-c", "import agent.tools.remote_capability_worker"]
        )
    except Exception as exc:  # noqa: BLE001 - readiness must return structured status
        return EnvironmentReadinessCheck(
            check_id="remote_python_worker",
            category="remote_python",
            provider="remote_capability_worker",
            status="unavailable",
            detail=f"remote Python worker probe failed: {type(exc).__name__}: {exc}"[:800],
            repair_hint="verify python_binary and install the Runtime V3 capabilities package in the remote VM",
        )
    available = int(completed.exit_code) == 0
    return EnvironmentReadinessCheck(
        check_id="remote_python_worker",
        category="remote_python",
        provider="remote_capability_worker",
        status="available" if available else "unavailable",
        detail=(
            "remote interpreter imported the Runtime V3 capability worker"
            if available
            else str(completed.stderr or completed.stdout or "worker import failed").strip()[:800]
        ),
        repair_hint=(
            ""
            if available
            else "verify python_binary and install the Runtime V3 capabilities package in the remote VM"
        ),
    )


def build_environment_readiness(
    *,
    profile_id: str,
    environment: ExecutionEnvironmentSpec,
    preflight_items: Sequence[CapabilityPreflightItem] = (),
    probe: bool = False,
    preflight_warning: str = "",
    runner_factory: Callable[..., Any] = create_process_runner,
    browser_factory: Callable[..., Any] = create_browser_driver,
) -> OperatorEnvironmentReadinessResponse:
    """Project structural checks, live probes and capability preflight together."""

    runner: Any = None
    process_error = ""
    try:
        runner = runner_factory(environment)
    except Exception as exc:  # noqa: BLE001 - readiness must return structured status
        process_error = f"{type(exc).__name__}: {exc}"
    if (
        runner is None
        and not process_error
        and environment.kind.value in {"local_vm", "hybrid"}
        and not isinstance(environment.limits.get("remote_shell"), Mapping)
        and not isinstance(environment.limits.get("container"), Mapping)
    ):
        runner = LocalProcessRunner(
            timeout_seconds=float(environment.limits.get("timeout_seconds") or 120)
        )
    checks: list[EnvironmentReadinessCheck] = []
    process_check = _process_check(environment, runner, probe=probe)
    if process_error and process_check.status != "disabled":
        process_check = process_check.model_copy(
            update={
                "status": "unavailable",
                "required": True,
                "detail": process_error[:800],
            }
        )
    checks.append(process_check)
    browser_driver: Any = None
    try:
        browser_driver = browser_factory(
            environment,
            process_runner=runner,
        )
        browser_check = _browser_check(environment, browser_driver, probe=probe)
    except Exception as exc:  # noqa: BLE001 - readiness must return structured status
        browser_check = EnvironmentReadinessCheck(
            check_id="browser_runtime",
            category="browser",
            provider="playwright_remote_worker"
            if isinstance(environment.limits.get("remote_shell"), Mapping)
            else "playwright_local",
            status="unavailable",
            required=True,
            detail=f"browser runtime construction failed: {type(exc).__name__}: {exc}"[:800],
        )
    finally:
        if browser_driver is not None:
            try:
                browser_driver.close_all()
            except Exception:  # noqa: BLE001 - readiness cleanup is best-effort
                pass
    checks.append(browser_check)
    checks.append(_remote_python_check(environment, runner, probe=probe))

    counts = {"available": 0, "unverified": 0, "unavailable": 0}
    issues: list[EnvironmentCapabilityIssue] = []
    for item in preflight_items:
        status = str(item.status or "unavailable")
        if status not in counts:
            status = "unavailable"
        counts[status] += 1
        if status != "available":
            provider = getattr(item.selected_provider, "value", item.selected_provider)
            issues.append(
                EnvironmentCapabilityIssue(
                    capability_id=item.capability_id,
                    status=status,
                    provider=str(provider or ""),
                    reason=str(item.reason or ""),
                )
            )

    warnings: list[str] = []
    if preflight_warning:
        warnings.append(preflight_warning)
    for check in checks:
        if check.status in {"unavailable", "unverified"}:
            warnings.append(f"{check.check_id}: {check.detail}")
    if any(check.required and check.status == "unavailable" for check in checks):
        overall = "blocked"
    elif any(check.status == "unverified" for check in checks):
        overall = "unverified"
    elif any(check.status == "unavailable" for check in checks) or counts["unavailable"]:
        overall = "degraded"
    else:
        overall = "ready"
    return OperatorEnvironmentReadinessResponse(
        profile_id=profile_id,
        environment_id=environment.environment_id,
        kind=environment.kind.value,
        remote_access=_remote_access(environment),
        status=overall,
        checked_at=datetime.now(timezone.utc),
        probe=probe,
        checks=tuple(checks),
        capability_counts=counts,
        capability_issues=tuple(issues),
        warnings=tuple(dict.fromkeys(warnings)),
    )


__all__ = [
    "ENVIRONMENT_READINESS_SCHEMA",
    "EnvironmentCapabilityIssue",
    "EnvironmentReadinessCheck",
    "OperatorEnvironmentReadinessResponse",
    "build_environment_readiness",
    "invoke_capability_preflight",
]
