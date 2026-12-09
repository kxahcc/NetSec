from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import CapabilityRegistry  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    CapabilityDescriptor,
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


def _registry() -> CapabilityRegistry:
    capability = CapabilityDescriptor(
        capability_id="web.http",
        domains=("web", "api"),
        description="Issue an HTTP request.",
        input_schema={"url": {"type": "string"}},
        provider_chain=(
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.CONTAINER_PROCESS,
            CapabilityProviderKind.PLATFORM_API,
            CapabilityProviderKind.REMOTE_MCP,
            CapabilityProviderKind.PYTHON_RUNTIME,
        ),
    )

    def handler(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        if arguments.get("mode") == "timeout":
            raise TimeoutError("slow provider")
        if arguments.get("mode") == "crash":
            raise RuntimeError("broken provider")
        return {
            "kind": "http_response",
            "status": "ok",
            "summary": f"{provider.value}:{arguments.get('url', '')}",
            "payload": {"ok": True},
        }

    handlers = {
        provider: handler
        for provider in (
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.CONTAINER_PROCESS,
            CapabilityProviderKind.PLATFORM_API,
            CapabilityProviderKind.REMOTE_MCP,
            CapabilityProviderKind.PYTHON_RUNTIME,
        )
    }
    return CapabilityRegistry((capability,), handlers)


def _task(**updates) -> TaskSpec:
    values = {
        "task_id": "task-1",
        "objective": "Probe a target.",
        "task_type": "web",
        "capability_packs": ("web",),
    }
    values.update(updates)
    return TaskSpec(**values)


def _environment(kind: ExecutionEnvironmentKind) -> ExecutionEnvironmentSpec:
    return ExecutionEnvironmentSpec(environment_id=f"env-{kind.value}", kind=kind)


def test_task_capability_filtering_and_local_provider_selection() -> None:
    registry = _registry()

    assert [item.capability_id for item in registry.capabilities_for_task(_task())] == [
        "web.http"
    ]
    assert registry.capabilities_for_task(_task(capability_packs=("binary",))) == ()
    resolution = registry.resolve(
        "web.http", _environment(ExecutionEnvironmentKind.LOCAL_VM)
    )
    assert resolution.available is True
    assert resolution.selected_provider == CapabilityProviderKind.NATIVE_PROCESS


def test_container_and_platform_environment_use_their_provider() -> None:
    registry = _registry()
    container = registry.resolve(
        "web.http", _environment(ExecutionEnvironmentKind.CONTAINER)
    )
    platform = registry.resolve(
        "web.http", _environment(ExecutionEnvironmentKind.PLATFORM_SANDBOX)
    )

    assert container.selected_provider == CapabilityProviderKind.CONTAINER_PROCESS
    assert platform.selected_provider == CapabilityProviderKind.PLATFORM_API


def test_missing_capability_becomes_observation_not_exception() -> None:
    registry = _registry()
    observation = registry.execute(
        run_id="run-1",
        step=1,
        task=_task(capability_packs=("binary",)),
        environment=_environment(ExecutionEnvironmentKind.REMOTE_MCP),
        capability_id="web.http",
        arguments={"url": "http://target.test"},
    )

    assert observation.status == "blocked"
    assert observation.error_code == ActionErrorCode.CAPABILITY_UNAVAILABLE


def test_timeout_and_crash_are_normalized() -> None:
    registry = _registry()
    environment = _environment(ExecutionEnvironmentKind.LOCAL_VM)
    timeout = registry.execute(
        run_id="run-1",
        step=1,
        task=_task(),
        environment=environment,
        capability_id="web.http",
        arguments={"url": "http://target.test", "mode": "timeout"},
    )
    crash = registry.execute(
        run_id="run-1",
        step=2,
        task=_task(),
        environment=environment,
        capability_id="web.http",
        arguments={"url": "http://target.test", "mode": "crash"},
    )

    assert timeout.error_code == ActionErrorCode.TIMEOUT
    assert timeout.retryable is True
    assert crash.error_code == ActionErrorCode.TOOL_CRASHED
    assert crash.status == "error"


def test_invalid_arguments_fail_before_provider_execution() -> None:
    registry = _registry()
    observation = registry.execute(
        run_id="run-1",
        step=1,
        task=_task(),
        environment=_environment(ExecutionEnvironmentKind.LOCAL_VM),
        capability_id="web.http",
        arguments={},
    )

    assert observation.error_code == ActionErrorCode.INVALID_ARGUMENT
    assert observation.status == "error"
