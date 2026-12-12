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
    EffectClass,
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
        if (
            arguments.get("mode") == "timeout"
            and provider == CapabilityProviderKind.NATIVE_PROCESS
        ):
            raise TimeoutError("slow provider")
        if arguments.get("mode") == "crash":
            raise RuntimeError("broken provider")
        if (
            arguments.get("mode") == "native_error"
            and provider == CapabilityProviderKind.NATIVE_PROCESS
        ):
            return {
                "kind": "native_error",
                "status": "error",
                "error_code": ActionErrorCode.TRANSPORT_ERROR,
                "provider_fallback_allowed": True,
                "summary": "native transport closed",
            }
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


def test_preflight_filters_missing_binary_and_preserves_remote_uncertainty() -> None:
    missing_binary = CapabilityDescriptor(
        capability_id="fixture.missing",
        domains=("fixture",),
        description="Requires an unavailable fixture binary.",
        provider_chain=(
            CapabilityProviderKind.PYTHON_RUNTIME,
            CapabilityProviderKind.REMOTE_MCP,
        ),
        metadata={"binary": "definitely-missing-runtime-v3-binary"},
    )
    available = CapabilityDescriptor(
        capability_id="fixture.python",
        domains=("fixture",),
        description="Uses the Python runtime.",
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        metadata={"binary": "python"},
    )
    registry = CapabilityRegistry(
        (missing_binary, available),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: {},
            CapabilityProviderKind.REMOTE_MCP: lambda arguments, task, provider: {},
        },
    )
    task = _task(capability_packs=("fixture",))

    local = {
        item.capability_id: item
        for item in registry.preflight(
            task,
            _environment(ExecutionEnvironmentKind.LOCAL_VM),
        )
    }
    remote = {
        item.capability_id: item
        for item in registry.preflight(
            task,
            ExecutionEnvironmentSpec(
                environment_id="remote",
                kind=ExecutionEnvironmentKind.REMOTE_MCP,
                limits={"available_providers": ["remote_mcp"]},
            ),
        )
    }

    assert local["fixture.missing"].status == "unavailable"
    assert "not installed" in local["fixture.missing"].reason
    assert local["fixture.python"].status == "available"
    assert remote["fixture.missing"].status == "unverified"


def test_read_only_timeout_falls_back_and_crash_stays_visible() -> None:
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

    assert timeout.status == "ok"
    assert timeout.payload["provider_attempts"] == [
        {
            "provider": CapabilityProviderKind.NATIVE_PROCESS.value,
            "status": "timeout",
            "error": "slow provider",
        },
        {
            "provider": CapabilityProviderKind.PYTHON_RUNTIME.value,
            "status": "ok",
            "error_code": "",
        },
    ]
    assert crash.error_code == ActionErrorCode.TOOL_CRASHED
    assert crash.status == "error"


def test_provider_without_handler_is_skipped_in_the_chain() -> None:
    capability = CapabilityDescriptor(
        capability_id="web.http",
        domains=("web",),
        description="Issue an HTTP request.",
        input_schema={"url": {"type": "string"}},
        provider_chain=(
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.PYTHON_RUNTIME,
        ),
    )

    def python_handler(arguments, task, provider):
        del task
        return {
            "kind": "http_response",
            "status": "ok",
            "summary": arguments["url"],
            "payload": {"provider": provider.value},
        }

    registry = CapabilityRegistry(
        (capability,),
        {CapabilityProviderKind.PYTHON_RUNTIME: python_handler},
    )
    environment = _environment(ExecutionEnvironmentKind.LOCAL_VM)

    resolution = registry.resolve("web.http", environment)
    observation = registry.execute(
        run_id="run-1",
        step=1,
        task=_task(),
        environment=environment,
        capability_id="web.http",
        arguments={"url": "http://target.test"},
    )

    assert resolution.selected_provider == CapabilityProviderKind.PYTHON_RUNTIME
    assert observation.status == "ok"
    assert observation.payload["provider"] == CapabilityProviderKind.PYTHON_RUNTIME.value


def test_mutating_provider_failure_never_falls_back_after_possible_effect() -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.write",
        domains=("fixture",),
        description="Apply a mutation.",
        input_schema={},
        provider_chain=(
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.PYTHON_RUNTIME,
        ),
        effect_class=EffectClass.MUTATING,
    )
    calls: list[str] = []

    def native_handler(arguments, task, provider):
        del arguments, task
        calls.append(provider.value)
        raise OSError("connection dropped after dispatch")

    def python_handler(arguments, task, provider):
        del arguments, task
        calls.append(provider.value)
        return {"kind": "mutation", "status": "ok", "summary": "should not run"}

    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.NATIVE_PROCESS: native_handler,
            CapabilityProviderKind.PYTHON_RUNTIME: python_handler,
        },
    )
    observation = registry.execute(
        run_id="run-1",
        step=1,
        task=_task(capability_packs=("fixture",)),
        environment=_environment(ExecutionEnvironmentKind.LOCAL_VM),
        capability_id="fixture.write",
        arguments={},
    )

    assert calls == [CapabilityProviderKind.NATIVE_PROCESS.value]
    assert observation.error_code == ActionErrorCode.TRANSPORT_ERROR
    assert observation.status == "error"


def test_observation_level_read_only_error_can_use_the_next_provider() -> None:
    registry = _registry()
    observation = registry.execute(
        run_id="run-1",
        step=1,
        task=_task(),
        environment=_environment(ExecutionEnvironmentKind.LOCAL_VM),
        capability_id="web.http",
        arguments={"url": "http://target.test", "mode": "native_error"},
    )

    assert observation.status == "ok"
    assert observation.payload["provider_attempts"] == [
        {
            "provider": CapabilityProviderKind.NATIVE_PROCESS.value,
            "status": "error",
            "error_code": ActionErrorCode.TRANSPORT_ERROR.value,
        },
        {
            "provider": CapabilityProviderKind.PYTHON_RUNTIME.value,
            "status": "ok",
            "error_code": "",
        },
    ]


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
