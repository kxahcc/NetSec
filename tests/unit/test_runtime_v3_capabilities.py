from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any, Mapping

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import CapabilityRegistry  # noqa: E402
from agent.kernel.errors import ToolTimeoutError  # noqa: E402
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
        input_schema={
            "url": {"type": "string"},
            "mode": {"type": "string", "required": False},
        },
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


def test_capability_descriptor_timeout_is_enforced_by_platform() -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.slow",
        domains=("fixture",),
        description="A provider that overruns its capability timeout.",
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        requires_scope=False,
        scope_type="none",
        timeout_seconds=1,
    )

    def slow_handler(arguments, task, provider):
        del arguments, task, provider
        time.sleep(1.1)
        return {"status": "ok", "summary": "late result"}

    registry = CapabilityRegistry(
        (capability,),
        {CapabilityProviderKind.PYTHON_RUNTIME: slow_handler},
    )
    observation = registry.execute(
        run_id="run-timeout",
        step=0,
        task=_task(capability_packs=("fixture",)),
        environment=ExecutionEnvironmentSpec(
            environment_id="local-timeout",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            limits={"available_providers": ["python_runtime"]},
        ),
        capability_id="fixture.slow",
        arguments={},
    )

    assert observation.error_code == ActionErrorCode.TIMEOUT


def test_capability_timeout_preserves_partial_provider_output() -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.partial-timeout",
        domains=("fixture",),
        description="A provider that times out after producing partial evidence.",
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        requires_scope=False,
        scope_type="none",
        timeout_seconds=1,
    )

    def partial_handler(arguments, task, provider):
        del arguments, task, provider
        raise ToolTimeoutError(
            "fixture timed out",
            stdout="partial stdout evidence",
            stderr="partial stderr warning",
            stdout_truncated=True,
            stderr_truncated=False,
        )

    registry = CapabilityRegistry(
        (capability,),
        {CapabilityProviderKind.PYTHON_RUNTIME: partial_handler},
    )
    observation = registry.execute(
        run_id="run-partial-timeout",
        step=0,
        task=_task(capability_packs=("fixture",)),
        environment=ExecutionEnvironmentSpec(
            environment_id="local-partial-timeout",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            limits={"available_providers": ["python_runtime"]},
        ),
        capability_id="fixture.partial-timeout",
        arguments={},
    )

    assert observation.error_code is ActionErrorCode.TIMEOUT
    assert observation.payload["timed_out"] is True
    assert observation.payload["partial_output"] is True
    assert observation.payload["stdout"] == "partial stdout evidence"
    assert observation.payload["stderr"] == "partial stderr warning"
    assert observation.payload["stdout_truncated"] is True
    assert observation.payload["stderr_truncated"] is False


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


def test_observation_error_without_explicit_fallback_does_not_switch_provider() -> None:
    calls: list[str] = []
    capability = CapabilityDescriptor(
        capability_id="fixture.read",
        domains=("fixture",),
        description="Read through a provider chain.",
        provider_chain=(
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.PYTHON_RUNTIME,
        ),
        requires_scope=False,
        scope_type="none",
    )

    def native(arguments, task, provider):
        del arguments, task, provider
        calls.append("native_process")
        return {
            "kind": "fixture_error",
            "status": "error",
            "summary": "input rejected before execution",
        }

    def python(arguments, task, provider):
        del arguments, task, provider
        calls.append("python_runtime")
        return {"kind": "fixture_result", "status": "ok", "summary": "fallback"}

    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.NATIVE_PROCESS: native,
            CapabilityProviderKind.PYTHON_RUNTIME: python,
        },
    )
    observation = registry.execute(
        run_id="run-explicit-fallback",
        step=0,
        task=_task(capability_packs=("fixture",)),
        environment=ExecutionEnvironmentSpec(
            environment_id="explicit-fallback",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            limits={
                "available_providers": ["native_process", "python_runtime"],
            },
        ),
        capability_id="fixture.read",
        arguments={},
    )

    assert calls == ["native_process"]
    assert observation.status == "error"
    assert observation.summary == "input rejected before execution"


def test_malformed_provider_observation_becomes_structured_tool_error() -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.malformed",
        domains=("fixture",),
        description="Return an invalid observation shape.",
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        requires_scope=False,
        scope_type="none",
    )
    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda *_: {
                "kind": "fixture",
                "status": "not-a-valid-status",
                "summary": "bad provider output",
            }
        },
    )

    observation = registry.execute(
        run_id="run-malformed",
        step=0,
        task=_task(capability_packs=("fixture",)),
        environment=ExecutionEnvironmentSpec(
            environment_id="malformed-provider",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            limits={"available_providers": ["python_runtime"]},
        ),
        capability_id="fixture.malformed",
        arguments={},
    )

    assert observation.error_code == ActionErrorCode.TOOL_CRASHED
    assert observation.status == "error"
    assert "invalid observation" in observation.summary


def test_oversized_provider_error_summary_is_bounded() -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.long-error",
        domains=("fixture",),
        description="Raise an oversized provider error.",
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        requires_scope=False,
        scope_type="none",
    )

    def fail(*_):
        raise RuntimeError("x" * 6000)

    registry = CapabilityRegistry(
        (capability,),
        {CapabilityProviderKind.PYTHON_RUNTIME: fail},
    )
    observation = registry.execute(
        run_id="run-long-error",
        step=0,
        task=_task(capability_packs=("fixture",)),
        environment=ExecutionEnvironmentSpec(
            environment_id="long-error",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            limits={"available_providers": ["python_runtime"]},
        ),
        capability_id="fixture.long-error",
        arguments={},
    )

    assert observation.error_code == ActionErrorCode.TOOL_CRASHED
    assert len(observation.summary) <= 4000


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


@pytest.mark.parametrize(
    ("provider", "environment_kind", "providers"),
    [
        (
            CapabilityProviderKind.NATIVE_PROCESS,
            ExecutionEnvironmentKind.LOCAL_VM,
            ("native_process",),
        ),
        (
            CapabilityProviderKind.CONTAINER_PROCESS,
            ExecutionEnvironmentKind.CONTAINER,
            ("container_process",),
        ),
        (
            CapabilityProviderKind.PLATFORM_API,
            ExecutionEnvironmentKind.PLATFORM_SANDBOX,
            ("platform_api",),
        ),
        (
            CapabilityProviderKind.REMOTE_MCP,
            ExecutionEnvironmentKind.REMOTE_MCP,
            ("remote_mcp",),
        ),
        (
            CapabilityProviderKind.PYTHON_RUNTIME,
            ExecutionEnvironmentKind.LOCAL_VM,
            ("python_runtime",),
        ),
        (
            CapabilityProviderKind.QUICKJS_RUNTIME,
            ExecutionEnvironmentKind.PLATFORM_SANDBOX,
            ("quickjs_runtime",),
        ),
    ],
)
def test_provider_matrix_runs_the_same_semantic_capability(
    provider: CapabilityProviderKind,
    environment_kind: ExecutionEnvironmentKind,
    providers: tuple[str, ...],
) -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.compute",
        domains=("fixture",),
        description="Run a provider-neutral computation.",
        provider_chain=(provider,),
    )

    def handler(arguments, task, selected_provider):
        del arguments, task
        return {
            "kind": "fixture_result",
            "status": "ok",
            "summary": selected_provider.value,
        }

    registry = CapabilityRegistry((capability,), {provider: handler})
    environment = ExecutionEnvironmentSpec(
        environment_id=f"matrix-{provider.value}",
        kind=environment_kind,
        limits={"available_providers": list(providers)},
    )
    task = _task(capability_packs=("fixture",))

    resolution = registry.resolve("fixture.compute", environment)
    preflight = registry.preflight(task, environment)
    observation = registry.execute(
        run_id="run-matrix",
        step=0,
        task=task,
        environment=environment,
        capability_id="fixture.compute",
        arguments={},
    )

    assert resolution.available is True
    assert resolution.selected_provider == provider
    assert preflight[0].status == "available"
    assert observation.status == "ok"
    assert observation.summary == provider.value


def test_preflight_and_resolution_skip_missing_local_binary_to_remote_fallback() -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.remote-fallback",
        domains=("fixture",),
        description="Use a local binary or an unverified remote provider.",
        provider_chain=(
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.REMOTE_MCP,
        ),
        metadata={"binary": "definitely-missing-runtime-v3-binary"},
    )
    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.NATIVE_PROCESS: lambda *_: {},
            CapabilityProviderKind.REMOTE_MCP: lambda *_: {},
        },
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="hybrid-binary-fallback",
        kind=ExecutionEnvironmentKind.HYBRID,
        limits={"available_providers": ["native_process", "remote_mcp"]},
    )
    task = _task(capability_packs=("fixture",))

    item = registry.preflight(task, environment)[0]
    resolution = registry.resolve("fixture.remote-fallback", environment)

    assert item.status == "unverified"
    assert item.selected_provider == CapabilityProviderKind.REMOTE_MCP
    assert "remote provider" in item.reason
    assert resolution.selected_provider == CapabilityProviderKind.REMOTE_MCP


def test_container_binary_probe_is_unverified_not_host_checked() -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.container-binary",
        domains=("fixture",),
        description="Use a container-local binary.",
        provider_chain=(CapabilityProviderKind.CONTAINER_PROCESS,),
        metadata={"binary": "definitely-missing-on-host"},
    )
    registry = CapabilityRegistry(
        (capability,),
        {CapabilityProviderKind.CONTAINER_PROCESS: lambda *_: {}},
    )

    item = registry.preflight(
        _task(capability_packs=("fixture",)),
        ExecutionEnvironmentSpec(
            environment_id="container-probe",
            kind=ExecutionEnvironmentKind.CONTAINER,
            limits={"available_providers": ["container_process"]},
        ),
    )[0]

    assert item.status == "unverified"
    assert item.selected_provider == CapabilityProviderKind.CONTAINER_PROCESS
    assert "container provider" in item.reason


def test_environment_can_disable_read_only_provider_fallback() -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.read",
        domains=("fixture",),
        description="Read through a fallback chain.",
        provider_chain=(
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.PYTHON_RUNTIME,
        ),
    )
    calls: list[str] = []

    def native(arguments, task, provider):
        del arguments, task
        calls.append(provider.value)
        raise TimeoutError("native timed out")

    def python(arguments, task, provider):
        del arguments, task
        calls.append(provider.value)
        return {"kind": "fixture_result", "status": "ok", "summary": "fallback"}

    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.NATIVE_PROCESS: native,
            CapabilityProviderKind.PYTHON_RUNTIME: python,
        },
    )
    observation = registry.execute(
        run_id="run-no-fallback",
        step=0,
        task=_task(capability_packs=("fixture",)),
        environment=ExecutionEnvironmentSpec(
            environment_id="no-read-fallback",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            limits={
                "available_providers": ["native_process", "python_runtime"],
                "allow_provider_fallback": False,
            },
        ),
        capability_id="fixture.read",
        arguments={},
    )

    assert calls == [CapabilityProviderKind.NATIVE_PROCESS.value]
    assert observation.error_code == ActionErrorCode.TIMEOUT
    assert observation.payload["provider_attempts"] == [
        {
            "provider": CapabilityProviderKind.NATIVE_PROCESS.value,
            "status": "timeout",
            "error": "native timed out",
        }
    ]


def test_invalid_provider_ordering_and_environment_claims_fail_closed() -> None:
    with pytest.raises(ValueError, match="duplicate provider"):
        CapabilityDescriptor(
            capability_id="fixture.duplicate-provider",
            description="Invalid duplicate fallback.",
            provider_chain=(
                CapabilityProviderKind.NATIVE_PROCESS,
                CapabilityProviderKind.NATIVE_PROCESS,
            ),
        )

    with pytest.raises(ValueError, match="unknown provider"):
        ExecutionEnvironmentSpec(
            environment_id="invalid-provider",
            limits={"available_providers": ["imaginary_provider"]},
        )


def test_configured_read_only_capability_retries_transient_transport_failures() -> None:
    calls: list[int] = []
    capability = CapabilityDescriptor(
        capability_id="fixture.retry-read",
        domains=("fixture",),
        description="Retry a transient read failure.",
        metadata={
            "retry_policy": {
                "max_attempts": 3,
                "backoff_ms": 0,
                "read_only_only": True,
            }
        },
    )

    def handler(arguments, task, provider):
        del arguments, task, provider
        calls.append(len(calls) + 1)
        if len(calls) < 3:
            raise OSError("temporary reset")
        return {"kind": "fixture", "status": "ok", "summary": "recovered"}

    registry = CapabilityRegistry((capability,), {CapabilityProviderKind.NATIVE_PROCESS: handler})
    observation = registry.execute(
        run_id="run-retry-read",
        step=1,
        task=_task(capability_packs=("fixture",)),
        environment=_environment(ExecutionEnvironmentKind.LOCAL_VM),
        capability_id="fixture.retry-read",
        arguments={},
    )

    assert calls == [1, 2, 3]
    assert observation.status == "ok"
    assert observation.payload["provider_attempts"][0]["attempt"] == 1
    assert observation.payload["provider_attempts"][1]["attempt"] == 2
    assert observation.payload["provider_attempts"][2]["status"] == "ok"


def test_mutating_capability_retries_only_when_declared_idempotent() -> None:
    for idempotent, expected_calls in ((False, 1), (True, 3)):
        calls: list[int] = []
        capability = CapabilityDescriptor(
            capability_id=f"fixture.write-{idempotent}",
            domains=("fixture",),
            description="Apply one explicit mutation.",
            effect_class=EffectClass.MUTATING,
            metadata={
                "retry_policy": {
                    "max_attempts": 3,
                    "backoff_ms": 0,
                    "idempotent": idempotent,
                }
            },
        )

        def handler(arguments, task, provider, *, _calls=calls):
            del arguments, task, provider
            _calls.append(len(_calls) + 1)
            if len(_calls) < 3:
                raise OSError("connection reset")
            return {"kind": "mutation", "status": "ok", "summary": "applied"}

        registry = CapabilityRegistry(
            (capability,),
            {CapabilityProviderKind.NATIVE_PROCESS: handler},
        )
        observation = registry.execute(
            run_id=f"run-write-{idempotent}",
            step=1,
            task=_task(capability_packs=("fixture",)),
            environment=_environment(ExecutionEnvironmentKind.LOCAL_VM),
            capability_id=f"fixture.write-{idempotent}",
            arguments={},
        )

        assert len(calls) == expected_calls
        assert observation.status == ("ok" if idempotent else "error")
        if not idempotent:
            assert observation.error_code == ActionErrorCode.TRANSPORT_ERROR
