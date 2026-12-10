from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    CapabilityResolution,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    Observation,
    TaskSpec,
)


CapabilityHandler = Callable[
    [Mapping[str, Any], TaskSpec, CapabilityProviderKind],
    Observation | Mapping[str, Any],
]


def _advertised_providers(environment: ExecutionEnvironmentSpec) -> set[str]:
    configured = environment.limits.get("available_providers")
    if isinstance(configured, (list, tuple, set)):
        return {str(item).strip().lower() for item in configured if str(item).strip()}
    providers: set[str] = {CapabilityProviderKind.INTERNAL_SERVICE.value}
    if environment.kind == ExecutionEnvironmentKind.LOCAL_VM:
        providers.update(
            {
                CapabilityProviderKind.NATIVE_PROCESS.value,
                CapabilityProviderKind.PYTHON_RUNTIME.value,
            }
        )
    elif environment.kind == ExecutionEnvironmentKind.CONTAINER:
        providers.update(
            {
                CapabilityProviderKind.CONTAINER_PROCESS.value,
                CapabilityProviderKind.PYTHON_RUNTIME.value,
            }
        )
    elif environment.kind == ExecutionEnvironmentKind.PLATFORM_SANDBOX:
        providers.add(CapabilityProviderKind.PLATFORM_API.value)
    elif environment.kind == ExecutionEnvironmentKind.REMOTE_MCP:
        providers.add(CapabilityProviderKind.REMOTE_MCP.value)
    elif environment.kind == ExecutionEnvironmentKind.HYBRID:
        providers.update(
            {
                CapabilityProviderKind.NATIVE_PROCESS.value,
                CapabilityProviderKind.PLATFORM_API.value,
                CapabilityProviderKind.REMOTE_MCP.value,
                CapabilityProviderKind.PYTHON_RUNTIME.value,
            }
        )
    return providers


class CapabilityRegistry:
    """Capability selection and execution without host-specific tool paths."""

    def __init__(
        self,
        capabilities: Sequence[CapabilityDescriptor],
        handlers: Mapping[CapabilityProviderKind, CapabilityHandler],
    ) -> None:
        self._capabilities = {item.capability_id: item for item in capabilities}
        self._handlers = dict(handlers)
        self._capability_handlers: dict[
            tuple[str, CapabilityProviderKind], CapabilityHandler
        ] = {}

    def register_handler(
        self,
        capability_id: str,
        provider: CapabilityProviderKind,
        handler: CapabilityHandler,
    ) -> None:
        self._capability_handlers[(capability_id, provider)] = handler

    def capabilities_for_task(self, task: TaskSpec) -> tuple[CapabilityDescriptor, ...]:
        if task.capability_ids:
            wanted = set(task.capability_ids)
            return tuple(
                item
                for capability_id, item in self._capabilities.items()
                if capability_id in wanted
            )
        if task.capability_packs:
            packs = {item.casefold() for item in task.capability_packs}
            return tuple(
                item
                for item in self._capabilities.values()
                if not item.domains
                or bool({domain.casefold() for domain in item.domains} & packs)
            )
        return tuple(self._capabilities.values())

    def resolve(
        self,
        capability_id: str,
        environment: ExecutionEnvironmentSpec,
    ) -> CapabilityResolution:
        capability = self._capabilities.get(capability_id)
        if capability is None:
            return CapabilityResolution(
                capability_id=capability_id,
                environment_id=environment.environment_id,
                available=False,
                unavailable_reason="capability is not registered",
            )
        available = _advertised_providers(environment)
        for provider in capability.provider_chain:
            if provider.value in available:
                return CapabilityResolution(
                    capability_id=capability_id,
                    environment_id=environment.environment_id,
                    available=True,
                    selected_provider=provider,
                )
        return CapabilityResolution(
            capability_id=capability_id,
            environment_id=environment.environment_id,
            available=False,
            unavailable_reason=(
                "no provider in chain is available: "
                + ",".join(item.value for item in capability.provider_chain)
            ),
        )

    def execute(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        environment: ExecutionEnvironmentSpec,
        capability_id: str,
        arguments: Mapping[str, Any],
    ) -> Observation:
        if capability_id not in {
            item.capability_id for item in self.capabilities_for_task(task)
        }:
            return self._error_observation(
                run_id,
                step,
                capability_id,
                ActionErrorCode.CAPABILITY_UNAVAILABLE,
                "capability is not enabled for this task",
            )
        resolution = self.resolve(capability_id, environment)
        if not resolution.available or resolution.selected_provider is None:
            return self._error_observation(
                run_id,
                step,
                capability_id,
                ActionErrorCode.CAPABILITY_UNAVAILABLE,
                resolution.unavailable_reason,
            )
        handler = self._capability_handlers.get(
            (capability_id, resolution.selected_provider)
        ) or self._handlers.get(resolution.selected_provider)
        if handler is None:
            return self._error_observation(
                run_id,
                step,
                capability_id,
                ActionErrorCode.CAPABILITY_UNAVAILABLE,
                f"provider handler is not registered: {resolution.selected_provider.value}",
            )
        capability = self._capabilities[capability_id]
        missing = tuple(
            name
            for name, field in capability.input_schema.items()
            if isinstance(field, Mapping)
            and bool(field.get("required", True))
            and name not in arguments
        )
        if missing:
            return self._error_observation(
                run_id,
                step,
                capability_id,
                ActionErrorCode.INVALID_ARGUMENT,
                "missing required arguments: " + ",".join(missing),
            )
        try:
            result = handler(arguments, task, resolution.selected_provider)
        except TimeoutError as exc:
            observation = self._error_observation(
                run_id,
                step,
                capability_id,
                ActionErrorCode.TIMEOUT,
                str(exc) or "capability timed out",
            )
            return observation.model_copy(update={"retryable": True})
        except Exception as exc:  # noqa: BLE001 - tool errors become observations
            return self._error_observation(
                run_id,
                step,
                capability_id,
                ActionErrorCode.TOOL_CRASHED,
                f"{type(exc).__name__}: {exc}",
            )
        if isinstance(result, Observation):
            return result.model_copy(
                update={
                    "run_id": run_id,
                    "step": step,
                    "source_capability": capability_id,
                    "trust_level": "capability",
                }
            )
        return Observation(
            observation_id=f"obs-{run_id}-{step}-{capability_id}",
            run_id=run_id,
            step=step,
            kind=str(result.get("kind") or "capability_result"),
            status=str(result.get("status") or "ok"),
            error_code=result.get("error_code"),
            retryable=bool(result.get("retryable", False)),
            budget_consumed=bool(result.get("budget_consumed", True)),
            provider_fallback_allowed=bool(
                result.get("provider_fallback_allowed", True)
            ),
            side_effect_possible=bool(result.get("side_effect_possible", False)),
            cleanup_required=bool(result.get("cleanup_required", False)),
            source_capability=capability_id,
            trust_level="capability",
            summary=str(result.get("summary") or ""),
            target=str(result.get("target") or ""),
            artifact_refs=tuple(result.get("artifact_refs") or ()),
            evidence_refs=tuple(result.get("evidence_refs") or ()),
            payload=dict(result.get("payload") or {}),
        )

    @staticmethod
    def _error_observation(
        run_id: str,
        step: int,
        capability_id: str,
        error_code: ActionErrorCode,
        summary: str,
    ) -> Observation:
        return Observation(
            observation_id=f"obs-{run_id}-{step}-{capability_id}-error",
            run_id=run_id,
            step=step,
            kind="capability_error",
            status="blocked"
            if error_code in {
                ActionErrorCode.CAPABILITY_UNAVAILABLE,
                ActionErrorCode.POLICY_BLOCKED,
                ActionErrorCode.SCOPE_DENIED,
            }
            else "error",
            error_code=error_code,
            retryable=error_code
            in {ActionErrorCode.TIMEOUT, ActionErrorCode.TRANSPORT_ERROR},
            source_capability=capability_id,
            trust_level="capability",
            summary=summary,
        )


class CapabilityToolAdapter:
    """Adapt a capability registry to the kernel's ToolPort contract."""

    def __init__(
        self,
        registry: CapabilityRegistry,
        environment: ExecutionEnvironmentSpec,
    ) -> None:
        self.registry = registry
        self.environment = environment

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        return self.registry.execute(
            run_id=run_id,
            step=step,
            task=task,
            environment=self.environment,
            capability_id=action.tool_id,
            arguments=action.arguments,
        )
