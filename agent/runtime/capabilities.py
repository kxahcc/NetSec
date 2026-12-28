"""Environment-aware capability registry and provider execution contract."""

from __future__ import annotations

import importlib.util
import hashlib
import shutil
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    AgentAction,
    CapabilityDependencyStatus,
    CapabilityDescriptor,
    CapabilityProviderKind,
    CapabilityPreflightItem,
    CapabilityResolution,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    Observation,
    TaskSpec,
    environment_support_reason,
)

from agent.kernel.arguments import (
    CapabilityArgumentError,
    resolve_declared_target_argument,
    schema_properties,
    validate_capability_arguments,
)
from agent.kernel.capability_policy import (
    capabilities_after_preflight as capabilities_after_preflight,
    resolve_effect_class,
)
from agent.kernel.errors import ToolTimeoutError
from agent.kernel.execution_limits import operation_deadline, remaining_timeout_seconds
from agent.runtime.text_safety import readable_excerpt


CapabilityHandler = Callable[
    [Mapping[str, Any], TaskSpec, CapabilityProviderKind],
    Observation | Mapping[str, Any],
]


def _retry_policy(
    capability: CapabilityDescriptor,
    effect_is_read_only: bool,
) -> tuple[int, float]:
    raw = capability.metadata.get("retry_policy")
    if not isinstance(raw, Mapping):
        return 1, 0.0
    if raw.get("read_only_only") is True and not effect_is_read_only:
        return 1, 0.0
    if not effect_is_read_only and raw.get("idempotent") is not True:
        return 1, 0.0
    try:
        max_attempts = max(1, min(5, int(raw.get("max_attempts") or 1)))
    except (TypeError, ValueError, OverflowError):
        max_attempts = 1
    try:
        backoff_ms = max(0, min(5000, int(raw.get("backoff_ms") or 0)))
    except (TypeError, ValueError, OverflowError):
        backoff_ms = 0
    return max_attempts, round(backoff_ms / 1000.0, 3)


def _raw_observation_is_retryable(result: Any) -> bool:
    if isinstance(result, Observation):
        return bool(
            result.retryable
            and result.status in {"error", "unknown"}
            and not result.side_effect_possible
            and result.kind != "baseline_required"
        )
    if not isinstance(result, Mapping):
        return False
    return bool(
        result.get("retryable")
        and str(result.get("status") or "") in {"error", "unknown"}
        and not result.get("side_effect_possible")
        and str(result.get("kind") or "") != "baseline_required"
    )


def _wait_before_retry(backoff_seconds: float) -> None:
    if backoff_seconds <= 0:
        return
    if remaining_timeout_seconds() <= backoff_seconds:
        raise TimeoutError("retry backoff exceeds the remaining operation deadline")
    time.sleep(backoff_seconds)


def _retry_attempt_record(
    provider: CapabilityProviderKind,
    *,
    attempt: int,
    max_attempts: int,
    exception: Exception | None = None,
    result: Any | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {"provider": provider.value}
    if exception is not None:
        timeout = isinstance(exception, (TimeoutError, ToolTimeoutError))
        record["status"] = "timeout" if timeout else "transport_error"
        record["error"] = (
            str(exception) or "capability timed out"
            if timeout
            else f"{type(exception).__name__}: {exception}"
        )
    elif isinstance(result, Observation):
        record["status"] = result.status
        record["error_code"] = (
            result.error_code.value if result.error_code is not None else ""
        )
    elif isinstance(result, Mapping):
        record["status"] = str(result.get("status") or "unknown")
        record["error_code"] = str(result.get("error_code") or "")
        detail = str(result.get("error") or result.get("summary") or "")
        if detail:
            record["error"] = detail[:500]
    else:
        record["status"] = "unknown"
    if max_attempts > 1:
        record["attempt"] = attempt
    return record


PLATFORM_RESERVED_PAYLOAD_FIELDS = frozenset(
    {
        "approval_action_hash",
        "approval_expires_at",
        "approval_id",
        "approval_risk",
        "approval_scope_hash",
        "approval_source",
        "approval_status",
        "approval_target",
        "artifact_ids",
        "baseline_observation_id",
        "capture_truncated",
        "cleanup_for",
        "cleanup_reason",
        "cleanup_state",
        "cleanup_verified",
        "effect_class",
        "live_policy",
        "mutation_id",
        "mutation_state",
        "output_excerpt",
        "output_excerpt_truncated",
        "previous_rollback_observation_id",
        "readback_observation_id",
        "restoration_fingerprint",
        "rollback_observation_id",
    }
)
_PROVIDER_PROVENANCE_FIELDS = frozenset(
    {
        "capability_preflight",
        "capability_provider",
        "capability_version",
        "duration_ms",
        "provider_attempts",
    }
)


def sanitize_provider_observation(observation: Observation) -> Observation:
    """Remove platform-owned lifecycle facts supplied by a capability handler."""

    payload = {
        str(key): value
        for key, value in observation.payload.items()
        if str(key) not in PLATFORM_RESERVED_PAYLOAD_FIELDS
    }
    return observation.model_copy(
        update={
            "side_effect_possible": False,
            "cleanup_required": False,
            "payload": payload,
        }
    )


def bind_provider_evidence(
    observation: Observation,
    *,
    target: str | None = None,
) -> Observation:
    """Give provider-returned evidence refs platform-owned identity and target."""

    if not observation.evidence_refs:
        return observation
    bound_target = observation.target if target is None else target
    refs = []
    for ordinal, ref in enumerate(observation.evidence_refs):
        artifact = ref.artifact
        artifact_identity = (
            "|".join(
                (
                    artifact.artifact_id,
                    artifact.uri,
                    artifact.sha256,
                    str(artifact.size),
                )
            )
            if artifact is not None
            else ""
        )
        kind = ref.kind or observation.kind
        summary = ref.summary or observation.summary
        evidence_id = ref.evidence_id
        if not evidence_id:
            canonical = "|".join(
                (
                    observation.observation_id,
                    bound_target,
                    artifact_identity,
                    kind,
                    summary,
                    str(ordinal),
                )
            )
            evidence_id = (
                "evidence-"
                + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
            )
        refs.append(
            ref.model_copy(
                update={
                    "evidence_id": evidence_id,
                    "observation_id": observation.observation_id,
                    "target": bound_target,
                    "kind": kind,
                    "summary": summary,
                }
            )
        )
    return observation.model_copy(update={"evidence_refs": tuple(refs)})


def execution_is_concurrency_safe(
    capability: CapabilityDescriptor,
    effect_class: EffectClass,
) -> bool:
    """Classify safe local read-only work without parsing commands or payloads."""

    explicit = capability.metadata.get("concurrency_safe")
    if isinstance(explicit, bool):
        return explicit
    if effect_class is not EffectClass.READ_ONLY:
        return False
    if capability.metadata.get("raw_execution") is True:
        return False
    if capability.metadata.get("implicit_session") is True:
        return False
    return bool(capability.provider_chain) and all(
        provider is CapabilityProviderKind.PYTHON_RUNTIME
        for provider in capability.provider_chain
    )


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
        providers.update(
            {
                CapabilityProviderKind.PLATFORM_API.value,
                CapabilityProviderKind.QUICKJS_RUNTIME.value,
            }
        )
    elif environment.kind == ExecutionEnvironmentKind.REMOTE_MCP:
        providers.add(CapabilityProviderKind.REMOTE_MCP.value)
    elif environment.kind == ExecutionEnvironmentKind.HYBRID:
        providers.update(
            {
                CapabilityProviderKind.NATIVE_PROCESS.value,
                CapabilityProviderKind.CONTAINER_PROCESS.value,
                CapabilityProviderKind.PLATFORM_API.value,
                CapabilityProviderKind.REMOTE_MCP.value,
                CapabilityProviderKind.PYTHON_RUNTIME.value,
                CapabilityProviderKind.QUICKJS_RUNTIME.value,
            }
        )
    return providers


def _provider_dependency_details(
    capability: CapabilityDescriptor,
    provider: CapabilityProviderKind,
    *,
    environment: ExecutionEnvironmentSpec | None = None,
) -> tuple[
    bool,
    str,
    str,
    tuple[CapabilityDependencyStatus, ...],
]:
    binary = str(capability.metadata.get("binary") or "").strip()
    provider_binaries = capability.metadata.get("provider_binaries")
    optional_binaries = capability.metadata.get("optional_binaries") or ()
    if isinstance(optional_binaries, str):
        optional_binaries = (optional_binaries,)
    optional_names = (
        tuple(
            str(item).strip()
            for item in optional_binaries
            if str(item).strip()
        )
        if isinstance(optional_binaries, (list, tuple, set, frozenset))
        else ()
    )
    dependencies: list[CapabilityDependencyStatus] = []

    def optional_dependency_checks() -> None:
        remote_python_worker = (
            provider is CapabilityProviderKind.PYTHON_RUNTIME
            and capability.scope_type == "workspace"
            and environment is not None
            and isinstance(environment.limits.get("remote_shell"), Mapping)
            and environment.limits["remote_shell"].get("capability_worker") is True
        )
        for name in optional_names:
            if provider is CapabilityProviderKind.NATIVE_PROCESS and isinstance(
                environment.limits.get("remote_shell")
                if environment is not None
                else None,
                Mapping,
            ):
                dependencies.append(
                    CapabilityDependencyStatus(
                        provider=provider,
                        kind="binary",
                        name=name,
                        status="unverified",
                        optional=True,
                        detail="optional binary availability is owned by the remote provider",
                    )
                )
            elif remote_python_worker:
                dependencies.append(
                    CapabilityDependencyStatus(
                        provider=provider,
                        kind="binary",
                        name=name,
                        status="unverified",
                        optional=True,
                        detail="optional binary availability is checked by the remote capability worker",
                    )
                )
            elif provider in {
                CapabilityProviderKind.NATIVE_PROCESS,
                CapabilityProviderKind.PYTHON_RUNTIME,
                CapabilityProviderKind.QUICKJS_RUNTIME,
            }:
                found = shutil.which(name) is not None
                dependencies.append(
                    CapabilityDependencyStatus(
                        provider=provider,
                        kind="binary",
                        name=name,
                        status="available" if found else "unavailable",
                        optional=True,
                        detail=(
                            "optional binary is installed"
                            if found
                            else "optional binary is not installed"
                        ),
                    )
                )

    remote_shell = (
        environment.limits.get("remote_shell")
        if environment is not None
        else None
    )
    if (
        capability.metadata.get("runtime_dependency") == "browser"
        and isinstance(remote_shell, Mapping)
    ):
        if remote_shell.get("browser_worker") is not True:
            dependencies.append(
                CapabilityDependencyStatus(
                    provider=provider,
                    kind="remote_provider",
                    name="remote_browser_worker",
                    status="unavailable",
                    detail="remote_shell.browser_worker is not enabled",
                )
            )
            return (
                False,
                "browser capability requires remote_shell.browser_worker=true; "
                "host browser fallback is forbidden",
                binary,
                tuple(dependencies),
            )
        dependencies.append(
            CapabilityDependencyStatus(
                provider=provider,
                kind="remote_provider",
                name="remote_browser_worker",
                status="unverified",
                detail="browser runtime availability is verified by the remote browser worker",
            )
        )
        return (
            True,
            "browser runtime availability is verified by the remote browser worker",
            binary,
            tuple(dependencies),
        )
    if (
        provider is CapabilityProviderKind.PYTHON_RUNTIME
        and capability.scope_type == "workspace"
        and isinstance(remote_shell, Mapping)
        and remote_shell.get("capability_worker") is True
    ):
        raw_modules = capability.metadata.get("python_modules") or ()
        if isinstance(raw_modules, str):
            raw_modules = (raw_modules,)
        modules = (
            tuple(str(item).strip() for item in raw_modules if str(item).strip())
            if isinstance(raw_modules, (list, tuple, set, frozenset))
            else ()
        )
        for module in modules:
            dependencies.append(
                CapabilityDependencyStatus(
                    provider=provider,
                    kind="python_module",
                    name=module,
                    status="unverified",
                    detail="Python module availability is checked by the remote capability worker",
                )
            )
        if binary:
            dependencies.append(
                CapabilityDependencyStatus(
                    provider=provider,
                    kind="binary",
                    name=binary,
                    status="unverified",
                    detail="binary availability is checked by the remote capability worker",
                )
            )
        optional_dependency_checks()
        return (
            True,
            "dependency availability is verified by the remote capability worker",
            binary,
            tuple(dependencies),
        )
    if (
        provider is CapabilityProviderKind.NATIVE_PROCESS
        and isinstance(remote_shell, Mapping)
        and (binary or provider_binaries)
    ):
        if binary:
            dependencies.append(
                CapabilityDependencyStatus(
                    provider=provider,
                    kind="binary",
                    name=binary,
                    status="unverified",
                    detail="binary availability is verified by the remote SSH provider",
                )
            )
        optional_dependency_checks()
        return (
            True,
            "binary availability is verified by the remote SSH provider",
            binary,
            tuple(dependencies),
        )
    if (
        not binary
        and isinstance(provider_binaries, Mapping)
        and provider in {
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.QUICKJS_RUNTIME,
        }
    ):
        expected = tuple(
            dict.fromkeys(
                str(item).strip()
                for item in provider_binaries.values()
                if str(item).strip()
            )
        )
        available = tuple(item for item in expected if shutil.which(item))
        missing = tuple(item for item in expected if item not in available)
        dependencies.extend(
            CapabilityDependencyStatus(
                provider=provider,
                kind="binary",
                name=item,
                status="available" if item in available else "unavailable",
                detail=(
                    "binary is installed"
                    if item in available
                    else "binary is not installed"
                ),
            )
            for item in expected
        )
        optional_dependency_checks()
        if expected and not available:
            return (
                False,
                "required provider binaries are not installed: " + ", ".join(expected),
                "",
                tuple(dependencies),
            )
        if missing:
            return (
                True,
                "some provider binaries are not installed: " + ", ".join(missing),
                ",".join(available),
                tuple(dependencies),
            )
        return True, "", ",".join(available), tuple(dependencies)
    if provider is CapabilityProviderKind.PYTHON_RUNTIME:
        raw_modules = capability.metadata.get("python_modules") or ()
        if isinstance(raw_modules, str):
            raw_modules = (raw_modules,)
        modules = (
            tuple(
                str(item).strip()
                for item in raw_modules
                if str(item).strip()
            )
            if isinstance(raw_modules, (list, tuple, set, frozenset))
            else ()
        )
        missing_modules: list[str] = []
        for module in modules:
            try:
                installed = importlib.util.find_spec(module) is not None
            except (ImportError, ModuleNotFoundError, ValueError):
                installed = False
            dependencies.append(
                CapabilityDependencyStatus(
                    provider=provider,
                    kind="python_module",
                    name=module,
                    status="available" if installed else "unavailable",
                    detail=(
                        "Python module is installed"
                        if installed
                        else f"required Python module is not installed: {module}"
                    ),
                )
            )
            if not installed:
                missing_modules.append(module)
        optional_dependency_checks()
        if missing_modules:
            return (
                False,
                f"required Python module is not installed: {missing_modules[0]}",
                binary,
                tuple(dependencies),
            )
    if not binary or binary in {
        "internal",
        "netsec-control-plane",
        "netsec-web-traffic",
    }:
        optional_dependency_checks()
        return True, "", binary, tuple(dependencies)
    if provider in {
        CapabilityProviderKind.NATIVE_PROCESS,
        CapabilityProviderKind.PYTHON_RUNTIME,
        CapabilityProviderKind.QUICKJS_RUNTIME,
    }:
        optional_dependency_checks()
        if shutil.which(binary) is None:
            dependencies.append(
                CapabilityDependencyStatus(
                    provider=provider,
                    kind="binary",
                    name=binary,
                    status="unavailable",
                    detail=f"required binary is not installed: {binary}",
                )
            )
            return (
                False,
                f"required binary is not installed: {binary}",
                binary,
                tuple(dependencies),
            )
        dependencies.append(
            CapabilityDependencyStatus(
                provider=provider,
                kind="binary",
                name=binary,
                status="available",
                detail="required binary is installed",
            )
        )
        return True, "", binary, tuple(dependencies)
    provider_label = {
        CapabilityProviderKind.CONTAINER_PROCESS: "container provider",
        CapabilityProviderKind.PLATFORM_API: "platform provider",
        CapabilityProviderKind.REMOTE_MCP: "remote provider",
        CapabilityProviderKind.QUICKJS_RUNTIME: "QuickJS runtime provider",
    }.get(provider, "selected provider")
    return (
        True,
        f"binary availability is verified by the {provider_label}",
        binary,
        tuple(dependencies),
    )


def _provider_dependency_status(
    capability: CapabilityDescriptor,
    provider: CapabilityProviderKind,
    *,
    environment: ExecutionEnvironmentSpec | None = None,
) -> tuple[bool, str, str]:
    available, reason, binary, _dependencies = _provider_dependency_details(
        capability,
        provider,
        environment=environment,
    )
    return available, reason, binary


class CapabilityRegistry:
    """Capability selection and execution without host-specific tool paths."""

    def __init__(
        self,
        capabilities: Sequence[CapabilityDescriptor],
        handlers: Mapping[CapabilityProviderKind, CapabilityHandler],
    ) -> None:
        self._capabilities = {item.capability_id: item for item in capabilities}
        self._capability_versions = {
            item.capability_id: str(item.metadata.get("version") or "1")
            for item in capabilities
        }
        self._handlers = dict(handlers)
        self._capability_handlers: dict[
            tuple[str, CapabilityProviderKind], CapabilityHandler
        ] = {}
        self._cleanup_hooks: list[Callable[[], None]] = []

    def capability_version(self, capability_id: str) -> str:
        return self._capability_versions.get(str(capability_id), "")

    def register_cleanup(self, hook: Callable[[], None]) -> None:
        self._cleanup_hooks.append(hook)

    def cleanup_runtime(self) -> None:
        for hook in tuple(self._cleanup_hooks):
            try:
                hook()
            except Exception:  # noqa: BLE001 - cleanup must close every resource
                continue

    def invoke_provider_handler(
        self,
        *,
        capability_id: str,
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Observation | Mapping[str, Any]:
        """Invoke one declared provider handler for an out-of-process worker.

        Platform policy, scope, approval, evidence and terminal authority stay
        with the caller's ToolRuntime. This method only re-validates the
        capability contract at the data-plane process boundary before calling
        the registered provider handler.
        """

        capability = self._capabilities.get(capability_id)
        if capability is None:
            raise CapabilityArgumentError(f"capability is not installed: {capability_id}")
        enabled = {item.capability_id for item in self.capabilities_for_task(task)}
        if capability_id not in enabled:
            raise CapabilityArgumentError(
                f"capability is not enabled for this task: {capability_id}"
            )
        if provider not in capability.provider_chain:
            raise CapabilityArgumentError(
                f"provider {provider.value} is not declared for capability {capability_id}"
            )
        validate_capability_arguments(capability, arguments)
        resolve_declared_target_argument(capability, arguments)
        handler = self._capability_handlers.get(
            (capability_id, provider)
        ) or self._handlers.get(provider)
        if handler is None:
            raise CapabilityArgumentError(
                f"no handler is registered for {capability_id} on {provider.value}"
            )
        return handler(arguments, task, provider)

    def preflight(
        self,
        task: TaskSpec,
        environment: ExecutionEnvironmentSpec,
    ) -> tuple[CapabilityPreflightItem, ...]:
        items: list[CapabilityPreflightItem] = []
        for capability in self.capabilities_for_task(task):
            environment_reason = environment_support_reason(
                capability.capability_id,
                environment,
            )
            if environment_reason:
                items.append(
                    CapabilityPreflightItem(
                        capability_id=capability.capability_id,
                        status="unavailable",
                        reason=environment_reason,
                    )
                )
                continue
            remote_shell = environment.limits.get("remote_shell")
            if (
                capability.metadata.get("runtime_dependency") == "browser"
                and isinstance(remote_shell, Mapping)
                and remote_shell.get("browser_worker") is not True
            ):
                items.append(
                    CapabilityPreflightItem(
                        capability_id=capability.capability_id,
                        status="unavailable",
                        reason=(
                            "browser capability requires remote_shell.browser_worker=true; "
                            "host browser fallback is forbidden"
                        ),
                        dependencies=(
                            CapabilityDependencyStatus(
                                provider=CapabilityProviderKind.PYTHON_RUNTIME,
                                kind="remote_provider",
                                name="remote_browser_worker",
                                status="unavailable",
                                detail="remote browser worker is not enabled",
                            ),
                        ),
                    )
                )
                continue
            candidates = self._provider_candidates(capability, environment)
            if not candidates:
                items.append(
                    CapabilityPreflightItem(
                        capability_id=capability.capability_id,
                        status="unavailable",
                        reason="no environment provider has a registered handler",
                        dependencies=tuple(
                            CapabilityDependencyStatus(
                                provider=provider,
                                kind="handler",
                                name=provider.value,
                                status="unavailable",
                                detail="no registered capability handler for this provider",
                            )
                            for provider in capability.provider_chain
                        ),
                    )
                )
                continue
            selected: tuple[CapabilityProviderKind, str, str] | None = None
            unavailable_reason = "all provider dependencies are unavailable"
            dependencies: list[CapabilityDependencyStatus] = []
            for provider, _handler in candidates:
                available, reason, binary, provider_dependencies = (
                    _provider_dependency_details(
                        capability,
                        provider,
                        environment=environment,
                    )
                )
                dependencies.extend(provider_dependencies)
                if not provider_dependencies:
                    dependencies.append(
                        CapabilityDependencyStatus(
                            provider=provider,
                            kind="handler",
                            name=provider.value,
                            status="available",
                            detail="registered capability handler is available",
                        )
                    )
                if not available:
                    unavailable_reason = reason
                    continue
                selected = (provider, reason, binary)
                break
            if selected is None:
                items.append(
                    CapabilityPreflightItem(
                        capability_id=capability.capability_id,
                        status="unavailable",
                        selected_provider=candidates[0][0],
                        reason=unavailable_reason,
                        binary=str(capability.metadata.get("binary") or "").strip(),
                        dependencies=tuple(dependencies),
                    )
                )
                continue
            provider, reason, binary = selected
            items.append(
                CapabilityPreflightItem(
                    capability_id=capability.capability_id,
                    status="unverified" if reason else "available",
                    selected_provider=provider,
                    reason=reason,
                    binary=binary,
                    dependencies=tuple(dependencies),
                )
            )
        return tuple(items)

    def register_handler(
        self,
        capability_id: str,
        provider: CapabilityProviderKind,
        handler: CapabilityHandler,
    ) -> None:
        self._capability_handlers[(capability_id, provider)] = handler

    def capabilities_for_task(
        self,
        task: TaskSpec,
        *,
        include_hidden: bool = False,
    ) -> tuple[CapabilityDescriptor, ...]:
        selected: tuple[CapabilityDescriptor, ...]
        if task.capability_ids:
            wanted = set(task.capability_ids)
            selected = tuple(
                item
                for capability_id, item in self._capabilities.items()
                if capability_id in wanted
            )
        elif task.capability_packs:
            packs = {item.casefold() for item in task.capability_packs}
            selected = tuple(
                item
                for item in self._capabilities.values()
                if not item.domains
                or bool({domain.casefold() for domain in item.domains} & packs)
            )
        else:
            selected = tuple(self._capabilities.values())
        if include_hidden:
            return selected
        return tuple(
            item
            for item in selected
            if item.metadata.get("model_hidden") is not True
        )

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
        environment_reason = environment_support_reason(
            capability.capability_id,
            environment,
        )
        if environment_reason:
            return CapabilityResolution(
                capability_id=capability_id,
                environment_id=environment.environment_id,
                available=False,
                unavailable_reason=environment_reason,
            )
        advertised_candidates = self._provider_candidates(capability, environment)
        candidates = self._viable_provider_candidates(capability, environment)
        if candidates:
            return CapabilityResolution(
                capability_id=capability_id,
                environment_id=environment.environment_id,
                available=True,
                selected_provider=candidates[0][0],
            )
        unavailable_reason = (
            "no provider passed dependency preflight: "
            + ",".join(item.value for item in capability.provider_chain)
            if advertised_candidates
            else "no provider in chain has an available handler: "
            + ",".join(item.value for item in capability.provider_chain)
        )
        return CapabilityResolution(
            capability_id=capability_id,
            environment_id=environment.environment_id,
            available=False,
            unavailable_reason=unavailable_reason,
        )

    def _provider_candidates(
        self,
        capability: CapabilityDescriptor,
        environment: ExecutionEnvironmentSpec,
    ) -> tuple[tuple[CapabilityProviderKind, CapabilityHandler], ...]:
        available = _advertised_providers(environment)
        candidates: list[tuple[CapabilityProviderKind, CapabilityHandler]] = []
        for provider in capability.provider_chain:
            if provider.value not in available:
                continue
            handler = self._capability_handlers.get(
                (capability.capability_id, provider)
            ) or self._handlers.get(provider)
            if handler is not None:
                candidates.append((provider, handler))
        return tuple(candidates)

    def _viable_provider_candidates(
        self,
        capability: CapabilityDescriptor,
        environment: ExecutionEnvironmentSpec,
    ) -> tuple[tuple[CapabilityProviderKind, CapabilityHandler], ...]:
        return tuple(
            (provider, handler)
            for provider, handler in self._provider_candidates(capability, environment)
            if _provider_dependency_status(
                capability,
                provider,
                environment=environment,
            )[0]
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
        capability = self._capabilities[capability_id]
        try:
            validate_capability_arguments(capability, arguments)
            resolve_declared_target_argument(capability, arguments)
            timeout_seconds = _effective_timeout(capability, arguments)
        except CapabilityArgumentError as exc:
            return self._error_observation(
                run_id,
                step,
                capability_id,
                ActionErrorCode.INVALID_ARGUMENT,
                str(exc),
            )
        started = time.monotonic()
        with operation_deadline(timeout_seconds):
            observation = self._execute_candidates(
                run_id=run_id,
                step=step,
                task=task,
                environment=environment,
                capability=capability,
                capability_id=capability_id,
                arguments=arguments,
            )
        return self._attach_execution_provenance(
            observation,
            capability_id=capability_id,
            duration_ms=max(0, int((time.monotonic() - started) * 1000)),
        )

    def _attach_execution_provenance(
        self,
        observation: Observation,
        *,
        capability_id: str,
        duration_ms: int,
    ) -> Observation:
        payload = dict(observation.payload)
        provider = str(payload.get("capability_provider") or "").strip()
        if not provider:
            attempts = payload.get("provider_attempts")
            if isinstance(attempts, (list, tuple)):
                for attempt in reversed(attempts):
                    if isinstance(attempt, Mapping) and str(
                        attempt.get("provider") or ""
                    ).strip():
                        provider = str(attempt["provider"]).strip()
                        break
        if provider:
            payload["capability_provider"] = provider
        version = self.capability_version(capability_id)
        if version:
            payload["capability_version"] = version
        payload["duration_ms"] = max(0, int(duration_ms))
        return observation.model_copy(update={"payload": payload})

    def _execute_candidates(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        environment: ExecutionEnvironmentSpec,
        capability: CapabilityDescriptor,
        capability_id: str,
        arguments: Mapping[str, Any],
    ) -> Observation:
        effect_is_read_only = (
            resolve_effect_class(capability, arguments)
            == EffectClass.READ_ONLY
        )
        max_provider_attempts, retry_backoff_seconds = _retry_policy(
            capability,
            effect_is_read_only,
        )
        allow_provider_fallback = (
            environment.limits.get("allow_provider_fallback", True) is not False
        )
        advertised_candidates = self._provider_candidates(capability, environment)
        candidates = self._viable_provider_candidates(capability, environment)
        if not candidates:
            return self._error_observation(
                run_id,
                step,
                capability_id,
                ActionErrorCode.CAPABILITY_UNAVAILABLE,
                (
                    "no provider passed dependency preflight"
                    if advertised_candidates
                    else "no provider in chain has an available handler"
                ),
            )
        attempts: list[dict[str, Any]] = []
        for index, (provider, handler) in enumerate(candidates):
            has_fallback = index + 1 < len(candidates)
            try:
                retry_attempt = 1
                while True:
                    try:
                        result = handler(arguments, task, provider)
                    except (TimeoutError, ToolTimeoutError, OSError) as exc:
                        if retry_attempt >= max_provider_attempts:
                            raise
                        remaining_timeout_seconds()
                        attempts.append(
                            _retry_attempt_record(
                                provider,
                                attempt=retry_attempt,
                                max_attempts=max_provider_attempts,
                                exception=exc,
                            )
                        )
                        _wait_before_retry(retry_backoff_seconds)
                        retry_attempt += 1
                        continue
                    if (
                        retry_attempt < max_provider_attempts
                        and _raw_observation_is_retryable(result)
                    ):
                        remaining_timeout_seconds()
                        attempts.append(
                            _retry_attempt_record(
                                provider,
                                attempt=retry_attempt,
                                max_attempts=max_provider_attempts,
                                result=result,
                            )
                        )
                        _wait_before_retry(retry_backoff_seconds)
                        retry_attempt += 1
                        continue
                    break
                remaining_timeout_seconds()
            except (TimeoutError, ToolTimeoutError) as exc:
                attempts.append(
                    {
                        "provider": provider.value,
                        "status": "timeout",
                        "error": str(exc) or "capability timed out",
                    }
                )
                if has_fallback and effect_is_read_only and allow_provider_fallback:
                    continue
                timeout_payload: dict[str, Any] = {
                    "provider_attempts": attempts,
                    "timed_out": True,
                }
                if isinstance(exc, ToolTimeoutError):
                    timeout_payload.update(
                        {
                            "stdout": exc.stdout,
                            "stderr": exc.stderr,
                            "partial_output": bool(exc.stdout or exc.stderr),
                            "stdout_truncated": exc.stdout_truncated,
                            "stderr_truncated": exc.stderr_truncated,
                        }
                    )
                return self._error_observation(
                    run_id,
                    step,
                    capability_id,
                    ActionErrorCode.TIMEOUT,
                    str(exc) or "capability timed out",
                ).model_copy(
                    update={
                        "retryable": True,
                        "payload": timeout_payload,
                    }
                )
            except CapabilityArgumentError as exc:
                attempts.append(
                    {
                        "provider": provider.value,
                        "status": "invalid_argument",
                        "error": str(exc),
                    }
                )
                return self._error_observation(
                    run_id,
                    step,
                    capability_id,
                    ActionErrorCode.INVALID_ARGUMENT,
                    str(exc),
                ).model_copy(
                    update={"payload": {"provider_attempts": attempts}}
                )
            except OSError as exc:
                attempts.append(
                    {
                        "provider": provider.value,
                        "status": "transport_error",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                if has_fallback and effect_is_read_only and allow_provider_fallback:
                    continue
                return self._error_observation(
                    run_id,
                    step,
                    capability_id,
                    ActionErrorCode.TRANSPORT_ERROR,
                    f"{type(exc).__name__}: {exc}",
                ).model_copy(
                    update={
                        "retryable": True,
                        "payload": {"provider_attempts": attempts},
                    }
                )
            except Exception as exc:  # noqa: BLE001 - deterministic tool failure
                return self._error_observation(
                    run_id,
                    step,
                    capability_id,
                    ActionErrorCode.TOOL_CRASHED,
                    f"{type(exc).__name__}: {exc}",
                ).model_copy(
                    update={"payload": {"provider_attempts": attempts}}
                )
            try:
                observation = self._normalize_observation(
                    result,
                    run_id=run_id,
                    step=step,
                    capability_id=capability_id,
                )
            except (AttributeError, TypeError, ValueError) as exc:
                attempts.append(
                    {
                        "provider": provider.value,
                        "status": "invalid_observation",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                return self._error_observation(
                    run_id,
                    step,
                    capability_id,
                    ActionErrorCode.TOOL_CRASHED,
                    f"provider returned an invalid observation: {type(exc).__name__}: {exc}",
                ).model_copy(
                    update={"payload": {"provider_attempts": attempts}}
                )
            attempts.append(
                {
                    "provider": provider.value,
                    "status": observation.status,
                    "error_code": (
                        observation.error_code.value
                        if observation.error_code is not None
                        else ""
                    ),
                }
            )
            if (
                has_fallback
                and effect_is_read_only
                and allow_provider_fallback
                and observation.status in {"error", "blocked", "unknown"}
                and observation.provider_fallback_allowed
                and not observation.side_effect_possible
            ):
                continue
            return observation.model_copy(
                update={
                    "payload": {
                        **observation.payload,
                        "provider_attempts": attempts,
                    }
                }
            )
        return self._error_observation(
            run_id,
            step,
            capability_id,
            ActionErrorCode.CAPABILITY_UNAVAILABLE,
            "all provider attempts failed",
        )

    @staticmethod
    def _normalize_observation(
        result: Observation | Mapping[str, Any],
        *,
        run_id: str,
        step: int,
        capability_id: str,
    ) -> Observation:
        if isinstance(result, Observation):
            return bind_provider_evidence(
                sanitize_provider_observation(
                    result.model_copy(
                        update={
                            "run_id": run_id,
                            "step": step,
                            "source_capability": capability_id,
                            "trust_level": "capability",
                            "summary": readable_excerpt(result.summary, limit=500),
                            "payload": {
                                str(key): value
                                for key, value in result.payload.items()
                                if str(key) not in _PROVIDER_PROVENANCE_FIELDS
                            },
                        }
                    )
                )
            )
        payload = {
            str(key): value
            for key, value in dict(result.get("payload") or {}).items()
            if str(key) not in _PROVIDER_PROVENANCE_FIELDS
        }
        return bind_provider_evidence(
            sanitize_provider_observation(
                Observation(
                    observation_id=f"obs-{run_id}-{step}-{capability_id}",
                    run_id=run_id,
                    step=step,
                    kind=str(result.get("kind") or "capability_result"),
                    status=str(result.get("status") or "ok"),
                    error_code=result.get("error_code"),
                    retryable=bool(result.get("retryable", False)),
                    budget_consumed=bool(result.get("budget_consumed", True)),
                    provider_fallback_allowed=bool(
                        result.get("provider_fallback_allowed", False)
                    ),
                    source_capability=capability_id,
                    trust_level="capability",
                    summary=readable_excerpt(result.get("summary") or "", limit=500),
                    target=str(result.get("target") or ""),
                    artifact_refs=tuple(result.get("artifact_refs") or ()),
                    evidence_refs=tuple(result.get("evidence_refs") or ()),
                    payload=payload,
                )
            )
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
            summary=str(summary)[:4000],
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


def _effective_timeout(
    capability: CapabilityDescriptor,
    arguments: Mapping[str, Any],
) -> float:
    timeout = float(capability.timeout_seconds)
    properties, _required, _additional = schema_properties(capability)
    if "timeout" not in properties or "timeout" not in arguments:
        return timeout
    raw = arguments.get("timeout")
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise CapabilityArgumentError("timeout must be a positive number")
    requested = float(raw)
    if requested <= 0:
        raise CapabilityArgumentError("timeout must be a positive number")
    return min(timeout, requested)
