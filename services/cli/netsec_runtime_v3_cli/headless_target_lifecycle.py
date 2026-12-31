"""Headless composition for platform-owned disposable competition targets."""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentSpec,
    Observation,
    RunEventType,
    RunStatus,
    TargetLifecycleMode,
    TaskSpec,
)
from netsec_execution_service import (
    DockerEphemeralTargetManager,
    TargetMaterialization,
    load_runtime_v3_environment_by_id,
    resolve_execution_environment,
)
from agent.harness.target_recovery import TargetRecoveryAssessment, assess_target_recovery

from .external_target_lifecycle import (
    ExternalHttpTargetManager,
    ExternalTargetLifecycleError,
    ExternalTargetMaterialization,
)
from .headless_config import ExternalTargetLifecycleSpec


TARGET_LIFECYCLE_RESET_CAPABILITY_ID = "target.lifecycle.reset"
_EXTERNAL_TARGET_PROBE_TTL_SECONDS = 15.0
_IPV4_ENDPOINT = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\w.])"
)
_IPV6_ENDPOINT = re.compile(r"\[([0-9A-Fa-f:]{2,})\](?::\d{1,5})?")
TARGET_LIFECYCLE_RESET_CAPABILITY = CapabilityDescriptor(
    capability_id=TARGET_LIFECYCLE_RESET_CAPABILITY_ID,
    domains=("platform", "target_lifecycle", "recovery"),
    description=(
        "Reset the current platform-managed dynamic target generation. The "
        "platform first verifies cleanup of the current generation, then starts "
        "and verifies a fresh generation whose endpoints replace all old endpoints."
    ),
    input_schema={
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    },
    output_kinds=("target_reset",),
    effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
    requires_scope=False,
    scope_type="none",
    supports_cleanup=True,
    provider_chain=(CapabilityProviderKind.PLATFORM_API,),
    risk="medium",
    timeout_seconds=3600,
    cost_class="free",
    metadata={
        "platform_owned": True,
        "requires_cleanup": False,
        "replaces_target_generation": True,
    },
)


def _recent_run_observations(
    event_store: Any,
    run_id: str,
    *,
    limit: int = 24,
) -> tuple[Observation, ...]:
    try:
        events = event_store.events(run_id)
    except Exception:  # noqa: BLE001 - unreadable history cannot justify reset
        return ()
    observations: list[Observation] = []
    for event in reversed(events):
        if event.event_type is not RunEventType.OBSERVATION_RECORDED:
            continue
        raw = event.payload.get("observation")
        if not isinstance(raw, Mapping):
            continue
        try:
            observations.append(Observation.model_validate(raw))
        except Exception:  # noqa: BLE001 - ignore malformed historical projection
            continue
        if len(observations) >= max(1, int(limit)):
            break
    observations.reverse()
    return tuple(observations)


def _supersede_target_mutations(tools: Any, targets: Sequence[str]) -> None:
    for candidate in (tools, getattr(tools, "runtime", None)):
        clear = getattr(candidate, "supersede_target_mutations", None)
        if callable(clear):
            clear(tuple(targets))
            return


def _is_local_read_only_capability(
    capability: CapabilityDescriptor | None,
) -> bool:
    return bool(
        capability is not None
        and capability.effect_class is EffectClass.READ_ONLY
        and capability.scope_type in {"none", "workspace"}
    )


def verified_ephemeral_target_disposal(
    task: TaskSpec,
    events: tuple[Any, ...],
) -> bool:
    """Allow reprovision only after a newer verified disposal event."""

    if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
        return False
    raw_handle = task.metadata.get("target_lifecycle_handle")
    if not isinstance(raw_handle, Mapping):
        return False
    try:
        stored_generation = max(1, int(raw_handle.get("generation") or 1))
    except (TypeError, ValueError):
        return False
    latest = None
    for event in reversed(events):
        if event.event_type in {
            RunEventType.TARGET_PROVISIONED,
            RunEventType.TARGET_DISPOSED,
        }:
            latest = event
            break
    if latest is None or latest.event_type is not RunEventType.TARGET_DISPOSED:
        return False
    proof: Mapping[str, Any] = latest.payload
    nested = proof.get("target_lifecycle")
    if isinstance(nested, Mapping):
        proof = nested
    if proof.get("cleanup_verified") is not True:
        return False
    try:
        disposed_generation = max(1, int(proof.get("generation") or 1))
    except (TypeError, ValueError):
        return False
    return disposed_generation >= stored_generation


def verified_external_target_disposal(events: tuple[Any, ...]) -> bool:
    """Allow a new external generation only after verified platform disposal."""

    provisioned_generation = 0
    for event in reversed(events):
        if event.event_type is not RunEventType.TARGET_PROVISIONED:
            continue
        handle = event.payload.get("handle")
        if isinstance(handle, Mapping):
            try:
                provisioned_generation = max(
                    1, int(handle.get("generation") or 1)
                )
            except (TypeError, ValueError):
                return False
        break
    if provisioned_generation < 1:
        return False
    latest = None
    for event in reversed(events):
        if event.event_type in {
            RunEventType.TARGET_PROVISIONED,
            RunEventType.TARGET_DISPOSED,
        }:
            latest = event
            break
    if latest is None or latest.event_type is not RunEventType.TARGET_DISPOSED:
        return False
    proof: Mapping[str, Any] = latest.payload
    nested = proof.get("target_lifecycle")
    if isinstance(nested, Mapping):
        proof = nested
    try:
        disposed_generation = int(proof.get("generation") or 0)
    except (TypeError, ValueError):
        return False
    return bool(
        proof.get("lifecycle") == "external_managed"
        and proof.get("cleanup_verified") is True
        and proof.get("endpoints_invalidated") is True
        and disposed_generation >= provisioned_generation
    )
@dataclass(frozen=True)
class HeadlessTargetContext:
    manager: DockerEphemeralTargetManager
    provider_config: dict[str, Any]
    materialization: TargetMaterialization | None = None
    ephemeral: bool = False
    external_manager: ExternalHttpTargetManager | None = None
    external_materialization: ExternalTargetMaterialization | None = None
    external_target_key: str = ""
    external_state_path: Path | None = None
    external_workspace: Path | None = None
    external_target_scope_targets: tuple[str, ...] = ()
    external_auxiliary_endpoints: tuple[str, ...] = ()

    @property
    def provisioned(self) -> bool:
        return bool(
            (self.materialization is not None and self.materialization.provisioned)
            or (
                self.external_materialization is not None
                and self.external_materialization.provisioned
            )
        )

    @property
    def provisioned_handle(self) -> dict[str, Any] | None:
        if self.materialization is not None and self.materialization.provisioned:
            return self.materialization.handle
        if (
            self.external_materialization is not None
            and self.external_materialization.provisioned
        ):
            return dict(self.external_materialization.handle)
        return None

    @property
    def provisioned_generation(self) -> int:
        handle = self.provisioned_handle
        if not isinstance(handle, Mapping):
            return 1
        try:
            return max(1, int(handle.get("generation") or 1))
        except (TypeError, ValueError):
            return 1

    @property
    def lifecycle_name(self) -> str:
        if self.external_materialization is not None:
            return "external_managed"
        return TargetLifecycleMode.EPHEMERAL.value

    @property
    def provisioned_summary(self) -> str:
        if self.external_materialization is not None:
            return "platform started and verified an external target generation"
        return "platform provisioned an isolated disposable target"

    @property
    def external_provisioned(self) -> bool:
        return bool(
            self.external_materialization is not None
            and self.external_materialization.provisioned
        )

    def apply(self, task: TaskSpec) -> TaskSpec:
        if self.materialization is not None:
            return self.materialization.task
        if self.external_materialization is not None:
            return self.external_materialization.task
        return task

    def cleanup_unused(self, run_id: str, task: TaskSpec) -> None:
        if (
            self.ephemeral
            and self.materialization is not None
            and self.materialization.provisioned
        ):
            self.manager.dispose(run_id=run_id, task=task)
        if (
            self.external_manager is not None
            and self.external_target_key
            and self.external_state_path is not None
            and self.external_workspace is not None
        ):
            try:
                self.external_manager.dispose(
                    run_id=run_id,
                    target_key=self.external_target_key,
                    state_path=self.external_state_path,
                    workspace=self.external_workspace,
                )
            except Exception:  # noqa: BLE001 - preserve the primary failure path
                pass

    def dispose_unfinished(self, run_id: str, task: TaskSpec) -> None:
        if self.ephemeral:
            self.manager.dispose(run_id=run_id, task=task)
        if (
            self.external_manager is not None
            and self.external_target_key
            and self.external_state_path is not None
            and self.external_workspace is not None
        ):
            try:
                self.external_manager.dispose(
                    run_id=run_id,
                    target_key=self.external_target_key,
                    state_path=self.external_state_path,
                    workspace=self.external_workspace,
                )
            except Exception:  # noqa: BLE001 - preserve the primary failure path
                pass

    def terminal_cleanup(
        self,
        task: TaskSpec,
        run_id: str,
        status: RunStatus,
    ) -> Mapping[str, Any] | None:
        if status is RunStatus.PAUSED:
            return None
        if self.ephemeral and task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
            return self.manager.dispose(run_id=run_id, task=task)
        if (
            self.external_manager is not None
            and self.external_target_key
            and self.external_state_path is not None
            and self.external_workspace is not None
        ):
            return self.external_manager.dispose(
                run_id=run_id,
                target_key=self.external_target_key,
                state_path=self.external_state_path,
                workspace=self.external_workspace,
            )
        return None


class ExternalTargetResetToolAdapter:
    """Expose a platform-owned target reset without granting lifecycle control."""

    def __init__(
        self,
        tools: Any,
        *,
        manager: ExternalHttpTargetManager,
        target_key: str,
        state_path: Path,
        workspace: Path,
        target_scope_targets: Sequence[str],
        auxiliary_endpoints: Sequence[str] = (),
        event_store: Any,
        run_id: str,
        root_agent_instance_id: str,
        base_capabilities: Sequence[CapabilityDescriptor] = (),
    ) -> None:
        self._tools = tools
        self._manager = manager
        self._target_key = target_key
        self._state_path = state_path
        self._workspace = workspace
        self._target_scope_targets = tuple(target_scope_targets)
        self._auxiliary_endpoints = tuple(auxiliary_endpoints)
        self._event_store = event_store
        self._run_id = run_id
        self._root_agent_instance_id = root_agent_instance_id
        self._base_capabilities = tuple(base_capabilities)
        self._state = "unknown"
        self._generation = 1
        self._endpoints: tuple[str, ...] = ()
        self._retired_endpoints: frozenset[str] = frozenset()
        self._last_health_probe_at = 0.0
        self._last_health_result: dict[str, Any] = {}
        self._refresh_binding()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._tools, name)

    def capabilities_for_task(
        self,
        task: TaskSpec,
    ) -> tuple[CapabilityDescriptor, ...]:
        source = getattr(self._tools, "capabilities_for_task", None)
        capabilities = (
            tuple(source(task))
            if callable(source)
            else self._base_capabilities
        )
        if (
            not self._root_agent_instance_id
            or task.agent_instance_id != self._root_agent_instance_id
            or not self._manager.supports_reset
        ):
            return capabilities
        if any(
            item.capability_id == TARGET_LIFECYCLE_RESET_CAPABILITY_ID
            for item in capabilities
        ):
            return capabilities
        return (*capabilities, TARGET_LIFECYCLE_RESET_CAPABILITY)

    def _refresh_binding(self) -> None:
        self._last_health_probe_at = 0.0
        self._last_health_result = {}
        try:
            state = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._state = "unknown"
            self._endpoints = ()
            return
        if not isinstance(state, Mapping):
            self._state = "unknown"
            self._endpoints = ()
            return
        self._state = str(state.get("state") or "unknown")
        try:
            self._generation = max(1, int(state.get("generation") or 1))
        except (TypeError, ValueError):
            self._generation = 1
        raw_endpoints = state.get("endpoints")
        self._endpoints = (
            tuple(str(item) for item in raw_endpoints if str(item).strip())
            if self._state == "ready" and isinstance(raw_endpoints, list)
            else ()
        )
        seen_endpoints: set[str] = set()
        try:
            events = self._event_store.events(self._run_id)
        except Exception:  # noqa: BLE001 - missing history cannot remove current binding
            events = ()
        for event in events:
            if event.event_type is not RunEventType.TARGET_PROVISIONED:
                continue
            handle = event.payload.get("handle")
            if not isinstance(handle, Mapping):
                continue
            raw = handle.get("endpoints")
            if isinstance(raw, (list, tuple)):
                seen_endpoints.update(
                    str(item)
                    for item in raw
                    if str(item).strip()
                )
        self._retired_endpoints = frozenset(
            seen_endpoints - set(self._endpoints)
        )

    def _capability_for(
        self,
        capability_id: str,
        task: TaskSpec,
    ) -> CapabilityDescriptor | None:
        return next(
            (
                item
                for item in self.capabilities_for_task(task)
                if item.capability_id == capability_id
            ),
            None,
        )

    def _assert_target_action_allowed(
        self,
        action: Any,
        task: TaskSpec,
    ) -> None:
        capability = self._capability_for(action.tool_id, task)
        if self._state != "ready":
            local_read_only = _is_local_read_only_capability(capability)
            if not local_read_only:
                raise ExternalTargetLifecycleError(
                    "external target is not verified ready (state="
                    f"{self._state}); request target.lifecycle.reset before "
                    "continuing target actions"
                )
            return
        if capability is None:
            return
        network_arguments = {
            "address",
            "addr",
            "argv",
            "cmd",
            "code",
            "command",
            "endpoint",
            "executable",
            "host",
            "hostname",
            "script",
            "target",
            "uri",
            "url",
        }

        def contains_retired(value: Any, *, active: bool = False) -> bool:
            if isinstance(value, Mapping):
                return any(
                    contains_retired(
                        item,
                        active=active
                        or str(key).strip().casefold() in network_arguments,
                    )
                    for key, item in value.items()
                )
            if isinstance(value, (list, tuple)):
                return any(
                    contains_retired(item, active=active) for item in value
                )
            if not active or value is None:
                return False
            text = str(value).casefold()
            return any(endpoint.casefold() in text for endpoint in self._retired_endpoints)

        if contains_retired(action.arguments):
            raise ExternalTargetLifecycleError(
                "tool arguments reference an endpoint retired by a previous "
                "external target generation"
            )

        def network_strings(value: Any, *, active: bool = False):
            if isinstance(value, Mapping):
                for key, item in value.items():
                    yield from network_strings(
                        item,
                        active=(
                            active
                            or str(key).strip().casefold() in network_arguments
                        ),
                    )
            elif isinstance(value, (list, tuple)):
                for item in value:
                    yield from network_strings(item, active=active)
            elif active and value is not None:
                yield str(value)

        target_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in self._target_scope_targets:
            try:
                target_networks.append(ipaddress.ip_network(str(raw), strict=False))
            except ValueError:
                continue
        if not target_networks:
            return

        allowed_hosts: set[str] = set()
        for raw in (*self._endpoints, *self._auxiliary_endpoints):
            text = str(raw or "").strip()
            if not text:
                continue
            parsed = urlsplit(text if "://" in text else "//" + text)
            if parsed.hostname:
                allowed_hosts.add(parsed.hostname.casefold())
        for text in network_strings(action.arguments):
            addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
            for match in _IPV4_ENDPOINT.finditer(text):
                host_text = match.group(0).split(":", 1)[0]
                try:
                    addresses.append(ipaddress.ip_address(host_text))
                except ValueError:
                    continue
            for match in _IPV6_ENDPOINT.finditer(text):
                try:
                    addresses.append(ipaddress.ip_address(match.group(1)))
                except ValueError:
                    continue
            for address in addresses:
                if not any(address in network for network in target_networks):
                    continue
                if str(address) in allowed_hosts:
                    continue
                if address.is_loopback or address.is_link_local:
                    continue
                raise ExternalTargetLifecycleError(
                    "tool arguments reference an in-scope target endpoint outside "
                    "the current external generation"
                )

    def _tag_observation(self, observation: Any) -> Any:
        if self._state != "ready" or not hasattr(observation, "model_copy"):
            return observation
        payload = dict(getattr(observation, "payload", {}) or {})
        payload["target_generation"] = self._generation
        return observation.model_copy(update={"payload": payload})

    def _platform_health(
        self,
        task: TaskSpec,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        checker = getattr(self._manager, "probe_health", None)
        if not callable(checker):
            return {"healthy": True, "reason": "health probe unavailable"}
        now = time.monotonic()
        if (
            not force
            and self._last_health_result
            and now - self._last_health_probe_at
            < _EXTERNAL_TARGET_PROBE_TTL_SECONDS
        ):
            return dict(self._last_health_result)
        try:
            result = checker(
                run_id=self._run_id,
                task=task,
                state_path=self._state_path,
            )
        except Exception as exc:  # noqa: BLE001 - probe failure is not health
            result = {
                "healthy": False,
                "reason": f"external target health probe failed: {type(exc).__name__}: {exc}",
                "remote_state": "unknown",
                "endpoint_matches": False,
            }
        if not isinstance(result, Mapping):
            result = {
                "healthy": False,
                "reason": "external target health probe returned no typed result",
                "remote_state": "unknown",
                "endpoint_matches": False,
            }
        self._last_health_probe_at = now
        self._last_health_result = dict(result)
        return dict(self._last_health_result)

    def _blocked_target_observation(
        self,
        *,
        run_id: str,
        step: int,
        action: Any,
        reason: str,
    ) -> Observation:
        return Observation(
            observation_id=f"obs-{run_id}-{step}-external-target-unavailable",
            run_id=run_id,
            step=step,
            kind="target_unavailable",
            status="blocked",
            error_code=ActionErrorCode.POLICY_BLOCKED,
            retryable=False,
            side_effect_possible=False,
            source_capability=str(action.tool_id or ""),
            trust_level="platform",
            target=str(self._endpoints[0] if self._endpoints else ""),
            summary=(
                "The external target is not verified ready for this generation. "
                "Target-affecting actions are blocked; no reset contract is "
                f"declared. Reason: {reason}"
            )[:4000],
            payload={
                "target_generation": self._generation,
                "target_state": self._state,
                "blocked_capability": str(action.tool_id or ""),
                "reason": str(reason)[:500],
            },
        )

    def execute(
        self,
        run_id: str,
        step: int,
        action: Any,
        task: TaskSpec,
    ) -> Observation:
        if action.tool_id == TARGET_LIFECYCLE_RESET_CAPABILITY_ID:
            return self._execute_reset(
                run_id=run_id,
                step=step,
                task=task,
                trigger="model",
                assessment=None,
                supplied_arguments=dict(action.arguments or {}),
            )
        capability = self._capability_for(action.tool_id, task)
        local_read_only = _is_local_read_only_capability(capability)
        if self._state == "ready" and capability is not None and not local_read_only:
            health = self._platform_health(
                task,
                force=capability.effect_class is not EffectClass.READ_ONLY,
            )
            if health.get("healthy") is not True:
                if not self._manager.supports_reset:
                    self._state = "unhealthy"
                    self._endpoints = ()
                    return self._blocked_target_observation(
                        run_id=run_id,
                        step=step,
                        action=action,
                        reason=str(health.get("reason") or "target health unknown"),
                    )
                return self._execute_reset(
                    run_id=run_id,
                    step=step,
                    task=task,
                    trigger="platform_health_probe",
                    assessment=None,
                    deferred_action=str(action.tool_id or ""),
                    health_probe=health,
                )
        assessment = self._auto_recovery_assessment(action, task)
        if assessment is not None and (
            self._state != "ready" or assessment.recommendation == "reset"
        ):
            return self._execute_reset(
                run_id=run_id,
                step=step,
                task=task,
                trigger="recovery_policy",
                assessment=assessment,
                deferred_action=str(action.tool_id or ""),
            )
        self._assert_target_action_allowed(action, task)
        observation = self._tools.execute(run_id, step, action, task)
        return self._tag_observation(observation)

    def _auto_recovery_assessment(
        self,
        action: Any,
        task: TaskSpec,
    ) -> TargetRecoveryAssessment | None:
        if (
            not self._manager.supports_reset
            or (
                self._root_agent_instance_id
                and task.agent_instance_id != self._root_agent_instance_id
            )
        ):
            return None
        capability = self._capability_for(action.tool_id, task)
        if capability is None:
            return None
        local_read_only = _is_local_read_only_capability(capability)
        if local_read_only:
            return None
        observations = _recent_run_observations(self._event_store, self._run_id)
        return assess_target_recovery(
            observations,
            reset_available=True,
            current_generation=self._generation,
        )

    def _execute_reset(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        trigger: str,
        assessment: TargetRecoveryAssessment | None,
        supplied_arguments: Mapping[str, Any] | None = None,
        deferred_action: str = "",
        health_probe: Mapping[str, Any] | None = None,
    ) -> Observation:
        if (
            self._root_agent_instance_id
            and task.agent_instance_id != self._root_agent_instance_id
        ):
            raise ExternalTargetLifecycleError(
                "only the root agent instance may reset the platform target"
            )
        if supplied_arguments:
            raise ExternalTargetLifecycleError(
                "target.lifecycle.reset does not accept arguments"
            )
        if not self._manager.supports_reset:
            raise ExternalTargetLifecycleError(
                "external target lifecycle does not declare a reset contract"
            )
        previous_endpoints = set(self._endpoints)
        self._retired_endpoints = frozenset(
            set(self._retired_endpoints) | previous_endpoints
        )
        self._state = "resetting"
        self._endpoints = ()
        self._last_health_probe_at = 0.0
        self._last_health_result = {}
        disposal = self._manager.dispose(
            run_id=self._run_id,
            target_key=self._target_key,
            state_path=self._state_path,
            workspace=self._workspace,
        )
        previous_generation = int(disposal.get("generation") or 1)
        self._event_store.append_event(
            self._run_id,
            RunEventType.TARGET_DISPOSED,
            disposal,
            actor="platform",
            idempotency_key=(
                f"target-disposed:{self._run_id}:{previous_generation}"
            ),
        )
        if disposal.get("cleanup_verified") is not True:
            self._state = "unknown"
            raise ExternalTargetLifecycleError(
                "external target reset blocked: disposal is unverified"
            )
        _supersede_target_mutations(self._tools, tuple(previous_endpoints))
        self._state = "stopped"
        try:
            materialization = self._manager.materialize(
                task=task,
                run_id=self._run_id,
                workspace=self._workspace,
                state_path=self._state_path,
                target_scope_targets=self._target_scope_targets,
                allow_reprovision=True,
            )
        except Exception:
            self._state = "unknown"
            self._refresh_binding()
            self._state = "unknown"
            self._endpoints = ()
            raise
        generation = materialization.generation
        self._state = "ready"
        self._last_health_probe_at = 0.0
        self._last_health_result = {}
        self._generation = generation
        self._endpoints = tuple(materialization.endpoints)
        self._retired_endpoints = frozenset(
            (set(self._retired_endpoints) | previous_endpoints)
            - set(self._endpoints)
        )
        handle = dict(materialization.handle)
        self._event_store.append_event(
            self._run_id,
            RunEventType.TARGET_PROVISIONED,
            {
                "lifecycle": "external_managed",
                "owner": "platform",
                "handle": handle,
                "summary": (
                    "platform reset external target to verified generation "
                    f"{generation}"
                ),
            },
            actor="platform",
            idempotency_key=(
                f"target-provisioned:{self._run_id}:{generation}"
            ),
        )
        endpoints = list(materialization.endpoints)
        return Observation(
            observation_id=(
                f"obs-{run_id}-{step}-external-target-reset"
            ),
            run_id=run_id,
            step=step,
            kind="target_reset",
            status="ok",
            source_capability=TARGET_LIFECYCLE_RESET_CAPABILITY_ID,
            trust_level="platform",
            summary=(
                f"Target generation {previous_generation} was disposed and "
                f"generation {generation} is verified ready. Old endpoints are "
                "invalid; read target-state.json before continuing."
                + (
                    f" The proposed {deferred_action} action was deferred until "
                    "after reset."
                    if deferred_action
                    else ""
                )
            ),
            target=endpoints[0] if endpoints else "",
            payload={
                "lifecycle": "external_managed",
                "previous_generation": previous_generation,
                "generation": generation,
                "endpoints": endpoints,
                "previous_endpoints": sorted(previous_endpoints),
                "cleanup_verified": True,
                "target_state": "target-state.json",
                "trigger": trigger,
                "deferred_action": deferred_action,
                "platform_health": dict(health_probe or {}),
                "recovery_assessment": (
                    assessment.as_dict() if assessment is not None else {}
                ),
            },
        )


class EphemeralTargetResetToolAdapter:
    """Expose root-only fresh-container reset for an isolated Docker target."""

    def __init__(
        self,
        tools: Any,
        *,
        manager: DockerEphemeralTargetManager,
        materialization: TargetMaterialization,
        event_store: Any,
        run_id: str,
        root_agent_instance_id: str,
        base_capabilities: Sequence[CapabilityDescriptor] = (),
    ) -> None:
        self._tools = tools
        self._manager = manager
        self._task = materialization.task
        self._environment = materialization.environment
        self._event_store = event_store
        self._run_id = run_id
        self._root_agent_instance_id = root_agent_instance_id
        self._base_capabilities = tuple(base_capabilities)
        handle = materialization.handle or {}
        self._generation = max(1, int(handle.get("generation") or 1))
        self._retired_targets: set[str] = set()
        self._target_state = "ready"

    def __getattr__(self, name: str) -> Any:
        return getattr(self._tools, name)

    def capabilities_for_task(
        self,
        task: TaskSpec,
    ) -> tuple[CapabilityDescriptor, ...]:
        source = getattr(self._tools, "capabilities_for_task", None)
        capabilities = (
            tuple(source(task))
            if callable(source)
            else self._base_capabilities
        )
        if (
            not self._root_agent_instance_id
            or task.agent_instance_id != self._root_agent_instance_id
            or task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL
        ):
            return capabilities
        if any(
            item.capability_id == TARGET_LIFECYCLE_RESET_CAPABILITY_ID
            for item in capabilities
        ):
            return capabilities
        return (*capabilities, TARGET_LIFECYCLE_RESET_CAPABILITY)

    def _capability_for(
        self,
        capability_id: str,
        task: TaskSpec,
    ) -> CapabilityDescriptor | None:
        return next(
            (
                item
                for item in self.capabilities_for_task(task)
                if item.capability_id == capability_id
            ),
            None,
        )

    def _auto_recovery_assessment(
        self,
        action: Any,
        task: TaskSpec,
    ) -> TargetRecoveryAssessment | None:
        if (
            self._root_agent_instance_id
            and task.agent_instance_id != self._root_agent_instance_id
        ):
            return None
        capability = self._capability_for(action.tool_id, task)
        if capability is None:
            return None
        local_read_only = _is_local_read_only_capability(capability)
        if local_read_only:
            return None
        return assess_target_recovery(
            _recent_run_observations(self._event_store, self._run_id),
            reset_available=True,
            current_generation=self._generation,
        )

    def _platform_health(self) -> dict[str, Any]:
        checker = getattr(self._manager, "probe_health", None)
        if not callable(checker):
            return {"healthy": True, "reason": "health probe unavailable"}
        try:
            result = checker(run_id=self._run_id, task=self._task)
        except Exception as exc:  # noqa: BLE001 - probe failure is not health
            return {
                "healthy": False,
                "reason": f"target health probe failed: {type(exc).__name__}: {exc}",
                "container_present": False,
                "running": False,
                "generation": self._generation,
            }
        if not isinstance(result, Mapping):
            return {
                "healthy": False,
                "reason": "target health probe returned no typed result",
                "container_present": False,
                "running": False,
                "generation": self._generation,
            }
        return dict(result)

    def _blocked_target_observation(
        self,
        *,
        run_id: str,
        step: int,
        action: Any,
        reason: str,
    ) -> Observation:
        return Observation(
            observation_id=f"obs-{run_id}-{step}-ephemeral-target-unavailable",
            run_id=run_id,
            step=step,
            kind="target_unavailable",
            status="blocked",
            error_code=ActionErrorCode.POLICY_BLOCKED,
            retryable=False,
            side_effect_possible=False,
            source_capability=str(action.tool_id or ""),
            trust_level="platform",
            target=str(self._task.target or ""),
            summary=(
                "The platform-owned ephemeral target is not usable after a failed "
                "reset. Target-affecting actions are blocked; retry "
                "target.lifecycle.reset or use only local read-only actions. "
                f"Reason: {reason}"
            )[:4000],
            payload={
                "target_generation": self._generation,
                "target_state": "unhealthy",
                "required_action": TARGET_LIFECYCLE_RESET_CAPABILITY_ID,
                "blocked_capability": str(action.tool_id or ""),
                "reason": str(reason)[:500],
            },
        )

    @staticmethod
    def _contains_retired(value: Any, retired: set[str]) -> bool:
        if not retired:
            return False
        if isinstance(value, Mapping):
            return any(
                EphemeralTargetResetToolAdapter._contains_retired(item, retired)
                for item in value.values()
            )
        if isinstance(value, (list, tuple)):
            return any(
                EphemeralTargetResetToolAdapter._contains_retired(item, retired)
                for item in value
            )
        text = str(value or "").casefold()
        return any(item.casefold() in text for item in retired if item)

    def execute(
        self,
        run_id: str,
        step: int,
        action: Any,
        task: TaskSpec,
    ) -> Observation:
        if action.tool_id == TARGET_LIFECYCLE_RESET_CAPABILITY_ID:
            return self._execute_reset(
                run_id=run_id,
                step=step,
                task=task,
                trigger="model",
                assessment=None,
                supplied_arguments=dict(action.arguments or {}),
            )
        capability = self._capability_for(action.tool_id, task)
        local_read_only = _is_local_read_only_capability(capability)
        if not local_read_only:
            if self._target_state != "ready":
                return self._blocked_target_observation(
                    run_id=run_id,
                    step=step,
                    action=action,
                    reason="reset has not yet produced a verified healthy generation",
                )
            health = self._platform_health()
            if health.get("healthy") is not True:
                self._target_state = "unhealthy"
                return self._execute_reset(
                    run_id=run_id,
                    step=step,
                    task=task,
                    trigger="platform_health_probe",
                    assessment=None,
                    deferred_action=str(action.tool_id or ""),
                    health_probe=health,
                )
        assessment = self._auto_recovery_assessment(action, task)
        if assessment is not None and assessment.recommendation == "reset":
            return self._execute_reset(
                run_id=run_id,
                step=step,
                task=task,
                trigger="recovery_policy",
                assessment=assessment,
                deferred_action=str(action.tool_id or ""),
            )
        if self._contains_retired(action.arguments, self._retired_targets):
            raise RuntimeError(
                "tool arguments reference an endpoint retired by a previous "
                "ephemeral target generation"
            )
        observation = self._tools.execute(run_id, step, action, self._task)
        if hasattr(observation, "model_copy"):
            payload = dict(getattr(observation, "payload", {}) or {})
            payload["target_generation"] = self._generation
            return observation.model_copy(update={"payload": payload})
        return observation

    def _execute_reset(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        trigger: str,
        assessment: TargetRecoveryAssessment | None,
        supplied_arguments: Mapping[str, Any] | None = None,
        deferred_action: str = "",
        health_probe: Mapping[str, Any] | None = None,
    ) -> Observation:
        if (
            self._root_agent_instance_id
            and task.agent_instance_id != self._root_agent_instance_id
        ):
            raise RuntimeError(
                "only the root agent instance may reset the platform target"
            )
        if supplied_arguments:
            raise RuntimeError("target.lifecycle.reset does not accept arguments")
        previous_target = str(self._task.target or "")
        previous_generation = self._generation
        try:
            reset_result = self._manager.reset(
                run_id=run_id,
                task=self._task,
                environment=self._environment,
            )
        except Exception as exc:  # noqa: BLE001 - reset failure must stay durable
            self._target_state = "reset_failed"
            return Observation(
                observation_id=f"obs-{run_id}-{step}-ephemeral-target-reset-failed",
                run_id=run_id,
                step=step,
                kind="target_reset",
                status="error",
                error_code=ActionErrorCode.TRANSPORT_ERROR,
                retryable=True,
                side_effect_possible=True,
                source_capability=TARGET_LIFECYCLE_RESET_CAPABILITY_ID,
                trust_level="platform",
                target=str(self._task.target or ""),
                summary=(
                    f"Target reset failed for generation {previous_generation}; "
                    "no new target generation is confirmed healthy. Target-affecting "
                    "actions are blocked until target.lifecycle.reset succeeds; only "
                    "local read-only actions remain available. "
                    f"Error: {type(exc).__name__}: {exc}"
                )[:4000],
                payload={
                    "lifecycle": "ephemeral",
                    "previous_generation": previous_generation,
                    "generation": previous_generation,
                    "previous_target": previous_target,
                    "cleanup_verified": False,
                    "target_state": "unhealthy",
                    "retry_required": True,
                    "trigger": trigger,
                    "deferred_action": deferred_action,
                    "health_probe": dict(health_probe or {}),
                    "recovery_assessment": (
                        assessment.as_dict() if assessment is not None else {}
                    ),
                    "error": f"{type(exc).__name__}: {exc}"[:500],
                },
            )
        materialized = reset_result.materialization
        _supersede_target_mutations(self._tools, (previous_target,))
        cleanup = dict(reset_result.cleanup_proof)
        handle = dict(materialized.handle or {})
        self._generation = max(
            1,
            int(handle.get("generation") or previous_generation + 1),
        )
        self._task = materialized.task
        self._environment = materialized.environment
        self._target_state = "ready"
        new_target = str(self._task.target or "")
        if previous_target and previous_target != new_target:
            self._retired_targets.add(previous_target)
        self._event_store.append_event(
            run_id,
            RunEventType.TARGET_DISPOSED,
            cleanup,
            actor="platform",
            idempotency_key=(
                f"target-disposed:{run_id}:{previous_generation}:reset"
            ),
        )
        self._event_store.append_event(
            run_id,
            RunEventType.TARGET_PROVISIONED,
            {
                "lifecycle": "ephemeral",
                "owner": "platform",
                "handle": handle,
                "summary": (
                    "platform reset ephemeral target to verified generation "
                    f"{self._generation}"
                ),
            },
            actor="platform",
            idempotency_key=(
                f"target-provisioned:{run_id}:{self._generation}:reset"
            ),
        )
        return Observation(
            observation_id=f"obs-{run_id}-{step}-ephemeral-target-reset",
            run_id=run_id,
            step=step,
            kind="target_reset",
            status="ok",
            source_capability=TARGET_LIFECYCLE_RESET_CAPABILITY_ID,
            trust_level="platform",
            summary=(
                f"Target generation {previous_generation} was removed and fresh "
                f"generation {self._generation} is verified healthy. "
                f"Current target: {new_target}"
                + (
                    f" The proposed {deferred_action} action was deferred until "
                    "after reset."
                    if deferred_action
                    else ""
                )
            ),
            target=new_target,
            payload={
                "lifecycle": "ephemeral",
                "previous_generation": previous_generation,
                "generation": self._generation,
                "previous_target": previous_target,
                "handle": handle,
                "cleanup_verified": True,
                "trigger": trigger,
                "deferred_action": deferred_action,
                "recovery_assessment": (
                    assessment.as_dict() if assessment is not None else {}
                ),
                "health_probe": dict(health_probe or {}),
            },
        )


def attach_external_target_reset_adapter(
    bundle: Any,
    *,
    target_context: HeadlessTargetContext,
    event_store: Any,
    run_id: str,
    task: TaskSpec,
) -> Any:
    if (
        target_context.external_manager is None
        or not target_context.external_target_key
        or target_context.external_state_path is None
        or target_context.external_workspace is None
    ):
        return bundle
    return replace(
        bundle,
        tools=ExternalTargetResetToolAdapter(
            bundle.tools,
            manager=target_context.external_manager,
            target_key=target_context.external_target_key,
            state_path=target_context.external_state_path,
            workspace=target_context.external_workspace,
            target_scope_targets=target_context.external_target_scope_targets,
            auxiliary_endpoints=target_context.external_auxiliary_endpoints,
            event_store=event_store,
            run_id=run_id,
            root_agent_instance_id=task.agent_instance_id,
            base_capabilities=bundle.capabilities,
        ),
    )


def attach_target_reset_adapter(
    bundle: Any,
    *,
    target_context: HeadlessTargetContext,
    event_store: Any,
    run_id: str,
    task: TaskSpec,
) -> Any:
    if (
        target_context.external_manager is not None
        and target_context.external_target_key
        and target_context.external_state_path is not None
        and target_context.external_workspace is not None
    ):
        return attach_external_target_reset_adapter(
            bundle,
            target_context=target_context,
            event_store=event_store,
            run_id=run_id,
            task=task,
        )
    if target_context.ephemeral and target_context.materialization is not None:
        return replace(
            bundle,
            tools=EphemeralTargetResetToolAdapter(
                bundle.tools,
                manager=target_context.manager,
                materialization=target_context.materialization,
                event_store=event_store,
                run_id=run_id,
                root_agent_instance_id=task.agent_instance_id,
                base_capabilities=bundle.capabilities,
            ),
        )
    return bundle


def prepare_headless_target(
    *,
    task: TaskSpec,
    run_id: str,
    provider: Mapping[str, Any],
    workspace: Path,
    manager: DockerEphemeralTargetManager | None = None,
    allow_reprovision: bool = False,
    external_lifecycle: ExternalTargetLifecycleSpec | None = None,
    external_manager: ExternalHttpTargetManager | None = None,
    external_state_path: Path | None = None,
    secrets: Mapping[str, str] | None = None,
    target_scope_targets: Sequence[str] = (),
    minimum_target_generation: int = 0,
) -> HeadlessTargetContext:
    target_manager = manager or DockerEphemeralTargetManager()
    provider_config = dict(provider)
    if external_lifecycle is not None:
        if task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
            raise ValueError(
                "external_target_lifecycle cannot combine with an ephemeral TaskSpec"
            )
        lifecycle_manager = external_manager or ExternalHttpTargetManager(
            external_lifecycle,
            secrets=secrets,
        )
        state_path = (
            external_state_path
            or workspace.parent / "state" / f"{run_id}.external-target.json"
        )
        materialized = lifecycle_manager.materialize(
            task=task,
            run_id=run_id,
            workspace=workspace,
            state_path=state_path,
            target_scope_targets=target_scope_targets,
            allow_reprovision=allow_reprovision,
            minimum_generation=minimum_target_generation,
        )
        target_key = str(
            task.metadata.get(external_lifecycle.target_key_field) or ""
        ).strip()
        return HeadlessTargetContext(
            manager=target_manager,
            provider_config=provider_config,
            external_manager=lifecycle_manager,
            external_materialization=materialized,
            external_target_key=target_key,
            external_state_path=state_path,
            external_workspace=workspace,
            external_target_scope_targets=tuple(target_scope_targets),
            external_auxiliary_endpoints=tuple(
                external_lifecycle.allowed_auxiliary_endpoints
            ),
        )
    if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
        return HeadlessTargetContext(
            manager=target_manager,
            provider_config=provider_config,
        )
    raw_environment = provider_config.get("environment")
    profile_name = str(provider_config.get("environment_profile") or "").strip()
    if isinstance(raw_environment, Mapping):
        environment = ExecutionEnvironmentSpec.model_validate(raw_environment)
    elif profile_name:
        environment = resolve_execution_environment(requested_profile=profile_name)
    elif task.environment_id:
        environment = load_runtime_v3_environment_by_id(task.environment_id)
    else:
        raise ValueError("ephemeral target requires an isolated execution environment")
    if not environment.workspace:
        environment = environment.model_copy(update={"workspace": str(workspace)})
    materialize_kwargs: dict[str, Any] = {
        "run_id": run_id,
        "task": task,
        "environment": environment,
    }
    if allow_reprovision:
        materialize_kwargs["allow_reprovision"] = True
    if minimum_target_generation > 0:
        materialize_kwargs["minimum_generation"] = int(minimum_target_generation)
    materialization = target_manager.materialize(
        **materialize_kwargs,
    )
    provider_config["environment"] = materialization.environment.model_dump(
        mode="json"
    )
    return HeadlessTargetContext(
        manager=target_manager,
        provider_config=provider_config,
        materialization=materialization,
        ephemeral=True,
    )


def prepare_runner_headless_target(
    *,
    task: TaskSpec,
    config: Any,
    workspace: Path,
    base_dir: Path,
    ephemeral_manager: Any,
    external_manager: Any,
    allow_reprovision: bool,
    secrets: Mapping[str, str],
    minimum_target_generation: int = 0,
) -> HeadlessTargetContext:
    return prepare_headless_target(
        task=task,
        run_id=str(config.run_id),
        provider=config.provider,
        workspace=workspace,
        manager=ephemeral_manager,
        allow_reprovision=allow_reprovision,
        external_lifecycle=config.external_target_lifecycle,
        external_manager=external_manager,
        external_state_path=(
            base_dir / "state" / f"{config.run_id}.external-target.json"
        ),
        secrets=secrets,
        target_scope_targets=config.scope_targets,
        minimum_target_generation=minimum_target_generation,
    )
