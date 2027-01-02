from __future__ import annotations

import hashlib
import json
import weakref
from collections.abc import Mapping, Sequence
from contextlib import contextmanager, nullcontext
from datetime import datetime
from pathlib import Path
from threading import Condition, RLock
from typing import Any
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    AgentAction,
    ActionErrorCode,
    ArtifactRef,
    CapabilityAccessPolicy,
    CapabilityDescriptor,
    EffectClass,
    EvidenceRef,
    ExecutionEnvironmentSpec,
    MutationRecord,
    Observation,
    RunEvent,
    RunEventType,
    TaskSpec,
    TargetLifecycleMode,
    environment_support_reason,
    execution_environment_isolation_reason,
    is_resident_base_capability,
)

from agent.kernel.arguments import (
    CapabilityArgumentError,
    resolve_declared_target_argument,
    validate_capability_arguments,
)
from agent.kernel.errors import ToolArtifactPersistenceError
from agent.runtime.approvals import ApprovalDecision, InMemoryApprovalGate
from agent.kernel.action_contract import model_visible_capabilities
from agent.runtime.artifacts import ArtifactStore
from agent.runtime.capabilities import (
    CapabilityRegistry,
    bind_provider_evidence,
    execution_is_concurrency_safe,
    resolve_effect_class,
    sanitize_provider_observation,
)
from agent.harness.context import _redact, _redact_payload
from agent.kernel.live_context import evaluate_live_context
from agent.runtime.scope import PolicyEngine


def _canonical(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


_RESTORATION_FINGERPRINT_FIELD = "restoration_fingerprint"
_RESTORATION_STATE_FIELDS = (
    "exists",
    "sha256",
    "content_sha256",
    "size",
    "bytes",
    "text",
    "html",
    "dom",
    "value",
    "state",
    "messages",
    "frames",
    "frame_count",
    "subprotocol",
    "close_code",
    "files",
    "entries",
    "resources",
    "items",
    "selected",
    "checked",
    "visible",
    "count",
    "content",
    "response",
    "result",
    "output",
)
_NON_STATE_READ_CAPABILITIES = frozenset(
    {
        "artifact.read",
        "capability.search",
        "skill.search",
        "mutation.verify_cleanup",
    }
)


class _TargetReadWriteGate:
    def __init__(self) -> None:
        self.condition = Condition(RLock())
        self.readers = 0
        self.writer = False
        self.waiting_writers = 0


class TargetExecutionGate:
    """Process-scoped per-target arbitration shared by Runtime V3 runs.

    Independent read-only analysis may run concurrently on the same target;
    mutations take exclusive access so baseline/cleanup/readback cannot cross
    an in-flight state transition.
    """

    def __init__(self) -> None:
        self._gates: weakref.WeakValueDictionary[str, _TargetReadWriteGate] = (
            weakref.WeakValueDictionary()
        )
        self._lock = RLock()

    def _gate_for(self, target: str) -> _TargetReadWriteGate:
        with self._lock:
            gate = self._gates.get(target)
            if gate is None:
                gate = _TargetReadWriteGate()
                self._gates[target] = gate
            return gate

    @contextmanager
    def shared(self, target: str):
        gate = self._gate_for(target)
        with gate.condition:
            while gate.writer or gate.waiting_writers:
                gate.condition.wait()
            gate.readers += 1
        try:
            yield
        finally:
            with gate.condition:
                gate.readers -= 1
                if gate.readers == 0:
                    gate.condition.notify_all()

    @contextmanager
    def exclusive(self, target: str):
        gate = self._gate_for(target)
        with gate.condition:
            gate.waiting_writers += 1
            try:
                while gate.writer or gate.readers:
                    gate.condition.wait()
                gate.writer = True
            finally:
                gate.waiting_writers -= 1
        try:
            yield
        finally:
            with gate.condition:
                gate.writer = False
                gate.condition.notify_all()


def _state_value(value: Any) -> Any:
    """Return a deterministic JSON-compatible value for state comparison."""

    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return {
            "bytes_sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }
    if isinstance(value, Mapping):
        return {
            str(key): _state_value(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_state_value(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


class ToolRuntime:
    """Provider-neutral tool boundary for policy, effects and evidence capture."""

    def __init__(
        self,
        *,
        registry: CapabilityRegistry,
        environment: ExecutionEnvironmentSpec,
        policy: PolicyEngine,
        artifacts: ArtifactStore,
        approvals: InMemoryApprovalGate | None = None,
        artifact_capture_limit: int = 8 * 1024 * 1024,
        target_gate: TargetExecutionGate | None = None,
    ) -> None:
        self.registry = registry
        self.environment = environment
        self.policy = policy
        self.artifacts = artifacts
        self.approvals = approvals or InMemoryApprovalGate()
        self.artifact_capture_limit = artifact_capture_limit
        self._mutations: dict[str, MutationRecord] = {}
        self._observations: dict[str, Observation] = {}
        self._artifacts: dict[str, ArtifactRef] = {}
        self._state_lock = RLock()
        self._execution_lock = RLock()
        self.target_gate = target_gate or TargetExecutionGate()
        self._observation_rank: dict[str, int] = {}
        self._next_observation_rank = 1

    def _execution_target_key(
        self,
        *,
        capability: CapabilityDescriptor | None,
        arguments: Mapping[str, Any],
        task: TaskSpec,
    ) -> str:
        if capability is None:
            return ""
        try:
            target = self._target(arguments, capability, task)
            decision = self.policy.evaluate(capability, target)
        except Exception:  # noqa: BLE001 - execution will return a typed observation
            return ""
        if not decision.allowed:
            return ""
        return decision.normalized_target or target or self._runtime_target(task)

    def _assign_observation_rank_locked(self, observation: Observation) -> None:
        if observation.observation_id in self._observation_rank:
            return
        self._observation_rank[observation.observation_id] = self._next_observation_rank
        self._next_observation_rank += 1

    def _observation_rank_of(self, observation_id: str) -> int:
        return self._observation_rank.get(observation_id, 10**12)

    def _record_observation(self, observation: Observation) -> None:
        with self._state_lock:
            self._observations[observation.observation_id] = observation
            self._assign_observation_rank_locked(observation)

    def execute(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        capability_id: str,
        arguments: Mapping[str, Any],
    ) -> Observation:
        registered = self._capability(task, capability_id)
        if registered is not None:
            if not self._access_policy(task).allows(registered):
                return self._error(
                    run_id,
                    step,
                    capability_id,
                    ActionErrorCode.POLICY_BLOCKED,
                    f"tool policy denied capability: {capability_id}",
                )
        if capability_id == "artifact.read":
            observation = self._read_artifact(
                run_id=run_id,
                step=step,
                task=task,
                arguments=arguments,
            )
            self._record_observation(observation)
            return observation
        elif capability_id == "mutation.verify_cleanup":
            with self._execution_lock:
                observation = self._verify_mutation_cleanup(
                    run_id=run_id,
                    step=step,
                    task=task,
                    arguments=arguments,
                )
                self._record_observation(observation)
            return observation
        else:
            capability = self._capability(task, capability_id)
            effect_class = (
                resolve_effect_class(capability, arguments)
                if capability is not None
                else EffectClass.READ_ONLY
            )
            concurrency_safe = bool(
                capability is not None
                and execution_is_concurrency_safe(capability, effect_class)
            )
            target_key = self._execution_target_key(
                capability=capability,
                arguments=arguments,
                task=task,
            )
            execution_guard = (
                nullcontext() if concurrency_safe else self._execution_lock
            )
            if not target_key:
                target_guard = nullcontext()
            elif effect_class == EffectClass.READ_ONLY:
                target_guard = self.target_gate.shared(target_key)
            else:
                target_guard = self.target_gate.exclusive(target_key)
            with execution_guard:
                with target_guard:
                    observation = self._execute(
                        run_id=run_id,
                        step=step,
                        task=task,
                        capability_id=capability_id,
                        arguments=arguments,
                    )
                    self._record_observation(observation)
            return observation

    def _read_artifact(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        arguments: Mapping[str, Any],
    ) -> Observation:
        capability = self._capability(task, "artifact.read")
        if capability is None:
            return self._error(
                run_id,
                step,
                "artifact.read",
                ActionErrorCode.CAPABILITY_UNAVAILABLE,
                "artifact reads are not enabled for this task",
            )
        try:
            validate_capability_arguments(capability, arguments)
        except CapabilityArgumentError as exc:
            return self._error(
                run_id,
                step,
                "artifact.read",
                ActionErrorCode.INVALID_ARGUMENT,
                str(exc),
            )
        reference = str(arguments.get("ref") or "").strip()
        with self._state_lock:
            artifact = self._artifacts.get(reference)
        if artifact is None:
            return self._error(
                run_id,
                step,
                "artifact.read",
                ActionErrorCode.INVALID_ARGUMENT,
                "unknown artifact reference",
            )
        try:
            content = self.artifacts.read(artifact)
            offset = max(0, min(int(arguments.get("offset") or 0), len(content)))
            limit = max(1, min(int(arguments.get("limit") or 8000), 64_000))
        except (OSError, TypeError, ValueError) as exc:
            return self._error(
                run_id,
                step,
                "artifact.read",
                ActionErrorCode.TOOL_CRASHED,
                f"artifact read failed: {type(exc).__name__}: {exc}",
            )
        end = min(len(content), offset + limit)
        text = content[offset:end].decode("utf-8", errors="replace").replace("\x00", "")
        return Observation(
            observation_id=f"obs-{run_id}-{step}-artifact-read",
            run_id=run_id,
            step=step,
            kind="artifact_slice",
            status="ok",
            source_capability="artifact.read",
            trust_level="platform",
            target=task.target,
            summary=f"artifact slice {offset}:{end} of {len(content)} bytes",
            payload={
                "ref": reference,
                "offset": offset,
                "next_offset": end if end < len(content) else None,
                "total_size": len(content),
                "truncated": end < len(content),
                "content": _redact(text),
            },
        )

    def _execute(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        capability_id: str,
        arguments: Mapping[str, Any],
    ) -> Observation:
        capability = self._capability(task, capability_id)
        if capability is None:
            return self._error(
                run_id,
                step,
                capability_id,
                ActionErrorCode.CAPABILITY_UNAVAILABLE,
                "capability is not enabled for this task",
            )
        if task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
            isolation_reason = execution_environment_isolation_reason(
                self.environment
            )
            if isolation_reason:
                return self._policy_error(
                    run_id,
                    step,
                    capability_id,
                    isolation_reason,
                    payload={"target_lifecycle": task.target_lifecycle.value},
                )
        try:
            validate_capability_arguments(capability, arguments)
            target = self._target(arguments, capability, task)
        except CapabilityArgumentError as exc:
            return self._error(
                run_id,
                step,
                capability_id,
                ActionErrorCode.INVALID_ARGUMENT,
                str(exc),
            )
        environment_reason = environment_support_reason(
            capability_id,
            self.environment,
        )
        if environment_reason:
            return self._error(
                run_id,
                step,
                capability_id,
                ActionErrorCode.CAPABILITY_UNAVAILABLE,
                environment_reason,
            )
        if not target and (
            not capability.requires_scope or capability.scope_type == "none"
        ):
            target = self._runtime_target(task)
        if capability.metadata.get("raw_execution") is True and (
            self.environment.network_policy
            not in {
                "operator_trusted",
                "container_policy",
                "platform_policy",
                "isolated_container",
            }
        ):
            return self._error(
                run_id,
                step,
                capability_id,
                ActionErrorCode.POLICY_BLOCKED,
                "raw execution requires an explicit execution-environment trust boundary",
            )
        policy = self.policy.evaluate(capability, target)
        if not policy.allowed:
            return self._error(
                run_id,
                step,
                capability_id,
                ActionErrorCode.SCOPE_DENIED,
                policy.reason,
            )
        platform_side_effect_authority = self._platform_side_effect_authority(
            task=task,
            capability=capability,
            target=policy.normalized_target,
        )
        action_hash = hashlib.sha256(
            _canonical(
                {
                    "capability_id": capability_id,
                    "arguments": dict(arguments),
                    "target": policy.normalized_target,
                }
            ).encode("utf-8")
        ).hexdigest()
        effect_class = resolve_effect_class(capability, arguments)
        live_decision = evaluate_live_context(
            task=task,
            capability=capability,
            arguments=arguments,
            target=policy.normalized_target,
            effect_class=effect_class,
            scope_hash=self.policy.scope_hash,
        )
        if not live_decision.allowed:
            return self._policy_error(
                run_id,
                step,
                capability_id,
                live_decision.reason,
                target=policy.normalized_target,
                payload={
                    "effect_class": effect_class.value,
                    "live_policy": live_decision.audit_payload(),
                },
            )
        cleanup_required = bool(
            not platform_side_effect_authority
            and (
                (
                    effect_class != EffectClass.READ_ONLY
                    and capability.metadata.get("requires_cleanup", True) is not False
                )
                or live_decision.force_cleanup
            )
        )
        rollback_for: MutationRecord | None = None
        baseline: Observation | None = None
        if (
            effect_class != EffectClass.READ_ONLY
            and not platform_side_effect_authority
        ):
            pending = self._pending_mutation(
                run_id,
                policy.normalized_target,
            )
            if pending is not None:
                if pending.rollback_observation_id:
                    return self._policy_error(
                        run_id,
                        step,
                        capability_id,
                        (
                            "a successful read-only readback is required before "
                            "another side effect on target "
                            f"{policy.normalized_target}"
                        ),
                        target=policy.normalized_target,
                        payload={
                            "mutation_id": pending.mutation_id,
                            "mutation_state": pending.state,
                            "baseline_observation_id": (
                                pending.baseline_observation_id
                            ),
                            "rollback_observation_id": (
                                pending.rollback_observation_id
                            ),
                            "required_target": policy.normalized_target,
                        },
                    )
                rollback_for = pending
            elif cleanup_required:
                baseline = self._latest_baseline_observation(
                    run_id,
                    policy.normalized_target,
                    step,
                )
                if baseline is None:
                    return Observation(
                        observation_id=f"obs-{run_id}-{step}-baseline-required",
                        run_id=run_id,
                        step=step,
                        kind="baseline_required",
                        status="blocked",
                        error_code=ActionErrorCode.POLICY_BLOCKED,
                        retryable=True,
                        source_capability=capability_id,
                        trust_level="platform",
                        summary=(
                            "A successful read-only baseline observation on the "
                            "same target is required before changing target state. "
                            "Inspect the target first, then retry the side effect."
                        ),
                        target=policy.normalized_target,
                    )
        approval_required = (
            effect_class != EffectClass.READ_ONLY
            or capability.risk in {"high", "critical"}
            or live_decision.requires_approval
        )
        approval: ApprovalDecision | None = None
        approval_scope_hash = self.policy.scope_hash
        if approval_required:
            access_policy = self._access_policy(task)
            policy_approved = bool(
                access_policy.authorization_mode == "open"
                and is_resident_base_capability(capability)
            )
            operator_required = False
            if live_decision.applied:
                policy_approved = live_decision.platform_approved
                operator_required = live_decision.operator_required
                approval_scope_hash = (
                    live_decision.approval_scope_hash
                    or self.policy.scope_hash
                )
            approval = self.approvals.request(
                action_hash=action_hash,
                target=policy.normalized_target,
                risk=capability.risk,
                scope_hash=approval_scope_hash,
                ttl_seconds=live_decision.approval_ttl_seconds,
                policy_approved=policy_approved,
                operator_required=operator_required,
            )
            if approval.status != "approved":
                pending_approval = Observation(
                    observation_id=f"obs-{run_id}-{step}-approval",
                    run_id=run_id,
                    step=step,
                    kind="approval",
                    status="pending" if approval.status == "pending" else "blocked",
                    error_code=ActionErrorCode.POLICY_BLOCKED,
                    source_capability=capability_id,
                    trust_level="platform",
                    summary=approval.reason,
                    target=policy.normalized_target,
                    payload={
                        "approval_id": approval.approval_id,
                        "approval_status": approval.status,
                        "approval_action_hash": action_hash,
                        "approval_target": policy.normalized_target,
                        "approval_risk": capability.risk,
                        "approval_source": approval.source,
                        "approval_scope_hash": approval_scope_hash,
                        "approval_expires_at": (
                            approval.expires_at.isoformat()
                            if approval.expires_at
                            else ""
                        ),
                    },
                )
                if live_decision.applied:
                    pending_approval = pending_approval.model_copy(
                        update={
                            "payload": {
                                **pending_approval.payload,
                                "live_policy": live_decision.audit_payload(),
                            }
                        }
                    )
                return pending_approval.model_copy(
                    update={
                        "payload": {
                            **pending_approval.payload,
                            "effect_class": effect_class.value,
                        }
                    }
                )
        observation = self.registry.execute(
            run_id=run_id,
            step=step,
            task=task,
            environment=self.environment,
            capability_id=capability_id,
            arguments=arguments,
        )
        # Capability handlers may report target state, but lifecycle,
        # approval, cleanup and evidence identities remain platform-owned.
        observation = sanitize_provider_observation(observation)
        observation_target = (
            policy.normalized_target
            or observation.target
            or task.target
            or self._runtime_target(task)
        )
        # Evidence and lifecycle bind to the policy-normalized argument target,
        # never to a target string invented by a provider response.
        observation = observation.model_copy(update={"target": observation_target})
        observation = bind_provider_evidence(
            observation,
            target=observation_target,
        )
        restoration_fingerprint = self._restoration_fingerprint(observation)
        try:
            observation = self._capture_artifact(
                observation,
                target=observation_target,
            )
        except OSError as exc:
            # Artifact publication happens after the capability may already
            # have changed the target. Do not present that platform failure as
            # a retryable provider/transport error or clear side-effect
            # uncertainty.
            raise ToolArtifactPersistenceError(
                f"artifact persistence failed: {type(exc).__name__}",
                side_effect_possible=(
                    effect_class is not EffectClass.READ_ONLY
                ),
            ) from exc
        payload = dict(observation.payload)
        payload["effect_class"] = effect_class.value
        if restoration_fingerprint is not None:
            payload[_RESTORATION_FINGERPRINT_FIELD] = restoration_fingerprint
        if live_decision.applied:
            payload["live_policy"] = live_decision.audit_payload()
        if capability_id == "capability.search" and observation.status == "ok":
            relevant_capabilities = {
                str(capability.get("capability_id") or "")
                for manifest in payload.get("active_pack_manifests") or ()
                if isinstance(manifest, Mapping)
                for capability in manifest.get("capabilities") or ()
                if isinstance(capability, Mapping)
            }
            payload["capability_preflight"] = [
                {
                    "capability_id": item.capability_id,
                    "status": item.status,
                    "reason": item.reason,
                }
                for item in self.preflight(task)
                if (
                    item.capability_id in relevant_capabilities
                    or item.status != "available"
                )
            ][:32]
        observation = observation.model_copy(update={"payload": payload})

        if effect_class != EffectClass.READ_ONLY:
            if platform_side_effect_authority:
                lifecycle_payload: dict[str, Any] = {
                    "side_effect_owner": "platform",
                    "cleanup_authority": platform_side_effect_authority,
                }
                if task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
                    lifecycle_payload.update(
                        {
                            "target_lifecycle": TargetLifecycleMode.EPHEMERAL.value,
                            "target_lifecycle_owner": "platform",
                        }
                    )
                observation = observation.model_copy(
                    update={
                        "side_effect_possible": True,
                        "cleanup_required": False,
                        "payload": {
                            **observation.payload,
                            **lifecycle_payload,
                        },
                    }
                )
            elif rollback_for is not None:
                if observation.status == "ok" and observation.error_code is None:
                    mutation_id = rollback_for.mutation_id
                    updated = rollback_for.model_copy(
                        update={
                            "rollback_observation_id": observation.observation_id,
                        }
                    )
                    with self._state_lock:
                        self._mutations[mutation_id] = updated
                    observation = observation.model_copy(
                        update={
                            "cleanup_required": False,
                            "side_effect_possible": True,
                            "payload": {
                                **observation.payload,
                                "cleanup_for": mutation_id,
                                "mutation_state": "cleanup_pending",
                            },
                        }
                    )
            else:
                mutation_id = "mutation-" + hashlib.sha256(
                    f"{run_id}|{step}|{action_hash}".encode("utf-8")
                ).hexdigest()[:24]
                mutation_state = "cleanup_pending" if cleanup_required else "applied"
                with self._state_lock:
                    self._mutations[mutation_id] = MutationRecord(
                        mutation_id=mutation_id,
                        capability_id=capability_id,
                        target=policy.normalized_target,
                        state=mutation_state,
                        baseline_observation_id=(
                            baseline.observation_id if baseline is not None else ""
                        ),
                        mutation_observation_id=observation.observation_id,
                        summary=observation.summary,
                    )
                observation = observation.model_copy(
                    update={
                        "side_effect_possible": True,
                        "cleanup_required": cleanup_required,
                        "payload": {
                            **observation.payload,
                            "mutation_id": mutation_id,
                            "baseline_observation_id": (
                                baseline.observation_id
                                if baseline is not None
                                else ""
                            ),
                            "mutation_state": mutation_state,
                        },
                    }
                )
        else:
            observation = self._auto_verify_readback(
                run_id=run_id,
                step=step,
                observation=observation,
            )

        if approval is not None:
            payload = dict(observation.payload)
            payload.update(
                {
                    "approval_id": approval.approval_id,
                    "approval_status": approval.status,
                    "approval_action_hash": action_hash,
                    "approval_target": policy.normalized_target,
                    "approval_risk": capability.risk,
                    "approval_source": approval.source,
                    "approval_scope_hash": approval_scope_hash,
                    "approval_expires_at": (
                        approval.expires_at.isoformat()
                        if approval.expires_at
                        else ""
                    ),
                }
            )
            observation = observation.model_copy(update={"payload": payload})
        return observation

    @staticmethod
    def _platform_side_effect_authority(
        *,
        task: TaskSpec,
        capability: CapabilityDescriptor,
        target: str,
    ) -> str:
        """Return the platform boundary that owns a Run-scoped side effect.

        Persistent external network/resource targets keep the per-action
        baseline -> mutation -> rollback -> readback chain. A disposable Run
        target, the platform task workspace, and task-local pseudo targets are
        instead owned by the Run/workspace lifecycle and are proven at terminal
        cleanup or workspace projection boundaries.
        """

        if (
            task.target_lifecycle is TargetLifecycleMode.EPHEMERAL
            and capability.scope_type != "resource"
        ):
            return "platform_run_boundary"
        if capability.scope_type == "workspace":
            return "platform_workspace_boundary"
        if target.startswith(("workspace://", "task://")):
            return "platform_execution_boundary"
        return ""

    def _pending_mutation(
        self,
        run_id: str,
        target: str,
    ) -> MutationRecord | None:
        del run_id
        with self._state_lock:
            mutations = tuple(self._mutations.values())
            observations = dict(self._observations)
        for mutation in reversed(mutations):
            if mutation.state != "cleanup_pending":
                continue
            observation = observations.get(mutation.mutation_observation_id)
            if observation is None or mutation.target != target:
                continue
            return mutation
        return None

    def _latest_baseline_observation(
        self,
        run_id: str,
        target: str,
        step: int,
    ) -> Observation | None:
        del run_id, step
        with self._state_lock:
            observations = tuple(self._observations.values())
        for observation in reversed(observations):
            if observation.target != target:
                continue
            if observation.payload.get("effect_class") != EffectClass.READ_ONLY.value:
                continue
            if observation.error_code is not None:
                continue
            if observation.status != "ok":
                continue
            if observation.source_capability in _NON_STATE_READ_CAPABILITIES:
                continue
            if observation.trust_level == "platform":
                continue
            if not self._has_restoration_fingerprint(observation):
                continue
            return observation
        return None

    def _auto_verify_readback(
        self,
        *,
        run_id: str,
        step: int,
        observation: Observation,
    ) -> Observation:
        del run_id, step
        if observation.error_code is not None or observation.status != "ok":
            return observation
        if observation.trust_level == "platform":
            return observation
        if observation.source_capability in _NON_STATE_READ_CAPABILITIES:
            return observation
        if observation.payload.get("effect_class") != EffectClass.READ_ONLY.value:
            return observation
        candidates: list[tuple[int, MutationRecord, Observation]] = []
        with self._state_lock:
            mutations = tuple(self._mutations.values())
            observations = dict(self._observations)
        for mutation in mutations:
            if (
                mutation.state != "cleanup_pending"
                or not mutation.baseline_observation_id
                or not mutation.rollback_observation_id
                or mutation.target != observation.target
            ):
                continue
            mutation_observation = observations.get(mutation.mutation_observation_id)
            rollback_observation = observations.get(mutation.rollback_observation_id)
            baseline_observation = observations.get(mutation.baseline_observation_id)
            if (
                mutation_observation is None
                or rollback_observation is None
                or baseline_observation is None
            ):
                continue
            if baseline_observation.target != mutation.target:
                continue
            if baseline_observation.error_code is not None:
                continue
            if mutation_observation.target != mutation.target:
                continue
            if rollback_observation.target != mutation.target:
                continue
            if not rollback_observation.side_effect_possible:
                continue
            if rollback_observation.status != "ok":
                continue
            baseline_rank = self._observation_rank_of(baseline_observation.observation_id)
            mutation_rank = self._observation_rank_of(mutation_observation.observation_id)
            rollback_rank = self._observation_rank_of(rollback_observation.observation_id)
            if not (baseline_rank < mutation_rank < rollback_rank):
                continue
            candidates.append((rollback_rank, mutation, baseline_observation))
        if not candidates:
            return observation
        _rollback_step, selected, baseline = max(
            candidates,
            key=lambda item: item[0],
        )
        mutation_id = selected.mutation_id
        mutation_observation = observations.get(selected.mutation_observation_id)
        rollback_observation = observations.get(selected.rollback_observation_id)
        if mutation_observation is None or rollback_observation is None:
            return observation
        proof_error = self._cleanup_proof_error(
            mutation_id=mutation_id,
            mutation_target=selected.target,
            mutation_observation=mutation_observation,
            baseline=baseline,
            rollback=rollback_observation,
            readback=observation,
            check_readback_order=False,
        )
        baseline_fingerprint = self._restoration_fingerprint_from_observation(
            baseline
        )
        if proof_error is not None:
            if baseline_fingerprint is not None:
                # A completed readback proved that the compensating action did
                # not restore the baseline. Re-open the mutation for another
                # attempt while keeping every failed observation in the audit
                # chain.
                with self._state_lock:
                    current = self._mutations.get(mutation_id)
                    if current is not None:
                        self._mutations[mutation_id] = current.model_copy(
                            update={"rollback_observation_id": ""}
                        )
            return observation.model_copy(
                update={
                    "summary": (
                        f"{observation.summary}; cleanup_unverified on "
                        f"{selected.target}: {proof_error}"
                    )[:4000],
                    "payload": {
                        **observation.payload,
                        "cleanup_verified": False,
                        "cleanup_for": mutation_id,
                        "cleanup_state": "cleanup_unverified",
                        "cleanup_reason": proof_error,
                        "baseline_observation_id": baseline.observation_id,
                        "previous_rollback_observation_id": (
                            selected.rollback_observation_id
                        ),
                        "readback_observation_id": observation.observation_id,
                        "mutation_state": "cleanup_pending",
                    }
                }
            )
        updated = selected.model_copy(
            update={
                "state": "cleanup_verified",
                "readback_observation_id": observation.observation_id,
            }
        )
        with self._state_lock:
            self._mutations[mutation_id] = updated
        return observation.model_copy(
            update={
                "payload": {
                    **observation.payload,
                    "cleanup_verified": True,
                    "cleanup_state": "cleanup_verified",
                    "cleanup_for": mutation_id,
                    "baseline_observation_id": baseline.observation_id,
                    "rollback_observation_id": updated.rollback_observation_id,
                    "readback_observation_id": observation.observation_id,
                    "mutation_state": "cleanup_verified",
                }
            }
        )

    def decide_approval(self, approval_id: str, *, approved: bool) -> ApprovalDecision:
        return self.approvals.decide(approval_id, approved=approved)

    def restore_state(
        self,
        events: Sequence[RunEvent],
        observations: Sequence[Observation],
    ) -> None:
        with self._state_lock:
            for observation in observations:
                self._observations[observation.observation_id] = observation
                self._assign_observation_rank_locked(observation)
                for artifact in observation.artifact_refs:
                    self._artifacts[artifact.artifact_id] = artifact
        self._restore_mutations(observations)
        restore_capabilities = getattr(self.registry, "restore_from_observations", None)
        if callable(restore_capabilities):
            restore_capabilities(observations)
        self.restore_approvals(events)

    def cleanup_runtime(self) -> None:
        cleanup = getattr(self.registry, "cleanup_runtime", None)
        if callable(cleanup):
            cleanup()

    def preflight(self, task: TaskSpec):
        preflight = getattr(self.registry, "preflight", None)
        if callable(preflight):
            return tuple(preflight(task, self.environment))
        return ()

    def restore_approvals(self, events: Sequence[RunEvent]) -> None:
        requests: dict[str, RunEvent] = {}
        decisions: dict[str, RunEvent] = {}
        for event in events:
            approval_id = str(event.payload.get("approval_id") or "")
            if not approval_id:
                continue
            if event.event_type == RunEventType.APPROVAL_REQUESTED:
                requests[approval_id] = event
            elif event.event_type == RunEventType.APPROVAL_DECIDED:
                decisions[approval_id] = event
        for approval_id, event in requests.items():
            raw_expiry = str(event.payload.get("expires_at") or "")
            try:
                expires_at = (
                    datetime.fromisoformat(raw_expiry.replace("Z", "+00:00"))
                    if raw_expiry
                    else None
                )
            except ValueError:
                expires_at = None
            self.approvals.restore(
                approval_id,
                "pending",
                action_hash=str(event.payload.get("action_sha256") or ""),
                target=str(event.payload.get("target") or ""),
                risk=str(event.payload.get("risk") or ""),
                scope_hash=str(event.payload.get("scope_hash") or ""),
                expires_at=expires_at,
                source=str(event.payload.get("source") or ""),
            )
        for approval_id, event in decisions.items():
            self.approvals.restore(
                approval_id,
                str(event.payload.get("decision") or "rejected"),
                source=str(event.payload.get("source") or ""),
            )

    def _restore_mutations(self, observations: Sequence[Observation]) -> None:
        with self._state_lock:
            self._restore_mutations_locked(observations)

    def _restore_mutations_locked(self, observations: Sequence[Observation]) -> None:
        for observation in observations:
            payload = observation.payload
            mutation_id = str(payload.get("mutation_id") or "")
            cleanup_for = str(payload.get("cleanup_for") or "")
            cleanup_certificate = bool(
                mutation_id
                and cleanup_for == mutation_id
                and payload.get("cleanup_verified") is True
                and observation.kind == "mutation_cleanup_verified"
            )
            if mutation_id and not cleanup_certificate:
                state_raw = str(payload.get("mutation_state") or "cleanup_pending")
                state = (
                    state_raw
                    if state_raw
                    in {
                        "planned",
                        "applied",
                        "cleanup_pending",
                        "cleanup_verified",
                        "failed",
                    }
                    else "cleanup_pending"
                )
                self._mutations[mutation_id] = MutationRecord(
                    mutation_id=mutation_id,
                    capability_id=observation.source_capability,
                    target=observation.target,
                    state=state,
                    baseline_observation_id=str(
                        payload.get("baseline_observation_id") or ""
                    ),
                    mutation_observation_id=observation.observation_id,
                    rollback_observation_id=str(
                        payload.get("rollback_observation_id") or ""
                    ),
                    readback_observation_id=str(
                        payload.get("readback_observation_id") or ""
                    ),
                    summary=observation.summary,
                )
                continue
            if not cleanup_for:
                continue
            existing = self._mutations.get(cleanup_for)
            if existing is None:
                continue
            if payload.get("cleanup_verified") is True:
                self._mutations[cleanup_for] = existing.model_copy(
                    update={
                        "state": "cleanup_verified",
                        "baseline_observation_id": str(
                            payload.get("baseline_observation_id")
                            or existing.baseline_observation_id
                        ),
                        "rollback_observation_id": str(
                            payload.get("rollback_observation_id")
                            or existing.rollback_observation_id
                        ),
                        "readback_observation_id": str(
                            payload.get("readback_observation_id")
                            or observation.observation_id
                        ),
                    }
                )
            elif observation.side_effect_possible and not observation.cleanup_required:
                self._mutations[cleanup_for] = existing.model_copy(
                    update={
                        "rollback_observation_id": observation.observation_id,
                    }
                )
            elif (
                payload.get("cleanup_state") == "cleanup_unverified"
                and payload.get("readback_observation_id")
            ):
                self._mutations[cleanup_for] = existing.model_copy(
                    update={"rollback_observation_id": ""}
                )

        # A persisted cleanup flag is a claim, not proof. Revalidate every
        # restored cleanup against the complete observation chain and downgrade
        # anything that cannot reproduce the platform lifecycle proof.
        for mutation_id, mutation in tuple(self._mutations.items()):
            if mutation.state != "cleanup_verified":
                continue
            if self._restored_cleanup_proof_error(mutation) is None:
                continue
            baseline = self._observations.get(mutation.baseline_observation_id)
            baseline_valid = self._valid_cleanup_baseline(baseline)
            self._mutations[mutation_id] = mutation.model_copy(
                update={
                    "state": "cleanup_pending",
                    "baseline_observation_id": (
                        baseline.observation_id
                        if baseline_valid and baseline is not None
                        else ""
                    ),
                    "rollback_observation_id": "",
                    "readback_observation_id": "",
                }
            )

    def _restored_cleanup_proof_error(self, mutation: MutationRecord) -> str | None:
        observations = dict(self._observations)
        ids = (
            mutation.baseline_observation_id,
            mutation.mutation_observation_id,
            mutation.rollback_observation_id,
            mutation.readback_observation_id,
        )
        if any(not item for item in ids):
            return "restored cleanup is missing a required observation"
        if len(set(ids)) != len(ids):
            return "restored cleanup observations must be distinct"
        referenced = tuple(observations.get(item) for item in ids)
        if any(item is None for item in referenced):
            return "restored cleanup references an unavailable observation"
        baseline, mutation_observation, rollback, readback = referenced
        assert baseline is not None
        assert mutation_observation is not None
        assert rollback is not None
        assert readback is not None
        return self._cleanup_proof_error(
            mutation_id=mutation.mutation_id,
            mutation_target=mutation.target,
            mutation_observation=mutation_observation,
            baseline=baseline,
            rollback=rollback,
            readback=readback,
        )

    def _valid_cleanup_baseline(self, observation: Observation | None) -> bool:
        return bool(
            observation is not None
            and observation.status == "ok"
            and observation.error_code is None
            and observation.trust_level == "capability"
            and observation.target
            and observation.source_capability not in _NON_STATE_READ_CAPABILITIES
            and not observation.side_effect_possible
            and not observation.cleanup_required
            and observation.payload.get("effect_class") == EffectClass.READ_ONLY.value
            and self._has_restoration_fingerprint(observation)
        )

    def _cleanup_proof_error(
        self,
        *,
        mutation_id: str,
        mutation_target: str,
        mutation_observation: Observation,
        baseline: Observation,
        rollback: Observation,
        readback: Observation,
        check_readback_order: bool = True,
    ) -> str | None:
        ids = (
            baseline.observation_id,
            mutation_observation.observation_id,
            rollback.observation_id,
            readback.observation_id,
        )
        if any(not item for item in ids) or len(set(ids)) != len(ids):
            return "cleanup proof observations must be distinct"
        targets = {
            baseline.target,
            mutation_observation.target,
            rollback.target,
            readback.target,
        }
        if "" in targets or targets != {mutation_target}:
            return "cleanup evidence targets do not match the mutation target"
        if any(
            item.status != "ok" or item.error_code is not None
            for item in (baseline, rollback, readback)
        ):
            return "cleanup proof contains a failed baseline, rollback or readback"
        if any(
            item.trust_level != "capability"
            for item in (baseline, mutation_observation, rollback, readback)
        ):
            return "cleanup evidence must come from capability observations"
        if not self._valid_cleanup_baseline(baseline):
            return "baseline observation lacks comparable restoration state"
        if (
            not mutation_observation.side_effect_possible
            or not mutation_observation.cleanup_required
            or mutation_observation.payload.get("mutation_id") != mutation_id
            or mutation_observation.payload.get("effect_class")
            == EffectClass.READ_ONLY.value
        ):
            return "mutation observation is not bound to a cleanup-required side effect"
        if (
            str(rollback.payload.get("cleanup_for") or "") != mutation_id
            or not rollback.side_effect_possible
            or rollback.cleanup_required
            or rollback.payload.get("effect_class") == EffectClass.READ_ONLY.value
        ):
            return "rollback observation is not bound to this mutation"
        if (
            readback.side_effect_possible
            or readback.cleanup_required
            or readback.payload.get("effect_class") != EffectClass.READ_ONLY.value
            or readback.source_capability in _NON_STATE_READ_CAPABILITIES
        ):
            return "readback observation cannot prove target restoration"
        baseline_rank = self._observation_rank_of(baseline.observation_id)
        mutation_rank = self._observation_rank_of(mutation_observation.observation_id)
        rollback_rank = self._observation_rank_of(rollback.observation_id)
        readback_rank = self._observation_rank_of(readback.observation_id)
        if not (baseline_rank < mutation_rank < rollback_rank):
            return "cleanup evidence is not ordered baseline -> mutation -> rollback"
        if check_readback_order and not (rollback_rank < readback_rank):
            return "cleanup readback is not ordered after rollback"
        baseline_fingerprint = self._restoration_fingerprint_from_observation(baseline)
        readback_fingerprint = self._restoration_fingerprint_from_observation(readback)
        if not self._restoration_fingerprints_match(
            baseline_fingerprint,
            readback_fingerprint,
        ):
            return "readback observation does not establish baseline restoration state"
        return None

    def execute_batch(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        requests: Sequence[tuple[str, Mapping[str, Any]]],
    ) -> tuple[Observation, ...]:
        observations: list[Observation] = []
        for offset, (capability_id, arguments) in enumerate(requests):
            try:
                observation = self.execute(
                    run_id=run_id,
                    step=step + offset,
                    task=task,
                    capability_id=capability_id,
                    arguments=arguments,
                )
            except Exception as exc:  # noqa: BLE001 - batch isolation boundary
                observation = self._error(
                    run_id,
                    step + offset,
                    capability_id,
                    ActionErrorCode.TOOL_CRASHED,
                    f"{type(exc).__name__}: {exc}",
                )
            observations.append(observation)
        return tuple(observations)

    def _complete_mutation_locked(
        self,
        mutation_id: str,
        *,
        baseline_observation_id: str,
        rollback_observation_id: str,
        readback_observation_id: str,
    ) -> MutationRecord:
        if not all(
            (
                baseline_observation_id,
                rollback_observation_id,
                readback_observation_id,
            )
        ):
            raise ValueError("mutation cleanup requires baseline, rollback and readback")
        current = self._mutations.get(mutation_id)
        if current is None:
            raise KeyError(mutation_id)
        updated = current.model_copy(
            update={
                "state": "cleanup_verified",
                "baseline_observation_id": baseline_observation_id,
                "rollback_observation_id": rollback_observation_id,
                "readback_observation_id": readback_observation_id,
            }
        )
        self._mutations[mutation_id] = updated
        return updated

    def pending_mutations(self) -> tuple[MutationRecord, ...]:
        with self._state_lock:
            return tuple(
                sorted(
                    (
                        mutation
                        for mutation in self._mutations.values()
                        if mutation.state == "cleanup_pending"
                    ),
                    key=lambda item: item.mutation_id,
                )
            )

    def supersede_target_mutations(self, targets: Sequence[str]) -> int:
        """Drop cleanup-pending mutations for targets invalidated by a reset."""

        def endpoint_key(value: str) -> tuple[str, int | None]:
            text = str(value or "").strip()
            if not text:
                return ("", None)
            parsed = urlsplit(text if "://" in text else "//" + text)
            try:
                port = parsed.port
            except ValueError:
                port = None
            return ((parsed.hostname or "").casefold(), port)

        retired = {endpoint_key(item) for item in targets if endpoint_key(item)[0]}
        if not retired:
            return 0
        removed = 0
        with self._state_lock:
            for mutation_id, mutation in tuple(self._mutations.items()):
                if mutation.state != "cleanup_pending":
                    continue
                if endpoint_key(mutation.target) in retired:
                    self._mutations.pop(mutation_id, None)
                    removed += 1
        return removed

    def _verify_mutation_cleanup(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        arguments: Mapping[str, Any],
    ) -> Observation:
        capability = self._capability(task, "mutation.verify_cleanup")
        if capability is None:
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.CAPABILITY_UNAVAILABLE,
                "mutation cleanup verification is not enabled",
            )
        required = (
            "mutation_id",
            "baseline_observation_id",
            "rollback_observation_id",
            "readback_observation_id",
        )
        missing = tuple(name for name in required if not str(arguments.get(name) or ""))
        if missing:
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                "missing cleanup evidence: " + ",".join(missing),
            )
        mutation_id = str(arguments["mutation_id"])
        with self._state_lock:
            mutation = self._mutations.get(mutation_id)
            observations = dict(self._observations)
        if mutation is None:
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                f"unknown mutation: {mutation_id}",
            )
        ids = tuple(str(arguments[name]) for name in required[1:])
        if len(set(ids)) != len(ids):
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                "baseline, rollback and readback must be distinct observations",
            )
        referenced = tuple(observations.get(item) for item in ids)
        if any(item is None for item in referenced):
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                "cleanup proof references an unknown observation",
            )
        baseline, rollback, readback = (
            item for item in referenced if item is not None
        )
        mutation_observation = observations.get(mutation.mutation_observation_id)
        if mutation_observation is None:
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                "mutation observation is unavailable",
            )
        proof_error = self._cleanup_proof_error(
            mutation_id=mutation_id,
            mutation_target=mutation.target,
            mutation_observation=mutation_observation,
            baseline=baseline,
            rollback=rollback,
            readback=readback,
        )
        if proof_error is not None:
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                proof_error,
            )
        with self._state_lock:
            self._complete_mutation_locked(
                mutation_id,
                baseline_observation_id=baseline.observation_id,
                rollback_observation_id=rollback.observation_id,
                readback_observation_id=readback.observation_id,
            )
        return Observation(
            observation_id=f"obs-{run_id}-{step}-mutation-cleanup-verified",
            run_id=run_id,
            step=step,
            kind="mutation_cleanup_verified",
            status="ok",
            source_capability="mutation.verify_cleanup",
            trust_level="platform",
            target=mutation.target,
            summary="mutation cleanup verified by ordered platform observations",
            payload={
                "mutation_id": mutation_id,
                "cleanup_for": mutation_id,
                "cleanup_verified": True,
                "cleanup_state": "cleanup_verified",
                "baseline_observation_id": baseline.observation_id,
                "rollback_observation_id": rollback.observation_id,
                "readback_observation_id": readback.observation_id,
                "mutation_state": "cleanup_verified",
            },
        )

    @staticmethod
    def _restoration_fingerprint_from_observation(
        observation: Observation,
    ) -> dict[str, str] | None:
        raw = observation.payload.get(_RESTORATION_FINGERPRINT_FIELD)
        if not isinstance(raw, Mapping):
            return None
        schema = str(raw.get("schema") or "")
        digest = str(raw.get("sha256") or "")
        if not schema or len(digest) != 64:
            return None
        return {"schema": schema, "sha256": digest}

    @classmethod
    def _has_restoration_fingerprint(cls, observation: Observation) -> bool:
        return cls._restoration_fingerprint_from_observation(observation) is not None

    @staticmethod
    def _restoration_fingerprints_match(
        baseline: Mapping[str, str] | None,
        readback: Mapping[str, str] | None,
    ) -> bool:
        return bool(
            baseline
            and readback
            and baseline.get("schema") == readback.get("schema")
            and baseline.get("sha256") == readback.get("sha256")
        )

    @staticmethod
    def _restoration_fingerprint(
        observation: Observation,
    ) -> dict[str, str] | None:
        if observation.status != "ok" or observation.error_code is not None:
            return None
        payload = observation.payload
        explicit_key = next(
            (
                key
                for key in ("restoration_probe", "restoration_state")
                if key in payload and payload.get(key) is not None
            ),
            "",
        )
        if explicit_key:
            schema = str(payload.get("restoration_schema") or explicit_key)
            canonical = _canonical(
                {
                    "schema": schema,
                    "value": _state_value(payload[explicit_key]),
                }
            )
            return {
                "schema": f"{observation.kind}:explicit:{schema}",
                "sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            }
        if payload.get("body_truncated") is True:
            return None
        view: dict[str, Any] = {}
        substantive = False
        if "body" in payload:
            raw_body = payload.get("body")
            if isinstance(raw_body, str):
                body_bytes = raw_body.encode("utf-8")
            elif isinstance(raw_body, (bytes, bytearray, memoryview)):
                body_bytes = bytes(raw_body)
            elif raw_body is None:
                body_bytes = b""
            else:
                body_bytes = _canonical(raw_body).encode("utf-8")
            view["body_sha256"] = hashlib.sha256(body_bytes).hexdigest()
            view["body_bytes"] = len(body_bytes)
            if body_bytes or observation.kind != "http_response":
                substantive = True
        for field in ("stdout", "stderr"):
            if field in payload:
                raw_text = str(payload.get(field) or "")
                if raw_text:
                    substantive = True
                view[f"{field}_sha256"] = hashlib.sha256(
                    raw_text.encode("utf-8")
                ).hexdigest()
        for field in _RESTORATION_STATE_FIELDS:
            if field not in payload:
                continue
            value = payload.get(field)
            if field == "exists":
                substantive = True
            elif value not in (None, "", [], {}):
                substantive = True
            view[field] = _state_value(value)
        for field in ("status", "status_code"):
            if field in payload:
                view[field] = _state_value(payload[field])
        if not substantive:
            return None
        canonical = _canonical({"schema": observation.kind, "state": view})
        return {
            "schema": observation.kind,
            "sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        }

    def _capture_artifact(
        self,
        observation: Observation,
        *,
        target: str,
    ) -> Observation:
        payload = dict(observation.payload)
        body = payload.pop("body", b"")
        body_bytes = (
            b""
            if body is None
            else body.encode("utf-8")
            if isinstance(body, str)
            else bytes(body)
        )
        if body_bytes and b"\x00" not in body_bytes:
            try:
                body_bytes = _redact(body_bytes.decode("utf-8")).encode("utf-8")
            except UnicodeDecodeError:
                pass
        stdout = _redact(str(payload.pop("stdout", "") or ""))
        stderr = _redact(str(payload.pop("stderr", "") or ""))
        payload = dict(_redact_payload(payload))
        combined = body_bytes
        if stdout or stderr:
            combined += (
                f"\n[stdout]\n{stdout}\n[stderr]\n{stderr}".encode("utf-8")
            )
        artifact_payload = {
            key: value
            for key, value in payload.items()
            if key
            not in {
                "capability_provider",
                "capability_version",
                "duration_ms",
                "provider_attempts",
            }
        }
        if artifact_payload:
            combined += b"\n[payload]\n" + json.dumps(
                artifact_payload,
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ).encode("utf-8")
        if not combined:
            return observation
        content = combined[: self.artifact_capture_limit]
        output_text = _redact(
            content.decode("utf-8", errors="replace").replace("\x00", "")
        )
        excerpt_limit = 1_800
        if len(output_text) <= excerpt_limit:
            output_excerpt = output_text
            excerpt_truncated = False
        else:
            head = excerpt_limit * 2 // 3
            tail = excerpt_limit - head
            output_excerpt = (
                output_text[:head]
                + "\n...[output truncated; run a narrower query if more detail is required]...\n"
                + output_text[-tail:]
            )
            excerpt_truncated = True
        artifact: ArtifactRef = self.artifacts.write(
            content,
            media_type="application/octet-stream",
            summary=_redact(observation.summary)[:500],
        )
        with self._state_lock:
            self._artifacts[artifact.artifact_id] = artifact
        evidence_id = (
            "evidence-"
            + hashlib.sha256(
                f"{observation.observation_id}|{artifact.artifact_id}|{target}".encode(
                    "utf-8"
                )
            ).hexdigest()[:24]
        )
        evidence = EvidenceRef(
            evidence_id=evidence_id,
            observation_id=observation.observation_id,
            artifact=artifact,
            target=target,
            kind=observation.kind,
            summary=_redact(observation.summary)[:500],
        )
        payload["artifact_ids"] = [artifact.artifact_id]
        payload["capture_truncated"] = len(combined) > len(content)
        payload["output_excerpt"] = output_excerpt
        payload["output_excerpt_truncated"] = excerpt_truncated
        return observation.model_copy(
            update={
                "artifact_refs": observation.artifact_refs + (artifact,),
                "evidence_refs": observation.evidence_refs + (evidence,),
                "payload": payload,
            }
        )

    def _capability(
        self,
        task: TaskSpec,
        capability_id: str,
    ) -> CapabilityDescriptor | None:
        return next(
            (
                item
                for item in self.registry.capabilities_for_task(
                    task,
                    include_hidden=True,
                )
                if item.capability_id == capability_id
            ),
            None,
        )

    @staticmethod
    def _access_policy(task: TaskSpec) -> CapabilityAccessPolicy:
        return (
            task.agent_profile.tool_policy
            if task.agent_profile is not None
            else CapabilityAccessPolicy()
        )

    def _target(
        self,
        arguments: Mapping[str, Any],
        capability: CapabilityDescriptor,
        task: TaskSpec,
    ) -> str:
        declared_target = resolve_declared_target_argument(capability, arguments)
        if declared_target:
            if (
                capability.requires_scope
                and capability.scope_type == "workspace"
                and self.policy.workspace is not None
            ):
                normalized_target = declared_target.replace("\\", "/")
                if normalized_target.startswith("/workspace/"):
                    normalized_target = normalized_target.split("/workspace/", 1)[1]
                candidate = Path(normalized_target)
                if not candidate.is_absolute():
                    candidate = self.policy.workspace / candidate
                return str(candidate.resolve())
            return declared_target
        if capability.metadata.get("implicit_session"):
            return task.target
        target_free_operations = capability.metadata.get(
            "target_free_operations"
        )
        operation = str(arguments.get("operation") or "")
        if (
            operation
            and isinstance(target_free_operations, (list, tuple, set))
            and operation in {str(item) for item in target_free_operations}
        ):
            return task.target
        if (
            capability.requires_scope
            and capability.scope_type == "workspace"
            and self.policy.workspace is not None
        ):
            return str(self.policy.workspace)
        if capability.requires_scope and capability.scope_type != "none":
            return ""
        return task.target

    def _runtime_target(self, task: TaskSpec) -> str:
        """Return the stable lifecycle target for scope-free capabilities."""

        if self.policy.workspace is not None:
            return f"workspace://{self.policy.workspace}"
        task_id = str(getattr(task, "task_id", "") or "").strip() or "default"
        return f"task://{task_id}"

    @staticmethod
    def _error(
        run_id: str,
        step: int,
        capability_id: str,
        code: ActionErrorCode,
        summary: str,
    ) -> Observation:
        return Observation(
            observation_id=f"obs-{run_id}-{step}-{capability_id}-error",
            run_id=run_id,
            step=step,
            kind="tool_error",
            status=(
                "blocked"
                if code
                in {
                    ActionErrorCode.POLICY_BLOCKED,
                    ActionErrorCode.SCOPE_DENIED,
                    ActionErrorCode.CAPABILITY_UNAVAILABLE,
                }
                else "error"
            ),
            error_code=code,
            retryable=code == ActionErrorCode.TRANSPORT_ERROR,
            source_capability=capability_id,
            trust_level="capability",
            summary=str(summary)[:4000],
        )

    @classmethod
    def _policy_error(
        cls,
        run_id: str,
        step: int,
        capability_id: str,
        summary: str,
        *,
        target: str = "",
        payload: Mapping[str, Any],
    ) -> Observation:
        observation = cls._error(
            run_id,
            step,
            capability_id,
            ActionErrorCode.POLICY_BLOCKED,
            summary,
        )
        return observation.model_copy(
            update={
                "kind": "policy_blocked",
                "trust_level": "platform",
                "target": target,
                "payload": dict(payload),
            }
        )


class ToolRuntimeAdapter:
    """Bind ToolRuntime to the kernel ToolPort contract."""

    def __init__(self, runtime: ToolRuntime) -> None:
        self.runtime = runtime

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        return self.runtime.execute(
            run_id=run_id,
            step=step,
            task=task,
            capability_id=action.tool_id,
            arguments=action.arguments,
        )

    def capabilities_for_task(
        self,
        task: TaskSpec,
    ) -> tuple[CapabilityDescriptor, ...]:
        return model_visible_capabilities(
            self.runtime.registry.capabilities_for_task(task)
        )

    def decide_approval(
        self,
        approval_id: str,
        *,
        approved: bool,
    ) -> ApprovalDecision:
        return self.runtime.decide_approval(approval_id, approved=approved)

    def restore_state(
        self,
        events: Sequence[RunEvent],
        observations: Sequence[Observation],
    ) -> None:
        self.runtime.restore_state(events, observations)

    def restore_approvals(self, events: Sequence[RunEvent]) -> None:
        self.runtime.restore_approvals(events)

    def cleanup_runtime(self) -> None:
        self.runtime.cleanup_runtime()

    def pending_mutations(self) -> tuple[MutationRecord, ...]:
        return self.runtime.pending_mutations()

    def supersede_target_mutations(self, targets: Sequence[str]) -> int:
        return self.runtime.supersede_target_mutations(targets)

    def preflight_for_task(self, task: TaskSpec):
        return self.runtime.preflight(task)
