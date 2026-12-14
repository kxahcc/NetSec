from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from netsec_runtime_v3_contracts import (
    AgentAction,
    ActionErrorCode,
    ArtifactRef,
    CapabilityDescriptor,
    EffectClass,
    EvidenceRef,
    ExecutionEnvironmentSpec,
    MutationRecord,
    Observation,
    RunEvent,
    RunEventType,
    TaskSpec,
)

from .approvals import ApprovalDecision, InMemoryApprovalGate
from .action_contract import model_visible_capabilities
from .artifacts import ArtifactStore
from .capabilities import CapabilityRegistry, resolve_effect_class
from .context import _redact
from .scope import PolicyEngine


def _canonical(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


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

    def execute(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        capability_id: str,
        arguments: Mapping[str, Any],
    ) -> Observation:
        if capability_id == "artifact.read":
            observation = self._read_artifact(
                run_id=run_id,
                step=step,
                task=task,
                arguments=arguments,
            )
        elif capability_id == "mutation.verify_cleanup":
            observation = self._verify_mutation_cleanup(
                run_id=run_id,
                step=step,
                task=task,
                arguments=arguments,
            )
        else:
            observation = self._execute(
                run_id=run_id,
                step=step,
                task=task,
                capability_id=capability_id,
                arguments=arguments,
            )
        self._observations[observation.observation_id] = observation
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
        reference = str(arguments.get("ref") or "").strip()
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
        if capability.metadata.get("raw_execution") is True and (
            self.environment.network_policy
            not in {"operator_trusted", "container_policy", "platform_policy"}
        ):
            return self._error(
                run_id,
                step,
                capability_id,
                ActionErrorCode.POLICY_BLOCKED,
                "raw execution requires an explicit execution-environment trust boundary",
            )
        target = self._target(arguments, capability, task)
        policy = self.policy.evaluate(capability, target)
        if not policy.allowed:
            return self._error(
                run_id,
                step,
                capability_id,
                ActionErrorCode.SCOPE_DENIED,
                policy.reason,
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
        cleanup_for = str(arguments.get("cleanup_for") or "").strip()
        if cleanup_for and effect_class == EffectClass.READ_ONLY:
            return self._error(
                run_id,
                step,
                capability_id,
                ActionErrorCode.INVALID_ARGUMENT,
                "cleanup_for is only valid on a side-effecting compensating action",
            )
        if cleanup_for:
            mutation = self._mutations.get(cleanup_for)
            if mutation is None:
                return self._error(
                    run_id,
                    step,
                    capability_id,
                    ActionErrorCode.INVALID_ARGUMENT,
                    f"unknown cleanup mutation: {cleanup_for}",
                )
            if mutation.state not in {"cleanup_pending", "applied"}:
                return self._error(
                    run_id,
                    step,
                    capability_id,
                    ActionErrorCode.INVALID_ARGUMENT,
                    f"mutation is not awaiting cleanup: {cleanup_for}",
                )
            if mutation.target and mutation.target != policy.normalized_target:
                return self._error(
                    run_id,
                    step,
                    capability_id,
                    ActionErrorCode.SCOPE_DENIED,
                    "cleanup action target does not match the mutation target",
                )
        approval_required = (
            effect_class != EffectClass.READ_ONLY
            or capability.risk in {"high", "critical"}
        )
        approval: ApprovalDecision | None = None
        if approval_required:
            approval = self.approvals.request(
                action_hash=action_hash,
                target=policy.normalized_target,
                risk=capability.risk,
                scope_hash=self.policy.scope_hash,
            )
            if approval.status != "approved":
                return Observation(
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
                        "approval_scope_hash": self.policy.scope_hash,
                        "approval_expires_at": (
                            approval.expires_at.isoformat()
                            if approval.expires_at
                            else ""
                        ),
                    },
                )
        observation = self.registry.execute(
            run_id=run_id,
            step=step,
            task=task,
            environment=self.environment,
            capability_id=capability_id,
            arguments=arguments,
        )
        observation_target = (
            policy.normalized_target
            or observation.target
            or task.target
            or f"capability://{capability_id}"
        )
        if not observation.target:
            observation = observation.model_copy(
                update={"target": observation_target}
            )
        observation = self._capture_artifact(
            observation,
            target=observation_target,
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
                    "approval_scope_hash": self.policy.scope_hash,
                    "approval_expires_at": (
                        approval.expires_at.isoformat()
                        if approval.expires_at
                        else ""
                    ),
                }
            )
            observation = observation.model_copy(update={"payload": payload})
        if effect_class != EffectClass.READ_ONLY and cleanup_for:
            payload = dict(observation.payload)
            payload.update(
                {
                    "effect_class": effect_class.value,
                    "cleanup_for": cleanup_for,
                    "approval_id": (
                        approval.approval_id if approval_required else ""
                    ),
                }
            )
            observation = observation.model_copy(update={"payload": payload})
        elif effect_class != EffectClass.READ_ONLY:
            cleanup_required = bool(
                capability.supports_cleanup
                and capability.metadata.get("requires_cleanup") is True
            )
            mutation_id = "mutation-" + hashlib.sha256(
                f"{run_id}|{step}|{action_hash}".encode("utf-8")
            ).hexdigest()[:24]
            payload = dict(observation.payload)
            payload.update(
                {
                    "effect_class": effect_class.value,
                    "mutation_id": mutation_id,
                    "mutation_state": (
                        "cleanup_pending"
                        if cleanup_required
                        else "applied"
                    ),
                    "approval_id": (
                        approval.approval_id if approval_required else ""
                    ),
                }
            )
            observation = observation.model_copy(
                update={
                    "side_effect_possible": True,
                    "cleanup_required": cleanup_required,
                    "payload": payload,
                }
            )
            self._mutations[mutation_id] = MutationRecord(
                mutation_id=mutation_id,
                capability_id=capability_id,
                target=policy.normalized_target,
                state="cleanup_pending" if cleanup_required else "applied",
                mutation_observation_id=observation.observation_id,
                summary=observation.summary,
            )
        return observation

    def decide_approval(self, approval_id: str, *, approved: bool) -> ApprovalDecision:
        return self.approvals.decide(approval_id, approved=approved)

    def restore_state(
        self,
        events: Sequence[RunEvent],
        observations: Sequence[Observation],
    ) -> None:
        self._observations.update(
            {item.observation_id: item for item in observations}
        )
        self._artifacts.update(
            {
                artifact.artifact_id: artifact
                for item in observations
                for artifact in item.artifact_refs
            }
        )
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
        decisions: dict[str, str] = {}
        for event in events:
            approval_id = str(event.payload.get("approval_id") or "")
            if not approval_id:
                continue
            if event.event_type == RunEventType.APPROVAL_REQUESTED:
                requests[approval_id] = event
            elif event.event_type == RunEventType.APPROVAL_DECIDED:
                decisions[approval_id] = str(
                    event.payload.get("decision") or "rejected"
                )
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
            )
        for approval_id, decision in decisions.items():
            self.approvals.restore(approval_id, decision)

    def _restore_mutations(self, observations: Sequence[Observation]) -> None:
        for observation in observations:
            payload = observation.payload
            mutation_id = str(payload.get("mutation_id") or "")
            if not mutation_id:
                continue
            state_raw = str(payload.get("mutation_state") or "cleanup_pending")
            state = (
                state_raw
                if state_raw
                in {"planned", "applied", "cleanup_pending", "cleanup_verified", "failed"}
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

    def complete_mutation(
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
        mutation = self._mutations.get(mutation_id)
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
        referenced = tuple(self._observations.get(item) for item in ids)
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
        mutation_observation = self._observations.get(
            mutation.mutation_observation_id
        )
        if mutation_observation is None:
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                "mutation observation is unavailable",
            )
        if not (
            baseline.step < mutation_observation.step
            < rollback.step
            <= readback.step
        ):
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                "cleanup evidence is not ordered baseline -> mutation -> rollback -> readback",
            )
        if str(rollback.payload.get("cleanup_for") or "") != mutation_id:
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                "rollback observation is not bound to this mutation",
            )
        targets = {
            baseline.target,
            mutation.target,
            rollback.target,
            readback.target,
        }
        if "" in targets or len(targets) != 1:
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                "cleanup evidence targets do not match the mutation target",
            )
        if any(
            item.status in {"error", "blocked", "unknown"}
            for item in (baseline, mutation_observation, rollback, readback)
        ):
            return self._error(
                run_id,
                step,
                "mutation.verify_cleanup",
                ActionErrorCode.INVALID_ARGUMENT,
                "cleanup evidence contains a failed observation",
            )
        self.complete_mutation(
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
                "baseline_observation_id": baseline.observation_id,
                "rollback_observation_id": rollback.observation_id,
                "readback_observation_id": readback.observation_id,
                "mutation_state": "cleanup_verified",
            },
        )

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
        stdout = str(payload.pop("stdout", "") or "")
        stderr = str(payload.pop("stderr", "") or "")
        combined = body_bytes
        if stdout or stderr:
            combined += (
                f"\n[stdout]\n{stdout}\n[stderr]\n{stderr}".encode("utf-8")
            )
        if payload:
            combined += b"\n[payload]\n" + json.dumps(
                payload,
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
            summary=observation.summary[:500],
        )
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
            summary=observation.summary[:500],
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
    def _target(
        arguments: Mapping[str, Any],
        capability: CapabilityDescriptor,
        task: TaskSpec,
    ) -> str:
        for key in ("target", "url", "uri", "path", "host", "resource"):
            value = arguments.get(key)
            if value:
                return str(value)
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
        if capability.requires_scope and capability.scope_type != "none":
            return ""
        return task.target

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
            summary=summary,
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
        capabilities = model_visible_capabilities(
            self.runtime.registry.capabilities_for_task(task)
        )
        health = {
            item.capability_id: item for item in self.runtime.preflight(task)
        }
        return tuple(
            item
            for item in capabilities
            if health.get(item.capability_id) is None
            or health[item.capability_id].status != "unavailable"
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

    def preflight_for_task(self, task: TaskSpec):
        return self.runtime.preflight(task)
