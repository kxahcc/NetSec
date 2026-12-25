from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Sequence

from netsec_runtime_v3_contracts import (
    PLATFORM_ONLY_MODEL_FIELDS,
    ActionErrorCode,
    ActionKind,
    AgentStep,
    AgentAction,
    ArtifactRef,
    CapabilityDescriptor,
    CapabilityPreflightItem,
    DelegationBudget,
    DelegationRequest,
    DelegationResult,
    EffectClass,
    EvidenceRef,
    EvaluatorFeedback,
    ModelVisibleContext,
    Observation,
    RunCheckpoint,
    RunContextCompaction,
    RunEvent,
    RunEventType,
    RunLease,
    RunStatus,
    TaskSpec,
    TerminationReason,
    ToolInvocation,
    platform_only_fields,
)

from agent.providers.ports import (
    CheckpointPort,
    DelegationPort,
    EvaluatorPort,
    EventStorePort,
    JudgePort,
    MemoryPort,
    ModelPort,
    ToolPort,
    VerifierPort,
)
from agent.harness.memory import (
    NullMemoryPort,
    finalize_run_memory,
    recall_context_memory,
    remember_observation_memory,
)
from agent.harness.context import RuntimeV3ContextBuilder
from agent.harness.harness_context import build_context_metric_sample
from agent.harness.context_compaction import (
    checkpoint_context_fields,
    commit_context_compaction,
    restore_memory_context_compaction_state,
    restore_context_compaction_state,
)
from agent.tools.capabilities import capabilities_after_preflight, resolve_effect_class
from agent.kernel.errors import (
    DeadlineExceededError,
    ModelBudgetExhaustedError,
    ModelProtocolError,
    PolicyBlockedError,
    ProviderUnavailableError,
    RecoveryConflict,
    ScopeDeniedError,
    ToolTimeoutError,
)
from agent.verification.evidence import EvidenceLedger, redact_action, redact_event, redact_observation
from agent.providers.provider import decode_model_action
from agent.verification.reporting import RuntimeReportBuilder
from agent.kernel.termination import RuntimeTerminationEvaluator
from agent.kernel.evidence_projection import (
    claim_evidence_refs as _claim_evidence_refs,
    judge_evidence_payload as _judge_evidence_payload,
)
from agent.kernel.execution_budget import (
    ExecutionBudgetLedger,
    budget_instance_id,
    context_budget_guidance,
    enforce_execution_budget,
    execution_budget_remaining,
    execution_budget_snapshot,
    record_model_context_usage,
    record_budget_model_usage,
)
from agent.kernel.lifecycle_state import effective_mutation_state, mutation_state
from agent.kernel.terminal_lifecycle import (
    TerminalCleanup,
    execute_terminal_cleanup,
)


@dataclass(frozen=True)
class KernelResult:
    run_id: str
    status: RunStatus
    reason: TerminationReason
    step: int
    observations: tuple[Observation, ...]
    answer: str = ""
    steps: tuple[AgentStep, ...] = ()


@dataclass(frozen=True)
class _CloseSnapshot:
    source_revision: int
    source_event_ids: tuple[str, ...]
    source_sha256: str


@dataclass(frozen=True)
class _RunRestore:
    observations: tuple[Observation, ...] = ()
    latest_evaluator: EvaluatorFeedback | None = None
    pending_action: Mapping[str, Any] | None = None
    start_step: int = 0
    terminal: KernelResult | None = None


class _NullCheckpoint:
    def load(self, run_id: str):  # noqa: ANN001
        return None

    def save(self, run_id: str, payload) -> None:  # noqa: ANN001
        return None


class _CancellationOnlyModel:
    """Model placeholder for operator cancellation of a persisted run."""

    def decide(self, context, capabilities):  # noqa: ANN001, ANN201
        del context, capabilities
        raise RuntimeError("cancellation must not invoke the model")


class _CancellationOnlyTools:
    """Tool placeholder for operator cancellation of a persisted run."""

    def capabilities_for_task(self, task):  # noqa: ANN001, ANN201
        del task
        return ()

    def cleanup_runtime(self) -> None:
        return None


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _action_id(run_id: str, step: int, action: AgentAction) -> str:
    digest = hashlib.sha256(
        _canonical_json(
            {
                "run_id": run_id,
                "step": step,
                "action": action.model_dump(mode="json"),
            }
        ).encode("utf-8")
    ).hexdigest()
    return f"action-{digest[:24]}"


def _event_belongs_to_instance(
    event: RunEvent,
    agent_instance_id: str,
) -> bool:
    owner = str(event.payload.get("agent_instance_id") or "")
    if not agent_instance_id:
        return not owner
    return not owner or owner == agent_instance_id


class AgentKernel:
    """Action-observation kernel with evaluator authority and durable event history."""

    def __init__(
        self,
        *,
        model: ModelPort,
        tools: ToolPort,
        capabilities: Sequence[CapabilityDescriptor],
        checkpoint: CheckpointPort | None = None,
        verifier: VerifierPort | None = None,
        evaluator: EvaluatorPort | None = None,
        delegation_port: DelegationPort | None = None,
        judge: JudgePort | None = None,
        evidence_ledger: EvidenceLedger | None = None,
        event_store: EventStorePort | None = None,
        max_steps: int = 96,
        build_identity: str = "",
        model_identity: str = "",
        provider_identity: str = "",
        report_builder: RuntimeReportBuilder | None = None,
        provider_retry_limit: int = 1,
        max_protocol_failures: int = 4,
        termination_evaluator: RuntimeTerminationEvaluator | None = None,
        control_check: Callable[[str, int], str | None] | None = None,
        memory: MemoryPort | None = None,
        context_builder: RuntimeV3ContextBuilder | None = None,
        lease: RunLease | None = None,
        execution_budget: ExecutionBudgetLedger | None = None,
        terminal_cleanup: TerminalCleanup | None = None,
    ) -> None:
        self.model = model
        self.tools = tools
        self.capabilities = tuple(capabilities)
        self.checkpoint = checkpoint or _NullCheckpoint()
        self.verifier = verifier
        self.evaluator = evaluator
        self.delegation_port = delegation_port
        self.judge = judge
        self.evidence_ledger = evidence_ledger
        self.event_store = event_store
        self.context_builder = context_builder or RuntimeV3ContextBuilder()
        self.lease = lease
        self.execution_budget = execution_budget
        self.terminal_cleanup = terminal_cleanup
        self.max_steps = max(1, int(max_steps))
        self.build_identity = build_identity
        self.model_identity = model_identity
        self.provider_identity = provider_identity
        self.report_builder = report_builder or RuntimeReportBuilder()
        self.provider_retry_limit = max(0, int(provider_retry_limit))
        self.max_protocol_failures = max(1, int(max_protocol_failures))
        self.control_check = control_check
        self.memory = memory or NullMemoryPort()
        self.termination_evaluator = (
            termination_evaluator or RuntimeTerminationEvaluator()
        )
        self._tasks: dict[str, TaskSpec] = {}
        self._steps_by_run: dict[str, list[AgentStep]] = {}
        self._transcripts: dict[str, list[dict[str, Any]]] = {}
        self._tool_result_cache: dict[str, dict[str, Observation]] = {}
        self._tool_state_epoch: dict[str, int] = {}
        self._context_compactions: dict[str, RunContextCompaction] = {}
        self._last_prompt_tokens: dict[str, int] = {}
        self._last_context_samples: dict[str, dict[str, Any]] = {}

    def _capabilities_for_task(
        self, task: TaskSpec
    ) -> tuple[CapabilityDescriptor, ...]:
        capability_source = getattr(self.tools, "capabilities_for_task", None)
        if callable(capability_source):
            resolved = tuple(capability_source(task))
        elif task.capability_ids:
            wanted = set(task.capability_ids)
            resolved = tuple(
                item for item in self.capabilities if item.capability_id in wanted
            )
        elif task.capability_packs:
            packs = {item.casefold() for item in task.capability_packs}
            resolved = tuple(
                item
                for item in self.capabilities
                if not item.domains
                or bool({domain.casefold() for domain in item.domains} & packs)
            )
        else:
            resolved = tuple(self.capabilities)
        # Task type and role profile describe how the Agent should reason, not
        # which capabilities exist. Capability availability is owned by the
        # task's packs and the selected ExecutionEnvironment. Filtering here
        # made a web task unable to use a shell tool, or a CTF task unable to
        # inspect a binary, even when both were explicitly authorized.
        return resolved

    def _context(
        self,
        task: TaskSpec,
        run_id: str,
        step: int,
        observations: Sequence[Observation],
        capabilities: Sequence[CapabilityDescriptor],
        latest_evaluator: EvaluatorFeedback | None,
        capability_preflight: Sequence[CapabilityPreflightItem] = (),
        pending_mutation_ids: Sequence[str] = (),
    ) -> ModelVisibleContext:
        memory_records = recall_context_memory(
            self.memory, task=task, run_id=run_id, step=step,
            limit=self.context_builder.memory_record_limit,
        )
        compaction = self._context_compactions.get(run_id)
        context = self.context_builder.build(
            run_id=run_id,
            step=step,
            task=task,
            observations=observations,
            capabilities=capabilities,
            capability_preflight=capability_preflight,
            latest_evaluator_feedback=latest_evaluator,
            pending_mutation_ids=pending_mutation_ids,
            memory_records=memory_records,
            transcript=tuple(self._transcripts.get(run_id, ())),
            context_compaction=compaction,
            remaining_steps=max(0, self.max_steps - step),
            runtime_guidance=context_budget_guidance(
                self.execution_budget, task=task, run_id=run_id,
                max_steps=self.max_steps, step=step,
            ),
        )
        self._last_context_samples[run_id] = build_context_metric_sample(
            run_id=run_id, task=task, context=context,
            raw_memory_records=memory_records,
            context_generation=compaction.generation if compaction else 0,
        ).model_dump(mode="json")
        return context

    def _maybe_compact_context(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        observations: Sequence[Observation],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> None:
        transcript = tuple(self._transcripts.get(run_id, ()))
        if not transcript:
            return
        proposed = commit_context_compaction(
            task=task,
            run_id=run_id,
            step=step,
            transcript=transcript,
            previous=self._context_compactions.get(run_id),
            last_prompt_tokens=self._last_prompt_tokens.get(run_id, 0),
            observations=observations,
            latest_evaluator=latest_evaluator,
            mutation_state=self._effective_mutation_state(observations),
            terminal_candidates=(
                (latest_evaluator.status,) if latest_evaluator is not None else ()
            ),
            make_checkpoint=self._checkpoint,
            append_event=(
                self._append_event if self.event_store is not None else None
            ),
            save_checkpoint=(
                self.checkpoint.save if self.event_store is None else None
            ),
        )
        if proposed is not None:
            self._context_compactions[run_id] = proposed
            self._last_prompt_tokens[run_id] = 0

    def _record_transcript_action(
        self,
        run_id: str,
        *,
        step: int,
        action_id: str,
        action: AgentAction,
    ) -> None:
        rows = self._transcripts.setdefault(run_id, [])
        if any(row.get("_id") == action_id for row in rows):
            return
        rows.append(
            {
                "_id": action_id,
                "entry_type": "action",
                "turn": step,
                "action": redact_action(action),
            }
        )

    def _record_transcript_observation(
        self,
        run_id: str,
        observation: Observation,
    ) -> None:
        rows = self._transcripts.setdefault(run_id, [])
        if any(row.get("_id") == observation.observation_id for row in rows):
            return
        rows.append(
            {
                "_id": observation.observation_id,
                "entry_type": "observation",
                "turn": observation.step,
                "observation": redact_observation(observation),
            }
        )

    @staticmethod
    def _restore_transcript(
        events: Sequence[RunEvent],
        agent_instance_id: str = "",
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for event in events:
            if not _event_belongs_to_instance(event, agent_instance_id):
                continue
            if event.event_type == RunEventType.MODEL_DECISION:
                action = event.payload.get("action")
                if not isinstance(action, Mapping):
                    continue
                rows.append(
                    {
                        "_id": str(event.payload.get("action_id") or event.event_id),
                        "entry_type": "action",
                        "turn": int(event.payload.get("step") or event.sequence - 1),
                        "action": dict(action),
                    }
                )
            elif event.event_type == RunEventType.OBSERVATION_RECORDED:
                observation = event.payload.get("observation")
                if not isinstance(observation, Mapping):
                    continue
                rows.append(
                    {
                        "_id": str(
                            event.payload.get("observation_id") or event.event_id
                        ),
                        "entry_type": "observation",
                        "turn": int(observation.get("step") or event.sequence - 1),
                        "observation": dict(observation),
                    }
                )
        return rows

    def _append_event(
        self,
        run_id: str,
        event_type: RunEventType,
        payload: Mapping[str, Any],
        *,
        actor: str,
        idempotency_key: str,
        checkpoint: RunCheckpoint | None = None,
    ) -> RunEvent | None:
        if self.event_store is None:
            return None
        payload, checkpoint = redact_event(event_type, payload, checkpoint)
        return self.event_store.append_event(
            run_id,
            event_type,
            payload,
            actor=actor,
            correlation_id=run_id,
            idempotency_key=idempotency_key,
            action_id=str(payload.get("action_id") or ""),
            observation_id=str(payload.get("observation_id") or ""),
            evidence_id=str(payload.get("evidence_id") or ""),
            checkpoint=checkpoint,
            lease=self.lease,
        )

    _mutation_state = staticmethod(mutation_state)

    def _effective_mutation_state(
        self,
        observations: Sequence[Observation],
    ) -> dict[str, Any]:
        return effective_mutation_state(self.tools, observations)

    @staticmethod
    def _tool_action_signature(action: AgentAction) -> str:
        visible_arguments = {
            str(key): value
            for key, value in action.arguments.items()
            if str(key).casefold() not in PLATFORM_ONLY_MODEL_FIELDS
        }
        encoded = json.dumps(
            {
                "capability_id": action.tool_id,
                "arguments": visible_arguments,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    @staticmethod
    def _action_effect_class(
        action: AgentAction,
        capabilities: Sequence[CapabilityDescriptor],
    ) -> EffectClass:
        capability = next(
            (item for item in capabilities if item.capability_id == action.tool_id),
            None,
        )
        if capability is None:
            return EffectClass.EXTERNAL_SIDE_EFFECT
        return resolve_effect_class(capability, action.arguments)

    def _tool_cache_key(
        self,
        run_id: str,
        action: AgentAction,
        capabilities: Sequence[CapabilityDescriptor],
    ) -> tuple[str, EffectClass]:
        effect = self._action_effect_class(action, capabilities)
        signature = self._tool_action_signature(action)
        if effect == EffectClass.READ_ONLY:
            epoch = self._tool_state_epoch.get(run_id, 0)
            return f"read:{epoch}:{signature}", effect
        return f"{effect.value}:{signature}", effect

    def _cached_tool_result(
        self,
        run_id: str,
        action: AgentAction,
        capabilities: Sequence[CapabilityDescriptor],
    ) -> Observation | None:
        key, _effect = self._tool_cache_key(run_id, action, capabilities)
        return self._tool_result_cache.get(run_id, {}).get(key)

    def _remember_tool_result(
        self,
        run_id: str,
        action: AgentAction,
        capabilities: Sequence[CapabilityDescriptor],
        observation: Observation,
    ) -> None:
        if observation.status == "pending":
            return
        if observation.retryable and observation.kind != "baseline_required":
            return
        key, effect = self._tool_cache_key(run_id, action, capabilities)
        cache = self._tool_result_cache.setdefault(run_id, {})
        cache[key] = observation
        if effect == EffectClass.READ_ONLY:
            if observation.status == "ok" and observation.error_code is None:
                for cached_key, cached in list(cache.items()):
                    if cached.kind == "baseline_required":
                        cache.pop(cached_key, None)
            if observation.payload.get("cleanup_verified") is True:
                for cached_key in list(cache):
                    if not cached_key.startswith("read:"):
                        cache.pop(cached_key, None)
            return
        epoch = self._tool_state_epoch.get(run_id, 0) + 1
        self._tool_state_epoch[run_id] = epoch
        current_prefix = f"read:{epoch}:"
        for cached_key in list(cache):
            if cached_key.startswith("read:") and not cached_key.startswith(
                current_prefix
            ):
                cache.pop(cached_key, None)

    def _reused_observation(
        self,
        original: Observation,
        *,
        run_id: str,
        step: int,
    ) -> Observation:
        output_excerpt = str(original.payload.get("output_excerpt") or "")
        return original.model_copy(
            update={
                "observation_id": f"obs-{run_id}-{step}-reused",
                "run_id": run_id,
                "step": step,
                "summary": (
                    "Previously obtained result reused without re-execution: "
                    + original.summary[:3500]
                ),
                "artifact_refs": (),
                "budget_consumed": False,
                "retryable": False,
                "side_effect_possible": False,
                "cleanup_required": False,
                "payload": {
                    "output_excerpt": output_excerpt,
                    "cache_reused": True,
                },
            }
        )

    def _restore_tool_result_cache(
        self,
        run_id: str,
        events: Sequence[RunEvent],
        capabilities: Sequence[CapabilityDescriptor],
    ) -> None:
        self._tool_result_cache[run_id] = {}
        self._tool_state_epoch[run_id] = 0
        actions_by_id: dict[str, AgentAction] = {}
        action_steps: dict[str, int] = {}
        accepted_by_step: dict[int, AgentAction] = {}
        for event in events:
            payload = event.payload
            if event.event_type == RunEventType.MODEL_DECISION:
                raw = payload.get("action")
                if isinstance(raw, Mapping):
                    try:
                        action = AgentAction.model_validate(raw)
                    except ValueError:
                        continue
                    action_id = str(payload.get("action_id") or event.action_id)
                    actions_by_id[action_id] = action
                    action_steps[action_id] = int(payload.get("step") or 0)
            elif event.event_type == RunEventType.ACTION_ACCEPTED:
                action_id = str(payload.get("action_id") or event.action_id)
                action = actions_by_id.get(action_id)
                if action is not None and action.kind == ActionKind.TOOL:
                    accepted_by_step[action_steps.get(action_id, 0)] = action
            elif event.event_type == RunEventType.OBSERVATION_RECORDED:
                raw = payload.get("observation")
                if not isinstance(raw, Mapping):
                    continue
                try:
                    observation = Observation.model_validate(raw)
                except ValueError:
                    continue
                action = accepted_by_step.pop(observation.step, None)
                if action is not None:
                    self._remember_tool_result(
                        run_id,
                        action,
                        capabilities,
                        observation,
                    )

    def _reuse_cached_tool_if_available(
        self,
        *,
        run_id: str,
        step: int,
        action: AgentAction,
        action_id: str,
        capabilities: Sequence[CapabilityDescriptor],
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> bool:
        if action.kind != ActionKind.TOOL:
            return False
        effect = self._action_effect_class(action, capabilities)
        if (
            effect != EffectClass.READ_ONLY
            and self._effective_mutation_state(observations).get("pending")
        ):
            return False
        cached = self._cached_tool_result(run_id, action, capabilities)
        if cached is None:
            return False
        reused = self._reused_observation(cached, run_id=run_id, step=step)
        summary = (
            "duplicate tool action suppressed; cached prior observation "
            "reused without re-execution"
        )
        self._append_event(
            run_id,
            RunEventType.ACTION_REJECTED,
            {
                "action_id": action_id,
                "kind": action.kind.value,
                "summary": summary,
            },
            actor="platform",
            idempotency_key=f"action:{action_id}",
        )
        self._record_step(
            run_id=run_id,
            step=step,
            status="rejected",
            action_id=action_id,
            summary=summary,
        )
        observations.append(reused)
        self._record_observation(
            run_id,
            step,
            reused,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )
        return True

    def _record_model_decision(
        self,
        *,
        run_id: str,
        step: int,
        action: AgentAction,
        action_id: str,
    ) -> None:
        model_usage = dict(getattr(self.model, "last_usage", {}) or {})
        self._append_event(
            run_id,
            RunEventType.MODEL_DECISION,
            {
                "step": step,
                "action": action.model_dump(mode="json"),
                "action_id": action_id,
                "usage": model_usage,
                "context_sample": self._last_context_samples.pop(run_id, {}),
                "model_invocation": bool(
                    getattr(self.model, "last_model_invocation", True)
                ),
            },
            actor="model",
            idempotency_key=f"model:{run_id}:{step}",
        )
        self._record_transcript_action(
            run_id,
            step=step,
            action_id=action_id,
            action=action,
        )

    @staticmethod
    def _claim_evidence_refs(observations, *, limit: int = 32):
        return _claim_evidence_refs(observations, limit=limit)

    def _checkpoint(
        self,
        *,
        run_id: str,
        observations: Sequence[Observation],
        next_step: int,
        latest_evaluator: EvaluatorFeedback | None,
        pending_action: Mapping[str, Any] | None = None,
        terminal_candidates: Sequence[str] = (),
        context_compaction: RunContextCompaction | None = None,
    ) -> RunCheckpoint:
        compaction = context_compaction or self._context_compactions.get(run_id)
        return RunCheckpoint(
            run_id=run_id,
            event_sequence=0,
            context_generation=compaction.generation if compaction else 0,
            context_compaction=compaction,
            observation_pointers=tuple(
                dict.fromkeys(item.observation_id for item in observations)
            ),
            evidence_pointers=tuple(
                dict.fromkeys(
                    evidence.evidence_id
                    for item in observations
                    for evidence in item.evidence_refs
                )
            ),
            artifact_pointers=tuple(
                dict.fromkeys(
                    [
                        artifact.artifact_id
                        for item in observations
                        for artifact in item.artifact_refs
                    ]
                    + [
                        evidence.artifact.artifact_id
                        for item in observations
                        for evidence in item.evidence_refs
                        if evidence.artifact is not None
                    ]
                )
            ),
            pending_action=dict(pending_action) if pending_action else None,
            latest_evaluator_feedback=latest_evaluator,
            mutation_state=self._effective_mutation_state(observations),
            terminal_candidates=tuple(terminal_candidates),
            build_identity=self.build_identity,
            model_identity=self.model_identity,
            provider_identity=self.provider_identity,
            state={"next_step": next_step},
        )

    def _record_observation(
        self,
        run_id: str,
        step: int,
        observation: Observation,
        *,
        next_step: int,
        observations: Sequence[Observation],
        latest_evaluator: EvaluatorFeedback | None = None,
    ) -> Observation:
        evidence_refs = list(observation.evidence_refs)
        if self.evidence_ledger is not None:
            existing_evidence = {item.evidence_id for item in evidence_refs}
            for record in self.evidence_ledger.record_observation(observation):
                if record.evidence_id in existing_evidence:
                    continue
                evidence_refs.append(
                    EvidenceRef(
                        evidence_id=record.evidence_id,
                        observation_id=record.observation_id,
                        artifact=record.artifact,
                        target=record.target,
                        kind=record.kind,
                        summary=record.summary,
                    )
                )
        stored_observation = observation.model_copy(
            update={"evidence_refs": tuple(evidence_refs)}
        )
        if isinstance(observations, list):
            for index, item in enumerate(observations):
                if item.observation_id == observation.observation_id:
                    observations[index] = stored_observation
                    break
        if self.event_store is not None:
            bound_evidence_ids = {
                str(event.payload.get("evidence_id") or "")
                for event in self.event_store.events(run_id)
                if event.event_type == RunEventType.EVIDENCE_BOUND
            }
            existing_events = self.event_store.events(run_id)
            existing_approval_ids = {
                str(event.payload.get("approval_id") or "")
                for event in existing_events
                if event.event_type == RunEventType.APPROVAL_REQUESTED
            }
            decided_approval_ids = {
                str(event.payload.get("approval_id") or "")
                for event in existing_events
                if event.event_type == RunEventType.APPROVAL_DECIDED
            }
            if stored_observation.payload.get("approval_id"):
                approval_id = str(stored_observation.payload["approval_id"])
                approval_action_id = next(
                    (
                        str(event.payload.get("action_id") or "")
                        for event in reversed(existing_events)
                        if event.event_type == RunEventType.ACTION_ACCEPTED
                    ),
                    "",
                )
                approval_status = str(
                    stored_observation.payload.get("approval_status", "pending")
                )
                approval_source = str(
                    stored_observation.payload.get("approval_source", "operator")
                )
                if approval_id not in existing_approval_ids:
                    self._append_event(
                        run_id,
                        RunEventType.APPROVAL_REQUESTED,
                        {
                            "approval_id": approval_id,
                            "approval_status": "pending",
                            "action_id": approval_action_id,
                            "action_sha256": stored_observation.payload.get(
                                "approval_action_hash", ""
                            ),
                            "target": stored_observation.payload.get(
                                "approval_target", stored_observation.target
                            ),
                            "risk": stored_observation.payload.get("approval_risk", ""),
                            "source": approval_source,
                            "scope_hash": stored_observation.payload.get(
                                "approval_scope_hash", ""
                            ),
                            "expires_at": stored_observation.payload.get(
                                "approval_expires_at", ""
                            ),
                            "summary": stored_observation.summary,
                        },
                        actor="platform",
                        idempotency_key=f"approval-request:{approval_id}",
                    )
                if (
                    approval_status == "approved"
                    and approval_source == "platform_policy"
                    and approval_id not in decided_approval_ids
                ):
                    self._append_event(
                        run_id,
                        RunEventType.APPROVAL_DECIDED,
                        {
                            "approval_id": approval_id,
                            "decision": "approved",
                            "source": approval_source,
                            "scope_hash": stored_observation.payload.get(
                                "approval_scope_hash", ""
                            ),
                            "expires_at": stored_observation.payload.get(
                                "approval_expires_at", ""
                            ),
                            "summary": "approved by pre-authorized execution policy",
                        },
                        actor="platform",
                        idempotency_key=f"approval-decision:{approval_id}",
                    )
            for artifact in stored_observation.artifact_refs:
                self._append_event(
                    run_id,
                    RunEventType.ARTIFACT_CREATED,
                    {
                        "artifact": artifact.model_dump(mode="json"),
                        "observation_id": observation.observation_id,
                    },
                    actor="platform",
                    idempotency_key=(
                        f"artifact:{observation.observation_id}:{artifact.artifact_id}"
                    ),
                )
            for evidence in stored_observation.evidence_refs:
                if evidence.evidence_id in bound_evidence_ids:
                    continue
                self._append_event(
                    run_id,
                    RunEventType.EVIDENCE_BOUND,
                    {
                        "evidence": evidence.model_dump(mode="json"),
                        "evidence_id": evidence.evidence_id,
                        "observation_id": observation.observation_id,
                    },
                    actor="platform",
                    idempotency_key=f"evidence:{evidence.evidence_id}",
                )
            new_mutation_id = str(observation.payload.get("mutation_id") or "")
            related_mutation_id = str(
                new_mutation_id or observation.payload.get("cleanup_for") or ""
            )
            if new_mutation_id and (
                observation.side_effect_possible or observation.cleanup_required
            ):
                self._append_event(
                    run_id,
                    RunEventType.MUTATION_STARTED,
                    {
                        "mutation_id": new_mutation_id,
                        "observation_id": observation.observation_id,
                        "summary": observation.summary,
                    },
                    actor="platform",
                    idempotency_key=f"mutation-started:{new_mutation_id}",
                )
            readback_id = str(observation.payload.get("readback_observation_id") or "")
            if related_mutation_id and readback_id:
                self._append_event(
                    run_id,
                    RunEventType.MUTATION_READBACK,
                    {
                        "mutation_id": related_mutation_id,
                        "observation_id": observation.observation_id,
                        "readback_observation_id": readback_id,
                    },
                    actor="platform",
                    idempotency_key=(
                        f"mutation-readback:{related_mutation_id}:{readback_id}"
                    ),
                )
            cleanup_proof = (
                str(observation.payload.get("baseline_observation_id") or ""),
                str(observation.payload.get("rollback_observation_id") or ""),
                str(observation.payload.get("readback_observation_id") or ""),
            )
            if (
                related_mutation_id
                and observation.payload.get("cleanup_verified") is True
                and all(cleanup_proof)
            ):
                self._append_event(
                    run_id,
                    RunEventType.MUTATION_CLEANED,
                    {
                        "mutation_id": related_mutation_id,
                        "observation_id": observation.observation_id,
                    },
                    actor="platform",
                    idempotency_key=f"mutation-cleaned:{related_mutation_id}",
                )
        checkpoint = self._checkpoint(
            run_id=run_id,
            observations=observations,
            next_step=next_step,
            latest_evaluator=latest_evaluator,
        )
        self._append_event(
            run_id,
            RunEventType.OBSERVATION_RECORDED,
            {
                "observation": stored_observation.model_dump(mode="json"),
                "observation_id": stored_observation.observation_id,
                "summary": stored_observation.summary,
            },
            actor="platform",
            idempotency_key=f"observation:{observation.observation_id}",
            checkpoint=checkpoint,
        )
        self._record_transcript_observation(run_id, stored_observation)
        if self.event_store is None:
            self.checkpoint.save(
                run_id,
                {
                    "step": next_step,
                    **checkpoint_context_fields(checkpoint),
                    "pending_action": None,
                    "observation_pointers": list(checkpoint.observation_pointers),
                    "evidence_pointers": list(checkpoint.evidence_pointers),
                    "artifact_pointers": list(checkpoint.artifact_pointers),
                    "mutation_state": checkpoint.mutation_state,
                    "latest_evaluator_feedback": (
                        latest_evaluator.model_dump(mode="json")
                        if latest_evaluator
                        else None
                    ),
                    "last_prompt_tokens": self._last_prompt_tokens.get(run_id, 0),
                },
            )
        remember_observation_memory(
            self.memory,
            task=self._tasks.get(run_id),
            run_id=run_id,
            observation=stored_observation,
        )
        return stored_observation

    def _terminal(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        status: RunStatus,
        reason: TerminationReason,
        step: int,
        observations: Sequence[Observation],
        answer: str = "",
        latest_evaluator: EvaluatorFeedback | None = None,
        event_type: RunEventType = RunEventType.RUN_FINISHED,
    ) -> KernelResult:
        if (
            status == RunStatus.SUCCEEDED
            and self._effective_mutation_state(observations).get("pending")
        ):
            status = RunStatus.PARTIAL
            reason = TerminationReason.CLEANUP_UNVERIFIED
        # Task-scoped process/shell/browser sessions can hold an endpoint on a
        # disposable target network. Close those sessions before the platform
        # disposes the target container/network, otherwise Docker cannot remove
        # the network and cleanup proof would falsely remain unverified.
        cleanup_runtime = getattr(self.tools, "cleanup_runtime", None)
        if callable(cleanup_runtime):
            cleanup_runtime()
        cleanup_outcome = execute_terminal_cleanup(
            self.terminal_cleanup,
            task=task,
            run_id=run_id,
            status=status,
            reason=reason,
        )
        status, reason = cleanup_outcome.status, cleanup_outcome.reason
        lifecycle_cleanup = cleanup_outcome.proof
        if lifecycle_cleanup is not None:
            self._append_event(
                run_id,
                RunEventType.TARGET_DISPOSED,
                lifecycle_cleanup,
                actor="platform",
                idempotency_key=f"target-disposed:{run_id}",
            )
        evidence_records = (
            self.evidence_ledger.evidence_records()
            if self.evidence_ledger is not None
            else ()
        )
        findings = (
            self.evidence_ledger.display_findings()
            if self.evidence_ledger is not None
            else ()
        )
        close_snapshot = self._close_snapshot(
            run_id=run_id,
            task=task,
            status=status,
            reason=reason,
            observations=observations,
            evidence_records=evidence_records,
            findings=findings,
            latest_evaluator=latest_evaluator,
        )
        report = self.report_builder.build(
            run_id=run_id,
            task=task,
            status=status,
            reason=reason,
            observations=observations,
            evidence_records=evidence_records,
            findings=findings,
            source_event_ids=close_snapshot.source_event_ids,
            source_revision=close_snapshot.source_revision,
            source_sha256=close_snapshot.source_sha256,
        )
        checkpoint = self._checkpoint(
            run_id=run_id,
            observations=observations,
            next_step=step + 1,
            latest_evaluator=latest_evaluator,
            terminal_candidates=(reason.value,),
        )
        prior_report_count = 0
        if self.event_store is not None:
            prior_report_count = sum(
                event.event_type == RunEventType.REPORT_COMPLETED
                for event in self.event_store.events(run_id)
            )
        report_key = f"{report.report_id}:{prior_report_count}"
        self._append_event(
            run_id,
            RunEventType.REPORT_STARTED,
            {
                "report_id": report.report_id,
                "source_revision": close_snapshot.source_revision,
                "source_sha256": close_snapshot.source_sha256,
            },
            actor="platform",
            idempotency_key=f"report-start:{report_key}",
            checkpoint=checkpoint,
        )
        self._append_event(
            run_id,
            RunEventType.REPORT_COMPLETED,
            {
                "report": report.model_dump(mode="json"),
                "summary": "final report generated",
                "source_revision": close_snapshot.source_revision,
                "source_sha256": close_snapshot.source_sha256,
                "report_sha256": report.content_sha256,
            },
            actor="platform",
            idempotency_key=f"report-complete:{report_key}",
        )
        self._append_event(
            run_id,
            event_type,
            {
                "status": status.value,
                "reason": reason.value,
                "answer": answer,
                "answer_present": bool(answer),
                "report_id": report.report_id,
                "source_event_ids": list(close_snapshot.source_event_ids),
                "source_revision": close_snapshot.source_revision,
                "source_sha256": close_snapshot.source_sha256,
                "report_sha256": report.content_sha256,
                "verifier_decision": dict(
                    getattr(self.verifier, "last_decision", {}) or {}
                ),
                "verifier_usage": dict(getattr(self.verifier, "last_usage", {}) or {}),
                "execution_budget": execution_budget_snapshot(
                    self.execution_budget, task=task, run_id=run_id
                ),
                "target_lifecycle_cleanup": lifecycle_cleanup or {},
                "summary": f"run closed: {status.value}/{reason.value}",
            },
            actor="platform",
            idempotency_key=f"terminal:{run_id}:{step}:{reason.value}",
            checkpoint=checkpoint,
        )
        if self.event_store is None:
            self.checkpoint.save(
                run_id,
                {
                    "step": step + 1,
                    "terminal": {"status": status.value, "reason": reason.value},
                    **checkpoint_context_fields(checkpoint),
                    "mutation_state": checkpoint.mutation_state,
                },
            )
        finalize_run_memory(
            self.memory,
            task=task,
            run_id=run_id,
            status=status,
            reason=reason,
            observations=observations,
        )
        return KernelResult(
            run_id=run_id,
            status=status,
            reason=reason,
            step=step,
            observations=tuple(observations),
            answer=answer,
            steps=tuple(self._steps_by_run.get(run_id, ())),
        )

    def _decide_next_action(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
        consecutive_protocol_failures: int,
        consecutive_provider_failures: int,
    ) -> tuple[
        AgentAction | None,
        tuple[CapabilityDescriptor, ...],
        int,
        int,
        KernelResult | None,
    ]:
        if self.control_check is not None:
            requested_control = self.control_check(run_id, step)
            if requested_control == "cancel":
                return (
                    None,
                    (),
                    consecutive_protocol_failures,
                    consecutive_provider_failures,
                    self._terminal(
                        task=task,
                        run_id=run_id,
                        status=RunStatus.CANCELLED,
                        reason=TerminationReason.CANCELLED,
                        step=step,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                        event_type=RunEventType.RUN_CANCELLED,
                    ),
                )
            if requested_control == "pause":
                return (
                    None,
                    (),
                    consecutive_protocol_failures,
                    consecutive_provider_failures,
                    self._pause(
                        task=task,
                        run_id=run_id,
                        step=step,
                        reason=TerminationReason.AWAITING_USER,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    ),
                )
        budget_outcome = enforce_execution_budget(
            self, task=task, run_id=run_id, step=step,
            observations=observations, latest_evaluator=latest_evaluator,
        )
        if budget_outcome is not None:
            return (
                None,
                (),
                consecutive_protocol_failures,
                consecutive_provider_failures,
                budget_outcome,
            )
        all_capabilities = self._capabilities_for_task(task)
        preflight_source = getattr(self.tools, "preflight_for_task", None)
        capability_preflight = (
            tuple(preflight_source(task)) if callable(preflight_source) else ()
        )
        self._maybe_compact_context(
            task=task,
            run_id=run_id,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )
        context = self._context(
            task,
            run_id,
            step,
            observations,
            all_capabilities,
            latest_evaluator,
            capability_preflight=capability_preflight,
            pending_mutation_ids=tuple(
                self._effective_mutation_state(observations).get("pending", {})
            ),
        )
        capabilities = capabilities_after_preflight(
            all_capabilities,
            capability_preflight,
        )
        planner = getattr(self.model, "plan_invocation", None)
        if self.execution_budget is not None and callable(planner):
            try:
                planned = planner(
                    context,
                    capabilities,
                    remaining_budget=execution_budget_remaining(
                        self.execution_budget,
                        task=task,
                        run_id=run_id,
                    ),
                )
            except ModelBudgetExhaustedError as exc:
                return (
                    None,
                    capabilities,
                    consecutive_protocol_failures,
                    consecutive_provider_failures,
                    self._budget_reserve_terminal(
                        task=task,
                        run_id=run_id,
                        step=step,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                        summary=str(exc),
                    ),
                )
            projected = (
                planned.get("projected_usage")
                if isinstance(planned, Mapping)
                else None
            )
            if isinstance(projected, Mapping) and projected:
                budget_outcome = enforce_execution_budget(
                    self,
                    task=task,
                    run_id=run_id,
                    step=step,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                    projection=projected,
                )
                if budget_outcome is not None:
                    return (
                        None,
                        capabilities,
                        consecutive_protocol_failures,
                        consecutive_provider_failures,
                        budget_outcome,
                    )
        action: AgentAction | None = None
        for attempt in range(self.provider_retry_limit + 1):
            try:
                try:
                    raw_action = self.model.decide(context, capabilities)
                finally:
                    record_model_context_usage(
                        self.execution_budget,
                        self.model,
                        task=task,
                        run_id=run_id,
                        prompt_samples=self._last_prompt_tokens,
                    )
            except ModelBudgetExhaustedError as exc:
                return (
                    None,
                    capabilities,
                    consecutive_protocol_failures,
                    consecutive_provider_failures,
                    self._budget_reserve_terminal(
                        task=task,
                        run_id=run_id,
                        step=step,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                        summary=str(exc),
                    ),
                )
            except DeadlineExceededError as exc:
                observation = Observation(
                    observation_id=f"obs-{run_id}-{step}-deadline",
                    run_id=run_id,
                    step=step,
                    kind="deadline_exceeded",
                    status="error",
                    error_code=ActionErrorCode.TIMEOUT,
                    retryable=False,
                    budget_consumed=False,
                    source_capability="model",
                    trust_level="platform",
                    summary=str(exc) or "operation deadline exceeded",
                )
                observations.append(observation)
                self._record_observation(
                    run_id,
                    step,
                    observation,
                    next_step=step + 1,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                return (
                    None,
                    capabilities,
                    consecutive_protocol_failures,
                    consecutive_provider_failures,
                    self._terminal(
                        task=task,
                        run_id=run_id,
                        status=RunStatus.FAILED,
                        reason=TerminationReason.DEADLINE_EXCEEDED,
                        step=step,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    ),
                )
            except (ModelProtocolError,) as exc:
                consecutive_protocol_failures += 1
                observation = Observation(
                    observation_id=(
                        f"obs-{run_id}-{step}-protocol-{consecutive_protocol_failures}"
                    ),
                    run_id=run_id,
                    step=step,
                    kind="model_protocol_error",
                    status="error",
                    error_code=ActionErrorCode.INVALID_ARGUMENT,
                    retryable=True,
                    budget_consumed=False,
                    source_capability="model",
                    trust_level="model",
                    summary=(
                        f"{exc} Repair: make one native function/tool call, or "
                        "a bounded ordered batch of calls, "
                        "from the currently exposed tools with arguments that "
                        "match each declared schema. Batch calls run in order; "
                        "finish/ask stops any later calls in the batch. Do not "
                        "emit a JSON action envelope, markdown or prose."
                    ),
                )
            except (ProviderUnavailableError, ConnectionError, OSError) as exc:
                consecutive_provider_failures += 1
                observation = Observation(
                    observation_id=(
                        f"obs-{run_id}-{step}-provider-"
                        f"{consecutive_provider_failures}-{attempt}"
                    ),
                    run_id=run_id,
                    step=step,
                    kind="provider_error",
                    status="error",
                    error_code=ActionErrorCode.PROVIDER_ERROR,
                    retryable=True,
                    budget_consumed=False,
                    source_capability="model",
                    trust_level="model",
                    summary=f"{type(exc).__name__}: {exc}",
                )
            except Exception as exc:  # noqa: BLE001
                consecutive_provider_failures += 1
                observation = Observation(
                    observation_id=(
                        f"obs-{run_id}-{step}-provider-"
                        f"{consecutive_provider_failures}-unexpected"
                    ),
                    run_id=run_id,
                    step=step,
                    kind="provider_error",
                    status="error",
                    error_code=ActionErrorCode.PROVIDER_ERROR,
                    retryable=False,
                    budget_consumed=False,
                    source_capability="model",
                    trust_level="model",
                    summary=f"{type(exc).__name__}: {exc}",
                )
            else:
                try:
                    action = decode_model_action(raw_action)
                except ModelProtocolError as exc:
                    consecutive_protocol_failures += 1
                    observation = Observation(
                        observation_id=(
                            f"obs-{run_id}-{step}-protocol-"
                            f"{consecutive_protocol_failures}"
                        ),
                        run_id=run_id,
                        step=step,
                        kind="model_protocol_error",
                        status="error",
                        error_code=ActionErrorCode.INVALID_ARGUMENT,
                        retryable=True,
                        budget_consumed=False,
                        source_capability="model",
                        trust_level="model",
                        summary=(
                            f"{exc} Repair: make one native function/tool call, or "
                            "a bounded ordered batch of calls, "
                            "from the currently exposed tools with arguments that "
                            "match each declared schema. Batch calls run in order; "
                            "finish/ask stops any later calls in the batch. Do not "
                            "emit a JSON action envelope, markdown or prose."
                        ),
                    )
                else:
                    consecutive_provider_failures = 0
                    consecutive_protocol_failures = 0
                    break
            model_usage = dict(getattr(self.model, "last_usage", {}) or {})
            if model_usage:
                observation = observation.model_copy(
                    update={
                        "payload": {
                            **observation.payload,
                            "usage": model_usage,
                        }
                    }
                )
            observations.append(observation)
            self._record_observation(
                run_id,
                step,
                observation,
                next_step=step + 1,
                observations=observations,
            )
            self._record_step(
                run_id=run_id,
                step=step,
                status=(
                    "protocol_error"
                    if observation.error_code == ActionErrorCode.INVALID_ARGUMENT
                    else "provider_error"
                ),
                observation_ids=(observation.observation_id,),
                error_code=observation.error_code,
                summary=observation.summary,
            )
            failures = (
                consecutive_protocol_failures
                if observation.error_code == ActionErrorCode.INVALID_ARGUMENT
                else consecutive_provider_failures
            )
            if failures >= self.max_protocol_failures:
                return (
                    None,
                    capabilities,
                    consecutive_protocol_failures,
                    consecutive_provider_failures,
                    self._terminal(
                        task=task,
                        run_id=run_id,
                        status=RunStatus.FAILED,
                        reason=TerminationReason.MODEL_PROTOCOL_FAILED,
                        step=step,
                        observations=observations,
                    ),
                )
            if (
                observation.error_code == ActionErrorCode.PROVIDER_ERROR
                and observation.retryable
                and attempt < self.provider_retry_limit
            ):
                continue
            break
        if action is None:
            return (
                None,
                capabilities,
                consecutive_protocol_failures,
                consecutive_provider_failures,
                None,
            )
        return (
            action,
            capabilities,
            consecutive_protocol_failures,
            consecutive_provider_failures,
            None,
        )

    def _handle_finish_action(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        action: AgentAction,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> KernelResult | None:
        pending_mutation_ids = tuple(
            self._effective_mutation_state(observations).get("pending", {})
        )
        finish_decision = self.termination_evaluator.evaluate_finish(
            task,
            has_verifier=self.verifier is not None,
            pending_mutation_ids=pending_mutation_ids,
        )
        if finish_decision.requires_evaluator:
            observation = Observation(
                observation_id=f"obs-{run_id}-{step}-evaluator-required",
                run_id=run_id,
                step=step,
                kind="completion_blocked",
                status="blocked",
                source_capability="evaluator",
                trust_level="platform",
                summary=finish_decision.feedback,
            )
            observations.append(observation)
            self._record_observation(
                run_id,
                step,
                observation,
                next_step=step + 1,
                observations=observations,
                latest_evaluator=latest_evaluator,
            )
            return None
        if finish_decision.requires_cleanup:
            self._record_cleanup_required(
                run_id,
                step,
                observations=observations,
                summary=finish_decision.feedback,
                latest_evaluator=latest_evaluator,
            )
            return None
        if finish_decision.status is not None:
            assert finish_decision.reason is not None
            return self._terminal(
                task=task,
                run_id=run_id,
                status=finish_decision.status,
                reason=finish_decision.reason,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
            )
        budget_outcome = enforce_execution_budget(
            self, task=task, run_id=run_id, step=step,
            observations=observations, latest_evaluator=latest_evaluator,
        )
        if budget_outcome is not None:
            return budget_outcome
        try:
            verification = self.verifier.verify(task, action, tuple(observations))
            record_budget_model_usage(
                self.execution_budget, task=task, run_id=run_id,
                usage=dict(getattr(self.verifier, "last_usage", {}) or {}),
            )
        except Exception as exc:  # noqa: BLE001
            record_budget_model_usage(
                self.execution_budget, task=task, run_id=run_id,
                usage=dict(getattr(self.verifier, "last_usage", {}) or {}),
            )
            observation = Observation(
                observation_id=f"obs-{run_id}-{step}-verifier",
                run_id=run_id,
                step=step,
                kind="verification_error",
                status="error",
                error_code=ActionErrorCode.PROVIDER_ERROR,
                source_capability="verifier",
                trust_level="platform",
                summary=f"{type(exc).__name__}: {exc}",
            )
            observations.append(observation)
            self._record_observation(
                run_id,
                step,
                observation,
                next_step=step + 1,
                observations=observations,
                latest_evaluator=latest_evaluator,
            )
            return None
        terminal_decision = self.termination_evaluator.classify_verification(
            verification.status,
            verification.message,
        )
        if terminal_decision.status is not None:
            assert terminal_decision.reason is not None
            return self._terminal(
                task=task,
                run_id=run_id,
                status=terminal_decision.status,
                reason=terminal_decision.reason,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
            )
        if terminal_decision.pause:
            assert terminal_decision.reason is not None
            return self._pause(
                task=task,
                run_id=run_id,
                step=step,
                reason=terminal_decision.reason,
                observations=observations,
                latest_evaluator=latest_evaluator,
            )
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-verification",
            run_id=run_id,
            step=step,
            kind="verification",
            status="error",
            source_capability="verifier",
            trust_level="platform",
            summary=terminal_decision.feedback,
            payload={
                "evidence_refs": list(verification.evidence_refs),
                "usage": dict(getattr(self.verifier, "last_usage", {}) or {}),
                "verifier_decision": dict(
                    getattr(self.verifier, "last_decision", {}) or {}
                ),
            },
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )
        return None

    def _handle_solution_submission(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        action: AgentAction,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> tuple[EvaluatorFeedback | None, KernelResult | None]:
        pending_mutation_ids = tuple(
            self._effective_mutation_state(observations).get("pending", {})
        )
        cleanup_decision = self.termination_evaluator.evaluate_submission(
            pending_mutation_ids=pending_mutation_ids
        )
        if cleanup_decision.requires_cleanup:
            self._record_cleanup_required(
                run_id,
                step,
                observations=observations,
                summary=cleanup_decision.feedback,
                latest_evaluator=latest_evaluator,
            )
            return latest_evaluator, None
        if self.evaluator is None:
            latest_evaluator = EvaluatorFeedback(
                status="unreachable",
                message="no evaluator configured",
            )
        else:
            try:
                latest_evaluator = self.evaluator.submit(
                    task, action, tuple(observations)
                )
            except Exception as exc:  # noqa: BLE001
                latest_evaluator = EvaluatorFeedback(
                    status="unreachable",
                    message=f"{type(exc).__name__}: {exc}",
                )
        self._append_event(
            run_id,
            RunEventType.EVALUATOR_FEEDBACK,
            {
                "feedback": latest_evaluator.model_dump(mode="json"),
                "summary": latest_evaluator.message,
            },
            actor="evaluator",
            idempotency_key=f"evaluator:{run_id}:{step}",
        )
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-evaluator",
            run_id=run_id,
            step=step,
            kind="evaluator",
            status=(
                "ok"
                if latest_evaluator.status == "accepted"
                else "pending"
                if latest_evaluator.status == "pending"
                else "error"
            ),
            error_code=(
                ActionErrorCode.EVALUATOR_REJECTED
                if latest_evaluator.status == "rejected"
                else None
            ),
            source_capability="evaluator",
            trust_level="operator",
            summary=latest_evaluator.message,
            payload={
                "accepted": latest_evaluator.status == "accepted",
                "submission_id": latest_evaluator.submission_id,
                "score": latest_evaluator.score,
            },
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )
        evaluator_decision = self.termination_evaluator.classify_evaluator(
            latest_evaluator.status,
            latest_evaluator.message,
        )
        if evaluator_decision.status is not None:
            assert evaluator_decision.reason is not None
            return latest_evaluator, self._terminal(
                task=task,
                run_id=run_id,
                status=evaluator_decision.status,
                reason=evaluator_decision.reason,
                step=step,
                observations=observations,
                answer=action.solution,
                latest_evaluator=latest_evaluator,
            )
        if evaluator_decision.pause:
            assert evaluator_decision.reason is not None
            return latest_evaluator, self._pause(
                task=task,
                run_id=run_id,
                step=step,
                reason=evaluator_decision.reason,
                observations=observations,
                latest_evaluator=latest_evaluator,
            )
        return latest_evaluator, None

    def _record_cleanup_required(
        self,
        run_id: str,
        step: int,
        *,
        observations: list[Observation],
        summary: str,
        latest_evaluator: EvaluatorFeedback | None,
    ) -> None:
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-cleanup-required",
            run_id=run_id,
            step=step,
            kind="cleanup_required",
            status="blocked",
            cleanup_required=False,
            source_capability="platform",
            trust_level="platform",
            summary=summary,
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )

    def _budget_reserve_terminal(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
        summary: str,
    ) -> KernelResult:
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-budget-reserve",
            run_id=run_id,
            step=step,
            kind="budget_exhausted",
            status="blocked",
            error_code=ActionErrorCode.POLICY_BLOCKED,
            retryable=False,
            source_capability="execution_budget",
            trust_level="platform",
            summary=(
                "execution budget reserve denied the next model call: "
                + str(summary)
            ),
            payload={
                "projected_budget": True,
                "execution_budget": execution_budget_snapshot(
                    self.execution_budget,
                    task=task,
                    run_id=run_id,
                ),
            },
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )
        return self._terminal(
            task=task,
            run_id=run_id,
            status=RunStatus.PARTIAL,
            reason=TerminationReason.BUDGET_EXHAUSTED,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )

    def _record_model_observation_action(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        action: AgentAction,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> KernelResult | None:
        claim_evidence_refs = action.evidence_refs or _claim_evidence_refs(
            observations
        )
        if (
            self.judge is not None
            and self.evidence_ledger is not None
            and claim_evidence_refs
        ):
            budget_outcome = enforce_execution_budget(
                self, task=task, run_id=run_id, step=step,
                observations=observations, latest_evaluator=latest_evaluator,
            )
            if budget_outcome is not None:
                return budget_outcome
            try:
                claim = self.evidence_ledger.submit_claim(
                    run_id=run_id,
                    step=step,
                    summary=action.observation,
                    evidence_refs=claim_evidence_refs,
                )
                self._append_event(
                    run_id,
                    RunEventType.CLAIM_SUBMITTED,
                    {
                        "claim": claim.model_dump(mode="json"),
                        "summary": claim.summary,
                    },
                    actor="model",
                    idempotency_key=f"claim:{claim.claim_id}",
                )
                evidence_payload = _judge_evidence_payload(
                    self.evidence_ledger, claim, observations
                )
                decision = self.judge.judge(claim, evidence_payload)
                record_budget_model_usage(
                    self.execution_budget, task=task, run_id=run_id,
                    usage=dict(getattr(self.judge, "last_usage", {}) or {}),
                )
                verdict = self.evidence_ledger.ingest_judge_decision(
                    claim,
                    decision,
                )
                self._append_event(
                    run_id,
                    RunEventType.VERDICT_RECORDED,
                    {
                        "claim": claim.model_dump(mode="json"),
                        "decision": decision.model_dump(mode="json"),
                        "verdict": verdict.model_dump(mode="json"),
                        "usage": dict(getattr(self.judge, "last_usage", {}) or {}),
                        "summary": decision.reason,
                    },
                    actor="judge",
                    idempotency_key=f"verdict:{verdict.verdict_id}",
                )
                records = tuple(
                    self.evidence_ledger.evidence(item)
                    for item in verdict.evidence_refs
                )
                observation = Observation(
                    observation_id=f"obs-{run_id}-{step}-verdict",
                    run_id=run_id,
                    step=step,
                    kind="verdict",
                    status=(
                        "ok"
                        if verdict.status == "accepted"
                        else "pending"
                        if verdict.status == "pending"
                        else "error"
                    ),
                    source_capability="judge",
                    trust_level="platform",
                    summary=(decision.reason or claim.summary)[:4000],
                    target=records[0].target if records else "",
                    evidence_refs=tuple(
                        EvidenceRef(
                            evidence_id=item.evidence_id,
                            observation_id=item.observation_id,
                            artifact=item.artifact,
                            target=item.target,
                            kind=item.kind,
                            summary=item.summary,
                        )
                        for item in records
                    ),
                    payload={
                        "claim_id": claim.claim_id,
                        "verdict_id": verdict.verdict_id,
                        "verdict_status": verdict.status,
                        "canonical_finding_id": verdict.canonical_finding_id,
                    },
                )
            except Exception as exc:  # noqa: BLE001 - claim feedback is recoverable
                record_budget_model_usage(
                    self.execution_budget, task=task, run_id=run_id,
                    usage=dict(getattr(self.judge, "last_usage", {}) or {}),
                )
                observation = Observation(
                    observation_id=f"obs-{run_id}-{step}-claim-error",
                    run_id=run_id,
                    step=step,
                    kind="claim_error",
                    status="error",
                    error_code=ActionErrorCode.INVALID_ARGUMENT,
                    source_capability="judge",
                    trust_level="platform",
                    summary=f"{type(exc).__name__}: {exc}",
                )
            observations.append(observation)
            stored = self._record_observation(
                run_id,
                step,
                observation,
                next_step=step + 1,
                observations=observations,
                latest_evaluator=latest_evaluator,
            )
            observations[-1] = stored
            return None
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-model",
            run_id=run_id,
            step=step,
            kind="model_observation",
            status="ok",
            source_capability="",
            trust_level="model",
            summary=action.observation[:4000],
            payload={"evidence_ref_ids": list(action.evidence_refs)},
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )
        return None

    def _record_reflection_action(
        self,
        *,
        run_id: str,
        step: int,
        action: AgentAction,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> None:
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-reflection",
            run_id=run_id,
            step=step,
            kind="reflection",
            status="ok",
            source_capability="",
            trust_level="model",
            summary=action.reflection,
            target="",
            payload={"budget_remaining": max(0, self.max_steps - step - 1)},
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )

    def _record_action_policy_block(
        self,
        *,
        run_id: str,
        step: int,
        action: AgentAction,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> None:
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-action-policy",
            run_id=run_id,
            step=step,
            kind="action_policy_blocked",
            status="blocked",
            error_code=ActionErrorCode.POLICY_BLOCKED,
            source_capability="platform",
            trust_level="platform",
            summary=(
                f"action {action.kind.value!r} is not enabled for this task; "
                "choose another action from the model-visible action surface"
            ),
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )

    def _record_delegation_block(
        self,
        *,
        run_id: str,
        step: int,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
        summary: str,
        kind: str = "delegation_policy_blocked",
    ) -> None:
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-{kind.replace('_', '-')}",
            run_id=run_id,
            step=step,
            kind=kind,
            status="blocked",
            error_code=(
                ActionErrorCode.POLICY_BLOCKED
                if kind == "delegation_policy_blocked"
                else ActionErrorCode.CAPABILITY_UNAVAILABLE
            ),
            source_capability="delegation",
            trust_level="platform",
            summary=summary,
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )

    def _handle_delegation_action(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        action: AgentAction,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> None:
        profile = task.agent_profile
        if profile is None or not profile.delegation_policy.enabled:
            self._record_delegation_block(
                run_id=run_id,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
                summary="delegation is not enabled by the agent profile",
            )
            return
        policy = profile.delegation_policy
        if action.role not in policy.allowed_roles:
            self._record_delegation_block(
                run_id=run_id,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
                summary=(
                    f"delegation role {action.role!r} is not allowed by the "
                    "agent profile"
                ),
            )
            return
        if (
            action.preset_id
            and action.preset_id not in policy.allowed_presets
        ):
            self._record_delegation_block(
                run_id=run_id,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
                summary=(
                    f"delegation preset {action.preset_id!r} is not allowed by "
                    "the agent profile"
                ),
            )
            return
        depth = int(task.delegation_depth)
        if depth >= policy.max_depth:
            self._record_delegation_block(
                run_id=run_id,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
                summary=(
                    f"delegation depth {depth} reached profile max_depth "
                    f"{policy.max_depth}"
                ),
            )
            return
        attempts = sum(
            1
            for item in observations
            if item.payload.get("delegation_attempt") is True
        )
        if attempts >= policy.max_delegations:
            self._record_delegation_block(
                run_id=run_id,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
                summary=(
                    f"delegation budget exhausted: {attempts} of "
                    f"{policy.max_delegations} attempts used"
                ),
            )
            return
        if self.delegation_port is None:
            self._record_delegation_block(
                run_id=run_id,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
                summary=(
                    "no delegation provider is available in this execution "
                    "environment; continue with the currently available tools"
                ),
                kind="delegation_unavailable",
            )
            return

        budget = DelegationBudget(
            max_steps=policy.max_steps_per_delegation,
            remaining_parent_steps=max(0, self.max_steps - step - 1),
        )
        request = DelegationRequest(
            role=action.role,
            objective=action.objective,
            context=action.context,
            preset_id=action.preset_id,
            reasoning_effort=action.reasoning_effort,
            max_steps=(
                min(action.max_steps, policy.max_steps_per_delegation)
                if action.max_steps > 0
                else None
            ),
        )
        try:
            raw = self.delegation_port.delegate(
                request=request,
                task=task,
                run_id=run_id,
                step=step,
                depth=depth + 1,
                budget=budget,
                observations=tuple(observations),
                event_store=self.event_store,
                lease=self.lease,
                control_check=self.control_check,
            )
            result = (
                raw
                if isinstance(raw, DelegationResult)
                else DelegationResult.model_validate(raw)
            )
        except Exception as exc:  # noqa: BLE001 - delegation failure is recoverable
            observation = Observation(
                observation_id=f"obs-{run_id}-{step}-delegation-error",
                run_id=run_id,
                step=step,
                kind="delegation_error",
                status="error",
                error_code=ActionErrorCode.PROVIDER_ERROR,
                source_capability="delegation",
                trust_level="platform",
                summary=f"{type(exc).__name__}: {exc}",
                payload={
                    "delegation_attempt": True,
                    "delegation_role": action.role,
                    "delegation_depth": depth + 1,
                    "delegation_preset": action.preset_id,
                },
            )
        else:
            summary = result.summary
            if result.key_findings:
                summary += "\nKey findings:\n" + "\n".join(
                    f"- {item}" for item in result.key_findings
                )
            if result.blocking_reason:
                summary += "\nBlocked: " + result.blocking_reason
            if result.unresolved_gaps:
                summary += "\nUnresolved gaps:\n" + "\n".join(
                    f"- {item}" for item in result.unresolved_gaps
                )
            shared_evidence_refs: list[EvidenceRef] = []
            shared_artifact_refs: list[ArtifactRef] = []
            if self.evidence_ledger is not None:
                for evidence_id in result.evidence_refs:
                    try:
                        record = self.evidence_ledger.evidence(evidence_id)
                    except KeyError:
                        continue
                    shared_evidence_refs.append(
                        EvidenceRef(
                            evidence_id=record.evidence_id,
                            observation_id=record.observation_id,
                            artifact=record.artifact,
                            target=record.target,
                            kind=record.kind,
                            summary=record.summary,
                            observed_at=record.observed_at,
                        )
                    )
                    if record.artifact is not None:
                        shared_artifact_refs.append(record.artifact)
            observation = Observation(
                observation_id=f"obs-{run_id}-{step}-delegation-result",
                run_id=run_id,
                step=step,
                kind="delegation_result",
                status=(
                    "ok"
                    if result.status in {"completed", "partial"}
                    else "blocked"
                    if result.status in {"blocked", "unavailable", "cancelled"}
                    else "error"
                ),
                source_capability="delegation",
                trust_level="platform",
                summary=summary[:4000],
                evidence_refs=tuple(shared_evidence_refs),
                artifact_refs=tuple(
                    {
                        item.artifact_id: item for item in shared_artifact_refs
                    }.values()
                ),
                payload={
                    "delegation_attempt": True,
                    "delegation_status": result.status,
                    "delegation_role": action.role,
                    "delegation_depth": depth + 1,
                    "agent_instance_id": result.agent_instance_id,
                    "parent_agent_instance_id": result.parent_agent_instance_id,
                    "preset_id": result.preset_id or action.preset_id,
                    "effective_profile_hash": result.effective_profile_hash,
                    "evidence_refs": list(result.evidence_refs[:32]),
                    "artifact_refs": list(result.artifact_refs[:32]),
                    "unresolved_gaps": list(result.unresolved_gaps[:16]),
                    "blocking_reason": result.blocking_reason,
                    "parent_budget_remaining_steps": result.parent_budget_remaining_steps,
                    "steps_used": result.steps_used,
                    "prompt_tokens": result.prompt_tokens,
                    "completion_tokens": result.completion_tokens,
                    "model_identity": result.model_identity,
                },
            )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )

    def _execute_tool_action(
        self,
        *,
        run_id: str,
        task: TaskSpec,
        step: int,
        action: AgentAction,
        action_id: str,
        rejected: bool,
        pending: Mapping[str, Any] | None,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
        capabilities: Sequence[CapabilityDescriptor],
    ) -> Observation | None:
        platform_only_arguments = platform_only_fields(action.arguments)
        if platform_only_arguments:
            observation = Observation(
                observation_id=f"obs-{run_id}-{step}-internal-argument",
                run_id=run_id,
                step=step,
                kind="model_protocol_error",
                status="blocked",
                error_code=ActionErrorCode.INVALID_ARGUMENT,
                source_capability=action.tool_id,
                trust_level="platform",
                summary=(
                    "tool arguments contain platform-only fields: "
                    + ",".join(platform_only_arguments)
                ),
            )
            observations.append(observation)
            self._record_observation(
                run_id,
                step,
                observation,
                next_step=step + 1,
                observations=observations,
                latest_evaluator=latest_evaluator,
            )
            return observation
        if rejected:
            observation = Observation(
                observation_id=f"obs-{run_id}-{step}-capability",
                run_id=run_id,
                step=step,
                kind="capability_error",
                status="blocked",
                error_code=ActionErrorCode.CAPABILITY_UNAVAILABLE,
                source_capability=action.tool_id,
                trust_level="capability",
                summary="capability is not enabled for this task",
            )
            observations.append(observation)
            self._record_observation(
                run_id,
                step,
                observation,
                next_step=step + 1,
                observations=observations,
                latest_evaluator=latest_evaluator,
            )
            return observation
        assert pending is not None
        if self.execution_budget is not None:
            self.execution_budget.record_tool_call(
                budget_instance_id(
                    self.execution_budget, task=task, run_id=run_id
                )
            )
        started_invocation = ToolInvocation.model_validate(
            pending["invocation"]
        ).model_copy(update={"status": "running"})
        self._append_event(
            run_id,
            RunEventType.TOOL_STARTED,
            {
                "action_id": action_id,
                "call_id": pending["call_id"],
                "capability_id": action.tool_id,
                "provider": self.provider_identity,
                "invocation": started_invocation.model_dump(mode="json"),
                "summary": "tool invocation started",
            },
            actor="capability",
            idempotency_key=f"tool-start:{action_id}",
            checkpoint=self._checkpoint(
                run_id=run_id,
                observations=observations,
                next_step=step,
                latest_evaluator=latest_evaluator,
                pending_action=pending,
            ),
        )
        try:
            observation = self.tools.execute(run_id, step, action, task)
            tool_event = RunEventType.TOOL_COMPLETED
        except Exception as exc:  # noqa: BLE001
            observation = self._tool_error_observation(
                run_id=run_id,
                step=step,
                capability_id=action.tool_id,
                error=exc,
            )
            tool_event = RunEventType.TOOL_FAILED
        finished_invocation = started_invocation.model_copy(
            update={
                "status": (
                    "completed"
                    if tool_event == RunEventType.TOOL_COMPLETED
                    else "failed"
                ),
                "completed_at": datetime.now(timezone.utc),
                "error_code": observation.error_code,
                "summary": observation.summary,
            }
        )
        self._append_event(
            run_id,
            tool_event,
            {
                "action_id": action_id,
                "call_id": pending["call_id"],
                "capability_id": action.tool_id,
                "observation_id": observation.observation_id,
                "invocation": finished_invocation.model_dump(mode="json"),
                "summary": observation.summary,
            },
            actor="capability",
            idempotency_key=f"tool-finish:{action_id}",
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )
        self._remember_tool_result(
            run_id,
            action,
            capabilities,
            observation,
        )
        return observation

    def _close_snapshot(
        self,
        *,
        run_id: str,
        task: TaskSpec,
        status: RunStatus,
        reason: TerminationReason,
        observations: Sequence[Observation],
        evidence_records: Sequence[Any],
        findings: Sequence[Any],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> _CloseSnapshot:
        events = self.event_store.events(run_id) if self.event_store else ()
        source_revision = events[-1].sequence if events else 0
        source_event_ids = tuple(event.event_id for event in events)
        state = {
            "task": task.model_dump(mode="json"),
            "status": status.value,
            "reason": reason.value,
            "observations": [item.model_dump(mode="json") for item in observations],
            "evidence": [item.model_dump(mode="json") for item in evidence_records],
            "findings": [item.model_dump(mode="json") for item in findings],
            "mutation_state": self._effective_mutation_state(observations),
            "latest_evaluator": (
                latest_evaluator.model_dump(mode="json")
                if latest_evaluator is not None
                else None
            ),
            "source_event_ids": source_event_ids,
        }
        return _CloseSnapshot(
            source_revision=source_revision,
            source_event_ids=source_event_ids,
            source_sha256=hashlib.sha256(
                _canonical_json(state).encode("utf-8")
            ).hexdigest(),
        )

    def _pause(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        reason: TerminationReason,
        observations: Sequence[Observation],
        latest_evaluator: EvaluatorFeedback | None = None,
    ) -> KernelResult:
        checkpoint = self._checkpoint(
            run_id=run_id,
            observations=observations,
            next_step=step + 1,
            latest_evaluator=latest_evaluator,
        )
        self._append_event(
            run_id,
            RunEventType.RUN_PAUSED,
            {"reason": reason.value},
            actor="platform",
            idempotency_key=f"pause:{run_id}:{step}:{reason.value}",
            checkpoint=checkpoint,
        )
        if self.event_store is not None:
            self.event_store.set_run_status(run_id, RunStatus.PAUSED, reason.value)
        else:
            self.checkpoint.save(
                run_id,
                {
                    "step": step + 1,
                    "pending_action": None,
                    **checkpoint_context_fields(checkpoint),
                    "mutation_state": checkpoint.mutation_state,
                    "latest_evaluator_feedback": (
                        latest_evaluator.model_dump(mode="json")
                        if latest_evaluator
                        else None
                    ),
                },
            )
        return KernelResult(
            run_id=run_id,
            status=RunStatus.PAUSED,
            reason=reason,
            step=step,
            observations=tuple(observations),
            steps=tuple(self._steps_by_run.get(run_id, ())),
        )

    def _recover_pending_action(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        pending_action: Mapping[str, Any],
        observations: list[Observation],
        capabilities: Sequence[CapabilityDescriptor],
    ) -> tuple[Observation, EvaluatorFeedback | None, bool]:
        step = int(pending_action.get("step") or 0)
        action_id = str(pending_action.get("action_id") or "")
        call_id = str(pending_action.get("call_id") or action_id)
        kind = str(pending_action.get("kind") or "tool")
        if kind == "evaluator_submission":
            feedback = EvaluatorFeedback(
                status="unknown",
                message=(
                    "evaluator submission outcome is unknown after recovery; "
                    "do not claim success without an official verdict"
                ),
            )
            self._append_event(
                run_id,
                RunEventType.EVALUATOR_FEEDBACK,
                {
                    "feedback": feedback.model_dump(mode="json"),
                    "recovery_kind": "evaluator_submission", "action_id": action_id,
                    "summary": "evaluator outcome unknown after recovery",
                },
                actor="evaluator",
                idempotency_key=f"evaluator-recovery:{action_id}",
            )
            observation = Observation(
                observation_id=f"obs-{run_id}-{step}-evaluator-recovery",
                run_id=run_id,
                step=step,
                kind="evaluator",
                status="unknown",
                source_capability="evaluator",
                trust_level="operator",
                summary=feedback.message,
                payload={"recovery_kind": "evaluator_submission", "action_id": action_id},
            )
            observations.append(observation)
            self._record_observation(
                run_id,
                step,
                observation,
                next_step=step + 1,
                observations=observations,
                latest_evaluator=feedback,
            )
            return observation, feedback, True

        if kind == "delegation":
            observation = Observation(
                observation_id=f"obs-{run_id}-{step}-delegation-recovery",
                run_id=run_id,
                step=step,
                kind="recovery_required",
                status="unknown",
                retryable=False,
                side_effect_possible=True,
                cleanup_required=True,
                source_capability="delegation",
                trust_level="platform",
                summary=(
                    "A delegated sub-agent had an unknown outcome after process "
                    "recovery. Do not replay it blindly; inspect the current target "
                    "state and any returned artifacts before deciding the next action."
                ),
                target=task.target,
                payload={
                    "action_id": action_id, "recovery_kind": "delegation",
                    "delegation_attempt": True,
                    "delegation_role": str(pending_action.get("role") or ""),
                },
            )
            observations.append(observation)
            self._record_observation(
                run_id,
                step,
                observation,
                next_step=step + 1,
                observations=observations,
            )
            return observation, None, False

        capability_id = str(pending_action.get("capability_id") or "")
        capability = next(
            (item for item in capabilities if item.capability_id == capability_id),
            None,
        )
        cleanup_required = (
            capability is None
            or (
                capability.effect_class != EffectClass.READ_ONLY
                and capability.metadata.get("requires_cleanup", True) is not False
            )
        )
        self._append_event(
            run_id,
            RunEventType.TOOL_FAILED,
            {
                "action_id": action_id, "recovery_kind": "tool",
                "call_id": call_id,
                "capability_id": capability_id,
                "observation_id": f"obs-{run_id}-{step}-recovery",
                "summary": "process stopped after tool start; outcome must be read back",
            },
            actor="platform",
            idempotency_key=f"tool-recovery:{action_id}",
        )
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-recovery",
            run_id=run_id,
            step=step,
            kind="recovery_required",
            status="unknown",
            retryable=False,
            side_effect_possible=True,
            cleanup_required=cleanup_required,
            source_capability=capability_id,
            trust_level="platform",
            summary=(
                "A previous tool invocation has an unknown outcome. Do not replay it. "
                "Inspect the target state and clean up any effect before finishing."
            ),
            target=task.target,
            payload={"action_id": action_id, "call_id": call_id, "recovery_kind": "tool"},
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
        )
        return observation, None, False

    def _record_step(
        self,
        *,
        run_id: str,
        step: int,
        status: str,
        action_id: str = "",
        observation_ids: Sequence[str] = (),
        error_code: ActionErrorCode | None = None,
        summary: str = "",
    ) -> AgentStep:
        item = AgentStep(
            run_id=run_id,
            step=step,
            action_id=action_id,
            status=status,
            observation_ids=tuple(observation_ids),
            error_code=error_code,
            summary=summary,
        )
        self._steps_by_run.setdefault(run_id, []).append(item)
        ordinal = len(self._steps_by_run[run_id])
        self._append_event(
            run_id,
            RunEventType.STEP_COMPLETED,
            {
                "agent_step": item.model_dump(mode="json"),
                "action_id": action_id,
                "summary": summary,
            },
            actor="platform",
            idempotency_key=f"step:{run_id}:{step}:{ordinal}",
        )
        return item

    @staticmethod
    def _restore_steps(
        events: Sequence[RunEvent],
        agent_instance_id: str = "",
    ) -> list[AgentStep]:
        restored: list[AgentStep] = []
        for event in events:
            if not _event_belongs_to_instance(event, agent_instance_id):
                continue
            if event.event_type != RunEventType.STEP_COMPLETED:
                continue
            raw = event.payload.get("agent_step")
            if isinstance(raw, Mapping):
                restored.append(AgentStep.model_validate(raw))
        return restored

    def _tool_error_observation(
        self,
        *,
        run_id: str,
        step: int,
        capability_id: str,
        error: Exception,
    ) -> Observation:
        if isinstance(error, (ToolTimeoutError, TimeoutError)):
            code = ActionErrorCode.TIMEOUT
            status = "error"
            retryable = True
            side_effect_possible = True
        elif isinstance(error, PolicyBlockedError):
            code = ActionErrorCode.POLICY_BLOCKED
            status = "blocked"
            retryable = False
            side_effect_possible = False
        elif isinstance(error, ScopeDeniedError):
            code = ActionErrorCode.SCOPE_DENIED
            status = "blocked"
            retryable = False
            side_effect_possible = False
        elif isinstance(error, (ConnectionError, OSError)):
            code = ActionErrorCode.TRANSPORT_ERROR
            status = "error"
            retryable = True
            side_effect_possible = False
        else:
            code = ActionErrorCode.TOOL_CRASHED
            status = "error"
            retryable = False
            side_effect_possible = True
        return Observation(
            observation_id=(
                f"obs-{run_id}-{step}-tool-error-{code.value.replace('_', '-')}"
            ),
            run_id=run_id,
            step=step,
            kind="tool_error",
            status=status,
            error_code=code,
            retryable=retryable,
            side_effect_possible=side_effect_possible,
            source_capability=capability_id,
            trust_level="capability",
            summary=f"{type(error).__name__}: {error}",
        )

    @classmethod
    def cancel_stored(
        cls,
        *,
        event_store: EventStorePort,
        run_id: str,
        reason: str = "operator_request",
        memory: MemoryPort | None = None,
        context_builder: RuntimeV3ContextBuilder | None = None,
        lease: RunLease | None = None,
        terminal_cleanup: TerminalCleanup | None = None,
    ) -> KernelResult:
        """Cancel a persisted run without rebuilding its TaskSpec or providers."""

        kernel = cls(
            model=_CancellationOnlyModel(),
            tools=_CancellationOnlyTools(),
            capabilities=(),
            evidence_ledger=EvidenceLedger(),
            event_store=event_store,
            memory=memory,
            context_builder=context_builder,
            lease=lease,
            terminal_cleanup=terminal_cleanup,
        )
        return kernel.cancel(run_id, reason=reason)

    def cancel(
        self,
        run_id: str,
        *,
        reason: str = "operator_request",
    ) -> KernelResult:
        observations: list[Observation] = []
        pending_action: Mapping[str, Any] | None = None
        step = 0
        if self.event_store is not None:
            events = self.event_store.events(run_id)
            task = self.event_store.task(run_id)
            own_events = tuple(
                event
                for event in events
                if _event_belongs_to_instance(event, task.agent_instance_id)
            )
            self._transcripts[run_id] = self._restore_transcript(
                own_events,
                task.agent_instance_id,
            )
            self._steps_by_run[run_id] = self._restore_steps(
                own_events,
                task.agent_instance_id,
            )
            if self.evidence_ledger is not None:
                self.evidence_ledger.restore_from_events(events)
            latest_state_event: RunEvent | None = None
            for event in own_events:
                if event.event_type == RunEventType.OBSERVATION_RECORDED:
                    raw = event.payload.get("observation")
                    if isinstance(raw, Mapping):
                        observations.append(Observation.model_validate(raw))
                if event.event_type in {
                    RunEventType.RUN_FINISHED,
                    RunEventType.RUN_CANCELLED,
                    RunEventType.RUN_RESUMED,
                }:
                    latest_state_event = event
            if latest_state_event is not None and latest_state_event.event_type in {
                RunEventType.RUN_FINISHED,
                RunEventType.RUN_CANCELLED,
            }:
                status = RunStatus(
                    str(latest_state_event.payload.get("status") or "cancelled")
                )
                terminal_reason = TerminationReason(
                    str(latest_state_event.payload.get("reason") or "cancelled")
                )
                return KernelResult(
                    run_id=run_id,
                    status=status,
                    reason=terminal_reason,
                    step=max((item.step for item in observations), default=0),
                    observations=tuple(observations),
                    answer=str(latest_state_event.payload.get("answer") or ""),
                    steps=tuple(self._restore_steps(own_events, task.agent_instance_id)),
                )
            checkpoint = self.event_store.load_checkpoint(run_id)
            if checkpoint:
                pending_action = checkpoint.pending_action
                if isinstance(checkpoint.state.get("next_step"), int):
                    step = int(checkpoint.state["next_step"])
        else:
            task = self._tasks.get(run_id)
            if task is None:
                raise ValueError(f"unknown in-memory run: {run_id}")
            previous = self.checkpoint.load(run_id) or {}
            step = int(previous.get("step") or 0)
            raw_pending = previous.get("pending_action")
            if isinstance(raw_pending, Mapping):
                pending_action = raw_pending
            if isinstance(previous.get("terminal"), Mapping):
                terminal = previous["terminal"]
                return KernelResult(
                    run_id=run_id,
                    status=RunStatus(str(terminal.get("status") or "cancelled")),
                    reason=TerminationReason(
                        str(terminal.get("reason") or "cancelled")
                    ),
                    step=max(step - 1, 0),
                    observations=(),
                )
        if pending_action:
            self._recover_pending_action(
                task=task,
                run_id=run_id,
                pending_action=pending_action,
                observations=observations,
                capabilities=self._capabilities_for_task(task),
            )
            step = max(step, int(pending_action.get("step") or 0) + 1)
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-cancelled",
            run_id=run_id,
            step=step,
            kind="operator_control",
            status="unknown",
            source_capability="platform",
            trust_level="operator",
            summary=f"run cancelled by operator: {reason}",
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
        )
        self._record_step(
            run_id=run_id,
            step=step,
            status="terminal",
            observation_ids=(observation.observation_id,),
            summary="run cancelled by operator",
        )
        return self._terminal(
            task=task,
            run_id=run_id,
            status=RunStatus.CANCELLED,
            reason=TerminationReason.CANCELLED,
            step=step,
            observations=observations,
            event_type=RunEventType.RUN_CANCELLED,
        )

    def decide_approval(
        self,
        run_id: str,
        approval_id: str,
        *,
        approved: bool,
    ):  # noqa: ANN201
        if self.event_store is not None:
            existing = self.event_store.events(run_id)
            restore_approvals = getattr(self.tools, "restore_approvals", None)
            if callable(restore_approvals):
                restore_approvals(existing)
        decide = getattr(self.tools, "decide_approval", None)
        if not callable(decide):
            raise RuntimeError("tool runtime does not support approvals")
        decision = decide(approval_id, approved=approved)
        self._append_event(
            run_id,
            RunEventType.APPROVAL_DECIDED,
            {
                "approval_id": approval_id,
                "decision": decision.status,
                "source": decision.source,
                "scope_hash": decision.scope_hash,
                "expires_at": (
                    decision.expires_at.isoformat()
                    if decision.expires_at is not None
                    else ""
                ),
                "summary": f"operator {decision.status} approval",
            },
            actor="operator",
            idempotency_key=f"approval-decision:{approval_id}",
        )
        return decision

    def _restore_event_run(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        capabilities: Sequence[CapabilityDescriptor],
    ) -> _RunRestore:
        if self.event_store is None:
            return _RunRestore()
        self.event_store.create_run(run_id, task)
        existing = tuple(self.event_store.events(run_id))
        own_events = tuple(
            event
            for event in existing
            if _event_belongs_to_instance(event, task.agent_instance_id)
        )
        self._transcripts[run_id] = self._restore_transcript(
            own_events,
            task.agent_instance_id,
        )
        self._steps_by_run[run_id] = self._restore_steps(
            own_events,
            task.agent_instance_id,
        )
        if self.evidence_ledger is not None:
            self.evidence_ledger.restore_from_events(existing)
        observations: list[Observation] = []
        all_observations: list[Observation] = []
        latest_evaluator: EvaluatorFeedback | None = None
        for event in existing:
            if event.event_type == RunEventType.OBSERVATION_RECORDED:
                raw = event.payload.get("observation")
                if isinstance(raw, Mapping):
                    restored_observation = Observation.model_validate(raw)
                    all_observations.append(restored_observation)
                    if _event_belongs_to_instance(event, task.agent_instance_id):
                        observations.append(restored_observation)
            elif event.event_type == RunEventType.EVALUATOR_FEEDBACK:
                if not _event_belongs_to_instance(event, task.agent_instance_id):
                    continue
                raw = event.payload.get("feedback")
                if isinstance(raw, Mapping):
                    latest_evaluator = EvaluatorFeedback.model_validate(raw)
        self._restore_tool_result_cache(run_id, own_events, capabilities)
        latest_state_event = next(
            (
                event
                for event in reversed(own_events)
                if event.event_type
                in {
                    RunEventType.RUN_FINISHED,
                    RunEventType.RUN_CANCELLED,
                    RunEventType.RUN_RESUMED,
                }
            ),
            None,
        )
        if latest_state_event is not None and latest_state_event.event_type in {
            RunEventType.RUN_FINISHED,
            RunEventType.RUN_CANCELLED,
        }:
            default_status = (
                RunStatus.CANCELLED
                if latest_state_event.event_type == RunEventType.RUN_CANCELLED
                else RunStatus.FAILED
            )
            status = RunStatus(
                str(latest_state_event.payload.get("status") or default_status)
            )
            reason = TerminationReason(
                str(
                    latest_state_event.payload.get("reason")
                    or (
                        TerminationReason.CANCELLED.value
                        if status == RunStatus.CANCELLED
                        else TerminationReason.MODEL_FINISHED.value
                    )
                )
            )
            finalize_run_memory(
                self.memory,
                task=task,
                run_id=run_id,
                status=status,
                reason=reason,
                observations=observations,
            )
            return _RunRestore(
                observations=tuple(observations),
                latest_evaluator=latest_evaluator,
                terminal=KernelResult(
                    run_id=run_id,
                    status=status,
                    reason=reason,
                    step=max((item.step for item in observations), default=0),
                    observations=tuple(observations),
                    answer=str(latest_state_event.payload.get("answer") or ""),
                    steps=tuple(self._steps_by_run.get(run_id, ())),
                ),
            )

        checkpoint = self.event_store.load_checkpoint(run_id)
        restored_compaction, restored_prompt_tokens = (
            restore_context_compaction_state(
                events=own_events,
                checkpoint=checkpoint,
                run_id=run_id,
                transcript_entry_count=len(self._transcripts.get(run_id, ())),
                agent_instance_id=task.agent_instance_id,
            )
        )
        if restored_compaction is not None:
            self._context_compactions[run_id] = restored_compaction
        self._last_prompt_tokens[run_id] = restored_prompt_tokens
        restore_tools = getattr(self.tools, "restore_state", None)
        if callable(restore_tools):
            restore_tools(existing, tuple(all_observations))
        start_step = 0
        pending_action: Mapping[str, Any] | None = None
        if checkpoint:
            available_observations = {item.observation_id for item in observations}
            missing_observations = set(checkpoint.observation_pointers) - available_observations
            available_evidence = {
                evidence.evidence_id
                for item in observations
                for evidence in item.evidence_refs
            }
            missing_evidence = set(checkpoint.evidence_pointers) - available_evidence
            available_artifacts = {
                artifact.artifact_id
                for item in observations
                for artifact in item.artifact_refs
            }
            available_artifacts.update(
                evidence.artifact.artifact_id
                for item in observations
                for evidence in item.evidence_refs
                if evidence.artifact is not None
            )
            missing_artifacts = set(checkpoint.artifact_pointers) - available_artifacts
            if missing_observations or missing_evidence or missing_artifacts:
                missing = sorted(
                    missing_observations | missing_evidence | missing_artifacts
                )
                raise RecoveryConflict(
                    "checkpoint references missing recovery objects: "
                    + ",".join(missing)
                )
            if isinstance(checkpoint.state.get("next_step"), int):
                start_step = int(checkpoint.state["next_step"])
            latest_evaluator = checkpoint.latest_evaluator_feedback or latest_evaluator
            pending_action = checkpoint.pending_action
        elif observations:
            start_step = max(item.step for item in observations) + 1

        started = any(
            event.event_type == RunEventType.RUN_STARTED for event in own_events
        )
        if not started:
            self._append_event(
                run_id,
                RunEventType.RUN_STARTED,
                {"task_id": task.task_id},
                actor="platform",
                idempotency_key="run-started",
            )
        elif existing[-1].event_type != RunEventType.RUN_RESUMED:
            resume_sequence = existing[-1].sequence if existing else 0
            self._append_event(
                run_id,
                RunEventType.RUN_RESUMED,
                {"event_cursor": resume_sequence},
                actor="operator",
                idempotency_key=f"run-resumed:{resume_sequence}",
            )
        self.event_store.set_run_status(run_id, RunStatus.RUNNING)
        return _RunRestore(
            observations=tuple(observations),
            latest_evaluator=latest_evaluator,
            pending_action=pending_action,
            start_step=start_step,
        )

    def _restore_in_memory_run(self, run_id: str) -> _RunRestore:
        previous = self.checkpoint.load(run_id) or {}
        start_step = int(previous.get("step") or 0)
        compaction, prompt_tokens = restore_memory_context_compaction_state(
            previous,
            run_id=run_id,
            transcript_entry_count=len(self._transcripts.get(run_id, ())),
        )
        if compaction is not None:
            self._context_compactions[run_id] = compaction
        self._last_prompt_tokens[run_id] = prompt_tokens
        latest_evaluator: EvaluatorFeedback | None = None
        raw_evaluator = previous.get("latest_evaluator_feedback")
        if isinstance(raw_evaluator, Mapping):
            latest_evaluator = EvaluatorFeedback.model_validate(raw_evaluator)
        pending_action: Mapping[str, Any] | None = None
        raw_pending = previous.get("pending_action")
        if isinstance(raw_pending, Mapping):
            pending_action = raw_pending
        terminal: KernelResult | None = None
        if isinstance(previous.get("terminal"), Mapping):
            raw_terminal = previous["terminal"]
            terminal = KernelResult(
                run_id=run_id,
                status=RunStatus(str(raw_terminal.get("status") or "failed")),
                reason=TerminationReason(
                    str(raw_terminal.get("reason") or "model_finished")
                ),
                step=max(start_step - 1, 0),
                observations=(),
            )
        return _RunRestore(
            latest_evaluator=latest_evaluator,
            pending_action=pending_action,
            start_step=start_step,
            terminal=terminal,
        )

    def run(self, task: TaskSpec, *, run_id: str) -> KernelResult:  # noqa: PLR0912
        capabilities = self._capabilities_for_task(task)
        self._tasks[run_id] = task
        restore = (
            self._restore_event_run(
                task=task,
                run_id=run_id,
                capabilities=capabilities,
            )
            if self.event_store is not None
            else self._restore_in_memory_run(run_id)
        )
        observations = list(restore.observations)
        latest_evaluator = restore.latest_evaluator
        pending_action = restore.pending_action
        start_step = restore.start_step
        if restore.terminal is not None:
            return restore.terminal

        if pending_action:
            _, latest_evaluator, pause_after_recovery = self._recover_pending_action(
                task=task,
                run_id=run_id,
                pending_action=pending_action,
                observations=observations,
                capabilities=capabilities,
            )
            start_step = max(start_step, int(pending_action.get("step") or 0) + 1)
            if pause_after_recovery:
                return self._pause(
                    task=task,
                    run_id=run_id,
                    step=start_step - 1,
                    reason=TerminationReason.EVALUATOR_PENDING,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )

        consecutive_protocol_failures = 0
        consecutive_provider_failures = 0
        for step in range(start_step, self.max_steps):
            (
                action,
                capabilities,
                consecutive_protocol_failures,
                consecutive_provider_failures,
                decision_outcome,
            ) = self._decide_next_action(
                task=task,
                run_id=run_id,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
                consecutive_protocol_failures=consecutive_protocol_failures,
                consecutive_provider_failures=consecutive_provider_failures,
            )
            if decision_outcome is not None:
                return decision_outcome
            if action is None:
                continue

            if action.kind not in task.allowed_actions:
                observation = Observation(
                    observation_id=f"obs-{run_id}-{step}-action-not-allowed",
                    run_id=run_id,
                    step=step,
                    kind="model_protocol_error",
                    status="error",
                    error_code=ActionErrorCode.INVALID_ARGUMENT,
                    retryable=True,
                    budget_consumed=False,
                    source_capability="model",
                    trust_level="model",
                    summary=(
                        f"action kind is not allowed for task: {action.kind.value}"
                    ),
                )
                observations.append(observation)
                self._record_observation(
                    run_id,
                    step,
                    observation,
                    next_step=step + 1,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                self._record_step(
                    run_id=run_id,
                    step=step,
                    status="protocol_error",
                    observation_ids=(observation.observation_id,),
                    error_code=ActionErrorCode.INVALID_ARGUMENT,
                    summary=observation.summary,
                )
                continue

            action_id = _action_id(run_id, step, action)
            self._record_model_decision(
                run_id=run_id,
                step=step,
                action_id=action_id,
                action=action,
            )
            if action.kind in {ActionKind.TOOL, ActionKind.DELEGATE}:
                budget_outcome = enforce_execution_budget(
                    self, task=task, run_id=run_id, step=step,
                    observations=observations, latest_evaluator=latest_evaluator,
                )
                if budget_outcome is not None:
                    return budget_outcome
            available_ids = {item.capability_id for item in capabilities}
            action_allowed = action.kind in task.allowed_actions
            rejected = not action_allowed or (
                action.kind == ActionKind.TOOL
                and action.tool_id not in available_ids
            )
            if not rejected and self._reuse_cached_tool_if_available(
                    run_id=run_id,
                    step=step,
                    action_id=action_id,
                    action=action,
                    capabilities=capabilities,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
            ):
                continue
            pending = None
            if not rejected and action.kind == ActionKind.TOOL:
                invocation = ToolInvocation(
                    invocation_id=f"tool-{action_id}",
                    run_id=run_id,
                    step=step,
                    action_id=action_id,
                    capability_id=action.tool_id,
                    provider_id=self.provider_identity,
                    status="planned",
                )
                pending = {
                    "kind": "tool",
                    "step": step,
                    "action_id": action_id,
                    "call_id": f"tool-{action_id}",
                    "capability_id": action.tool_id,
                    "action": redact_action(action),
                    "invocation": invocation.model_dump(mode="json"),
                }
            elif not rejected and action.kind == ActionKind.SUBMIT_SOLUTION:
                pending = {
                    "kind": "evaluator_submission",
                    "step": step,
                    "action_id": action_id,
                    "action": redact_action(action),
                }
            elif not rejected and action.kind == ActionKind.DELEGATE:
                pending = {
                    "kind": "delegation",
                    "step": step,
                    "action_id": action_id,
                    "role": action.role,
                    "action": redact_action(action),
                }
            self._append_event(
                run_id,
                RunEventType.ACTION_REJECTED
                if rejected
                else RunEventType.ACTION_ACCEPTED,
                {
                    "action_id": action_id,
                    "kind": action.kind.value,
                    "summary": (
                        "action is not enabled for this task"
                        if not action_allowed
                        else "capability is not enabled for this task"
                        if rejected
                        else f"accepted {action.kind.value} action"
                    ),
                },
                actor="platform",
                idempotency_key=f"action:{action_id}",
                checkpoint=(
                    self._checkpoint(
                        run_id=run_id,
                        observations=observations,
                        next_step=step,
                        latest_evaluator=latest_evaluator,
                        pending_action=pending,
                    )
                    if pending
                    else None
                ),
            )
            self._record_step(
                run_id=run_id,
                step=step,
                status="rejected" if rejected else "accepted",
                action_id=action_id,
                error_code=(
                    ActionErrorCode.POLICY_BLOCKED
                    if not action_allowed
                    else ActionErrorCode.CAPABILITY_UNAVAILABLE
                    if rejected
                    else None
                ),
                summary=(
                    "action is not enabled for this task"
                    if not action_allowed
                    else "capability is not enabled for this task"
                    if rejected
                    else f"accepted {action.kind.value} action"
                ),
            )

            if not action_allowed:
                self._record_action_policy_block(
                    run_id=run_id,
                    step=step,
                    action=action,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                continue

            if action.kind == ActionKind.FINISH:
                outcome = self._handle_finish_action(
                    task=task,
                    run_id=run_id,
                    step=step,
                    action=action,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                if outcome is not None:
                    return outcome
                continue

            if action.kind == ActionKind.ASK:
                return self._pause(
                    task=task,
                    run_id=run_id,
                    step=step,
                    reason=TerminationReason.AWAITING_USER,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )

            if action.kind == ActionKind.SUBMIT_SOLUTION:
                latest_evaluator, outcome = self._handle_solution_submission(
                    task=task,
                    run_id=run_id,
                    step=step,
                    action=action,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                if outcome is not None:
                    return outcome
                continue

            if action.kind == ActionKind.OBSERVATION:
                outcome = self._record_model_observation_action(
                    task=task,
                    run_id=run_id,
                    step=step,
                    action=action,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                if outcome is not None:
                    return outcome
                continue

            if action.kind == ActionKind.REFLECT:
                self._record_reflection_action(
                    run_id=run_id,
                    step=step,
                    action=action,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                continue

            if action.kind == ActionKind.DELEGATE:
                self._handle_delegation_action(
                    task=task,
                    run_id=run_id,
                    step=step,
                    action=action,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                continue

            if action.kind == ActionKind.TOOL:
                tool_observation = self._execute_tool_action(
                    run_id=run_id,
                    task=task,
                    step=step,
                    action=action,
                    action_id=action_id,
                    rejected=rejected,
                    pending=pending,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                    capabilities=capabilities,
                )
                if (
                    tool_observation is not None
                    and tool_observation.kind == "approval"
                    and tool_observation.status == "pending"
                ):
                    return self._pause(
                        task=task,
                        run_id=run_id,
                        step=step,
                        reason=TerminationReason.AWAITING_APPROVAL,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    )
                continue

        return self._terminal(
            task=task,
            run_id=run_id,
            status=RunStatus.PARTIAL,
            reason=TerminationReason.BUDGET_EXHAUSTED,
            step=self.max_steps,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )
