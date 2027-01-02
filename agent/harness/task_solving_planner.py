from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    ContextWorkboard,
    ModelVisibleContext,
    Observation,
    RunEventType,
    TaskBoardSnapshot,
    TaskEffectClass,
    TaskFactTrustLevel,
    TaskSpec,
    TraceInvocationContext,
)

from agent.harness.task_solving_budget import TaskSolvingBudget
from agent.harness.task_solving_models import PlannedTaskIntent
from agent.harness.task_solving_runtime import SharedProviderGate
from agent.kernel.errors import (
    DeadlineExceededError,
    ModelProtocolError,
    ProviderUnavailableError,
)


class TaskPlannerProtocolError(RuntimeError):
    pass


class TaskPlannerNoDirection(RuntimeError):
    pass


@dataclass(frozen=True)
class PlannerCallRequest:
    context: ModelVisibleContext
    existing_labels: dict[str, str]


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _bounded(value: str, limit: int) -> str:
    text = str(value or "").strip()
    return text if len(text) <= limit else text[: max(0, limit - 3)] + "..."


def planned_intent_id(
    *,
    run_id: str,
    task_id: str,
    title: str,
    hypothesis: str,
    target_generation: int,
    plan_revision: int,
) -> str:
    payload = {
        "run_id": run_id,
        "task_id": task_id,
        "title": title,
        "hypothesis": hypothesis,
        "target_generation": target_generation,
        "plan_revision": plan_revision,
    }
    return "intent-" + _sha256(_canonical_json(payload))[:16]


def _fact_visible(fact, target_generation: int) -> bool:
    return (
        not fact.stale
        and fact.target_generation == target_generation
        and fact.trust_level
        in {
            TaskFactTrustLevel.OBSERVED_FACT,
            TaskFactTrustLevel.DERIVED_FACT,
            TaskFactTrustLevel.NEGATIVE_FACT,
        }
        and bool(fact.summary.strip())
    )


def _compact_board_payload(
    snapshot: TaskBoardSnapshot,
    *,
    target_generation: int,
    existing_labels: Mapping[str, str],
) -> dict[str, Any]:
    goal_payload = [
        {
            "title": _bounded(goal.title, 300),
            "description": _bounded(goal.description, 1200),
            "acceptance_conditions": [
                _bounded(item, 300) for item in goal.acceptance_conditions[:8]
            ],
            "constraints": [
                _bounded(item.statement, 400) for item in goal.constraints[:12]
            ],
        }
        for goal in snapshot.goals
        if goal.status.value == "active"
    ]
    facts = sorted(
        (fact for fact in snapshot.facts if _fact_visible(fact, target_generation)),
        key=lambda item: (-item.created_sequence, item.fact_id),
    )[:16]
    facts = list(reversed(facts))
    fact_payload = [
        {
            "trust": fact.trust_level.value,
            "kind": _bounded(fact.kind, 120),
            "summary": _bounded(fact.summary, 500),
        }
        for fact in facts
    ]
    intents = sorted(
        snapshot.intents,
        key=lambda item: (item.created_sequence, item.intent_id),
    )[:24]
    intent_payload = []
    for index, intent in enumerate(intents):
        label = next(
            (
                candidate
                for candidate, intent_id in existing_labels.items()
                if intent_id == intent.intent_id
            ),
            f"I{index + 1}",
        )
        intent_payload.append(
            {
                "label": label,
                "title": _bounded(intent.title, 200),
                "hypothesis": _bounded(intent.hypothesis, 500),
                "status": intent.status.value,
                "effect_class": intent.effect_class.value,
                "priority": intent.priority,
                "blocked_reason": _bounded(intent.blocked_reason, 200),
            }
        )
    pending_hints = [
        {
            "source": _bounded(hint.source, 80),
            "message": _bounded(hint.message, 500),
            "scope": hint.scope,
        }
        for hint in sorted(
            (item for item in snapshot.hints if item.drained_at is None),
            key=lambda item: item.created_sequence,
        )[-8:]
    ]
    recent_debriefs = [
        {
            "summary": _bounded(trace.summary, 500),
            "unresolved": [
                _bounded(item, 240) for item in trace.unresolved_questions[:4]
            ],
        }
        for trace in sorted(
            snapshot.worker_traces,
            key=lambda item: item.created_sequence,
        )[-6:]
    ]
    return {
        "target_generation": target_generation,
        "goals": goal_payload,
        "facts": fact_payload,
        "intents": intent_payload,
        "pending_guidance": pending_hints,
        "recent_worker_debriefs": recent_debriefs,
    }


def planner_state_signature(snapshot: TaskBoardSnapshot) -> str:
    payload = {
        "goals": [
            (
                goal.goal_id,
                goal.status.value,
                goal.constraints_locked,
                tuple(item.statement for item in goal.constraints),
            )
            for goal in snapshot.goals
        ],
        "facts": [
            (
                fact.fact_id,
                fact.trust_level.value,
                fact.stale,
                fact.target_generation,
                fact.summary,
            )
            for fact in snapshot.facts
        ],
        "intents": [
            (
                intent.intent_id,
                intent.status.value,
                intent.attempts,
                intent.blocked_reason,
                intent.title,
            )
            for intent in snapshot.intents
        ],
        "traces": [
            (
                trace.trace_id,
                trace.summary,
                trace.unresolved_questions,
            )
            for trace in snapshot.worker_traces
        ],
        "hints": [
            (
                hint.hint_id,
                hint.drained_at,
                hint.message,
            )
            for hint in snapshot.hints
        ],
    }
    return _sha256(_canonical_json(payload))


class TaskPlanner:
    """Same-model Planner that suggests bounded TaskBoard intents."""

    def __init__(
        self,
        *,
        model: Any,
        gate: SharedProviderGate,
        budget: TaskSolvingBudget,
        config,
        parent_task: TaskSpec,
        capabilities: Sequence[CapabilityDescriptor],
        run_id: str,
        write_event: Callable[
            [RunEventType, Mapping[str, Any], str],
            None,
        ]
        | None = None,
    ) -> None:
        self.model = model
        self.gate = gate
        self.budget = budget
        self.config = config
        self.parent_task = parent_task
        self.capabilities = tuple(capabilities)
        self.run_id = run_id
        self.write_event = write_event

    def prepare(
        self,
        snapshot: TaskBoardSnapshot,
        *,
        step: int,
        remaining_steps: int,
        target_generation: int,
    ) -> PlannerCallRequest:
        labeled = sorted(
            snapshot.intents,
            key=lambda item: (item.created_sequence, item.intent_id),
        )[:24]
        existing_labels = {
            f"I{index + 1}": intent.intent_id for index, intent in enumerate(labeled)
        }
        board_payload = _compact_board_payload(
            snapshot,
            target_generation=target_generation,
            existing_labels=existing_labels,
        )
        instructions = (
            "Task Planner role. Do not execute target tools or call finish/submit. "
            "Call record_observation exactly once and place one JSON object in its "
            'observation text. Return either {"intents": []} or '
            '{"intents": [{"title": string, "hypothesis": string, '
            '"effect_class": "read_only"|"mutating"|"unknown", '
            '"priority": integer 0..100, "depends_on": [label strings]}]}. '
            "Use existing intent labels such as I1 or earlier new labels N0. "
            "Do not invent targets, scope, tools, models, budgets, hidden answers "
            "or benchmark-specific identifiers. Produce at most "
            f"{self.config.max_intents_per_plan} independent or dependency-aware "
            "directions. If no useful new direction exists, return an empty list."
        )
        guidance = (
            instructions,
            "Compact TaskBoard projection: "
            + json.dumps(board_payload, ensure_ascii=False, separators=(",", ":")),
        )
        context = ModelVisibleContext(
            run_id=f"{self.run_id}:planner",
            step=max(0, int(step)),
            remaining_steps=max(0, int(remaining_steps)),
            objective=_bounded(self.parent_task.objective, 8000),
            response_language=self.parent_task.response_language,
            requires_user_reports=False,
            target=self.parent_task.target,
            target_lifecycle=self.parent_task.target_lifecycle.value,
            task_type=self.parent_task.task_type,
            outcome_kind="open_ended",
            success_conditions=(),
            requires_official_submission=False,
            completion_instruction="",
            allowed_actions=(ActionKind.OBSERVATION,),
            active_capabilities=tuple(item.capability_id for item in self.capabilities),
            workboard=ContextWorkboard(
                proof_selection_mode="legacy",
            ),
            guidance=guidance,
        )
        return PlannerCallRequest(
            context=context,
            existing_labels=existing_labels,
        )

    def plan(
        self,
        request: PlannerCallRequest,
        *,
        target_generation: int,
        plan_revision: int,
    ) -> tuple[PlannedTaskIntent, ...]:
        reservation = self.budget.reserve_planner_call(
            reservation_id=(
                f"planner:{self.run_id}:{request.context.step}:{plan_revision}"
            ),
            context=request.context,
            source_model=getattr(self.model, "model", self.model),
        )
        try:
            trace_context = TraceInvocationContext(
                trace_id=f"run:{self.run_id}",
                run_id=self.run_id,
                project_id=str(
                    self.parent_task.metadata.get("project_id") or ""
                ),
                work_session_id=str(
                    self.parent_task.metadata.get("work_session_id") or ""
                ),
                agent_instance_id=str(
                    self.parent_task.agent_instance_id
                    or f"{self.run_id}-root"
                ),
                parent_agent_instance_id="",
                operation_id=f"planner.plan:{plan_revision}",
                step=int(request.context.step),
                attempt=1,
                role="planner",
            )
            raw_action, usage, _invoked = self.gate.model_decide(
                self.model,
                request.context,
                (),
                trace_context=trace_context,
            )
        except Exception as exc:
            recorded = self.budget.record_planner_usage(
                dict(getattr(self.model, "last_usage", {}) or {}),
                reservation=reservation,
            )
            self._record_failure(
                request,
                target_generation=target_generation,
                plan_revision=plan_revision,
                usage=recorded,
                exc=exc,
            )
            raise
        recorded = self.budget.record_planner_usage(
            usage,
            reservation=reservation,
        )
        try:
            action = (
                raw_action
                if isinstance(raw_action, AgentAction)
                else AgentAction.model_validate(raw_action)
            )
            if action.kind is not ActionKind.OBSERVATION:
                raise TaskPlannerProtocolError(
                    "planner must return an observation action, "
                    f"got {action.kind.value}"
                )
            raw_items = self._decode_intents(action.observation)
            planned = self._coerce_intents(
                raw_items,
                existing_labels=request.existing_labels,
                target_generation=target_generation,
                plan_revision=plan_revision,
            )
        except Exception as exc:
            self._record_failure(
                request,
                target_generation=target_generation,
                plan_revision=plan_revision,
                usage=recorded,
                exc=exc,
            )
            raise
        self._record_success(
            request,
            target_generation=target_generation,
            plan_revision=plan_revision,
            action=action,
            usage=recorded,
        )
        return tuple(planned)

    def _record_success(
        self,
        request: PlannerCallRequest,
        *,
        target_generation: int,
        plan_revision: int,
        action: AgentAction,
        usage: Mapping[str, Any],
    ) -> None:
        if self.write_event is None:
            return
        action_id = "planner-" + _sha256(
            f"{self.run_id}|{target_generation}|{plan_revision}|"
            f"{request.context.step}"
        )[:24]
        self.write_event(
            RunEventType.MODEL_DECISION,
            {
                "step": request.context.step,
                "action": action.model_dump(mode="json"),
                "action_id": action_id,
                "usage": dict(usage),
                "model_invocation": bool(
                    getattr(self.model, "last_model_invocation", True)
                ),
                "planner": True,
                "role": "planner",
                "target_generation": target_generation,
                "plan_revision": plan_revision,
            },
            (
                f"planner-model:{self.run_id}:{request.context.step}:"
                f"{target_generation}:{plan_revision}"
            ),
        )

    def _record_failure(
        self,
        request: PlannerCallRequest,
        *,
        target_generation: int,
        plan_revision: int,
        usage: Mapping[str, Any],
        exc: Exception,
    ) -> None:
        if self.write_event is None:
            return
        protocol_failure = isinstance(
            exc,
            (
                TaskPlannerProtocolError,
                ModelProtocolError,
                ValueError,
            ),
        )
        observation_id = (
            f"obs-{self.run_id}-planner-{request.context.step}-{plan_revision}"
        )
        observation = Observation(
            observation_id=observation_id,
            run_id=self.run_id,
            step=request.context.step,
            kind=(
                "model_protocol_error"
                if protocol_failure
                else "provider_error"
            ),
            status="error",
            error_code=(
                ActionErrorCode.INVALID_ARGUMENT
                if protocol_failure
                else ActionErrorCode.PROVIDER_ERROR
            ),
            retryable=isinstance(
                exc,
                (
                    ProviderUnavailableError,
                    DeadlineExceededError,
                    TimeoutError,
                    ConnectionError,
                ),
            ),
            side_effect_possible=False,
            source_capability="model",
            trust_level="platform",
            summary=_bounded(f"{type(exc).__name__}: {exc}", 2000),
            payload={
                "planner": True,
                "role": "planner",
                "usage": dict(usage),
                "model_invocation_attempted": True,
                "target_generation": target_generation,
                "plan_revision": plan_revision,
            },
        )
        self.write_event(
            RunEventType.OBSERVATION_RECORDED,
            {"observation": observation.model_dump(mode="json")},
            (
                f"planner-error:{self.run_id}:{request.context.step}:"
                f"{target_generation}:{plan_revision}"
            ),
        )

    @staticmethod
    def _decode_intents(text: str) -> list[Any]:
        value = str(text or "").strip()
        if value.startswith("```"):
            value = re.sub(r"^```(?:json)?\s*", "", value)
            value = re.sub(r"\s*```$", "", value)
        try:
            parsed = json.loads(value)
        except ValueError:
            start = value.find("{")
            end = value.rfind("}")
            if start < 0 or end <= start:
                raise TaskPlannerProtocolError("planner output is not JSON")
            try:
                parsed = json.loads(value[start : end + 1])
            except ValueError as exc:
                raise TaskPlannerProtocolError(
                    "planner output contains invalid JSON"
                ) from exc
        if isinstance(parsed, list):
            return parsed
        if isinstance(parsed, Mapping) and isinstance(parsed.get("intents"), list):
            return list(parsed["intents"])
        raise TaskPlannerProtocolError("planner output lacks an intents list")

    def _intent_id(
        self,
        *,
        title: str,
        hypothesis: str,
        target_generation: int,
        plan_revision: int,
    ) -> str:
        return planned_intent_id(
            run_id=self.run_id,
            task_id=self.parent_task.task_id,
            title=title,
            hypothesis=hypothesis,
            target_generation=target_generation,
            plan_revision=plan_revision,
        )

    def _coerce_intents(
        self,
        raw_items: list[Any],
        *,
        existing_labels: Mapping[str, str],
        target_generation: int,
        plan_revision: int,
    ) -> list[PlannedTaskIntent]:
        valid: list[dict[str, Any]] = []
        for raw in raw_items:
            if not isinstance(raw, Mapping):
                continue
            title = _bounded(str(raw.get("title") or ""), 300)
            hypothesis = _bounded(str(raw.get("hypothesis") or ""), 4000)
            if not title or not hypothesis:
                continue
            effect_raw = str(raw.get("effect_class") or "unknown").strip().lower()
            try:
                effect_class = TaskEffectClass(effect_raw)
            except ValueError:
                effect_class = TaskEffectClass.UNKNOWN
            try:
                priority = max(0, min(100, int(raw.get("priority") or 0)))
            except (TypeError, ValueError):
                priority = 0
            deps = raw.get("depends_on")
            depends_on = (
                [str(item) for item in deps]
                if isinstance(deps, Sequence) and not isinstance(deps, (str, bytes))
                else []
            )
            valid.append(
                {
                    "title": title,
                    "hypothesis": hypothesis,
                    "effect_class": effect_class,
                    "priority": priority,
                    "depends_on_labels": depends_on,
                }
            )
            if len(valid) >= self.config.max_intents_per_plan:
                break
        if not valid:
            return []
        generated_ids = [
            self._intent_id(
                title=item["title"],
                hypothesis=item["hypothesis"],
                target_generation=target_generation,
                plan_revision=plan_revision,
            )
            for item in valid
        ]
        planned: list[PlannedTaskIntent] = []
        for index, item in enumerate(valid):
            dependencies: list[str] = []
            for label in item["depends_on_labels"]:
                if label in existing_labels:
                    dependency_id = existing_labels[label]
                elif re.fullmatch(r"N\d+", label):
                    dep_index = int(label[1:])
                    dependency_id = (
                        generated_ids[dep_index] if 0 <= dep_index < index else ""
                    )
                else:
                    dependency_id = ""
                if dependency_id and dependency_id not in dependencies:
                    dependencies.append(dependency_id)
            planned.append(
                PlannedTaskIntent(
                    intent_id=generated_ids[index],
                    title=item["title"],
                    hypothesis=item["hypothesis"],
                    effect_class=item["effect_class"],
                    priority=item["priority"],
                    depends_on_intent_ids=tuple(dependencies),
                )
            )
        return planned


__all__ = [
    "PlannerCallRequest",
    "TaskPlanner",
    "TaskPlannerNoDirection",
    "TaskPlannerProtocolError",
    "planned_intent_id",
    "planner_state_signature",
]
