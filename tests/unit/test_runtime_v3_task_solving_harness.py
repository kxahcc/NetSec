from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    TASK_SOLVING_SCHEMA_VERSION,
    ActionKind,
    AdapterTargetMode,
    AgentAction,
    CapabilityDescriptor,
    EffectClass,
    EvaluatorFeedback,
    EvaluatorReceipt,
    Observation,
    OutcomeContract,
    OutcomeKind,
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
)

from agent.harness.context import RuntimeV3ContextBuilder
from agent.harness.task_solving_budget import TaskSolvingBudget
from agent.harness.task_solving_dispatcher import TaskDispatcher
from agent.harness.task_solving_harness import TaskSolvingHarness  # noqa: F401
from agent.kernel.execution_budget import (
    ExecutionBudgetLedger,
    ExecutionBudgetLimits,
)
from agent.kernel.errors import ProviderUnavailableError
from agent.kernel.kernel import AgentKernel
from agent.runtime import RuntimeV3SQLiteStore, TaskBoardStore
from agent.verification.evidence import EvidenceLedger
from agent.verification.viewmodel import RuntimeV3ViewModelProjector
from netsec_runtime_v3_contracts import (
    CreateTaskGoal,
    LeaseTaskIntent,
    QueueTaskSteer,
    ProposeTaskIntent,
    RecordTaskFact,
    TaskBudget,
    TaskAdapterSpec,
    TaskBoardSnapshot,
    TaskEffectClass,
    TaskFactTrustLevel,
    TaskIntent,
)
from agent.runtime.task_board_errors import TaskBudgetConflict


TARGET = "http://task-solving.test"
RUN_ID = "task-solving-run"


class FakeProbeTools:
    def __init__(
        self,
        capabilities: tuple[CapabilityDescriptor, ...],
        *,
        delay: float = 0.0,
    ) -> None:
        self.capabilities = capabilities
        self.delay = delay
        self._lock = threading.Lock()
        self.active = 0
        self.max_active = 0
        self.executions = 0
        self.finished_event = threading.Event()

    def capabilities_for_task(
        self, _task: TaskSpec
    ) -> tuple[CapabilityDescriptor, ...]:
        return self.capabilities

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        with self._lock:
            self.active += 1
            self.executions += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if self.delay > 0:
                time.sleep(self.delay)
            return Observation(
                observation_id=f"obs-{run_id}-{step}",
                run_id=run_id,
                step=step,
                kind=f"fixture.{action.tool_id}",
                status="ok",
                source_capability=action.tool_id,
                trust_level="capability",
                target=task.target,
                summary="Observed a bounded fixture response.",
                payload={"fixture": True, "tool_id": action.tool_id},
            )
        finally:
            with self._lock:
                self.active -= 1
            self.finished_event.set()

    def cleanup_runtime(self) -> None:
        return None


class AcceptingEvaluator:
    def __init__(self) -> None:
        self.last_usage: dict[str, Any] = {}
        self.submissions = 0

    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback:
        del task, observations
        self.submissions += 1
        return EvaluatorFeedback(
            status="accepted",
            message="fixture evaluator accepted the submission",
            submission_id=f"submission-{self.submissions}",
            score=1.0,
            receipt=EvaluatorReceipt(
                evaluator_id="fixture-evaluator",
                disposition="accepted",
                completion="complete",
                accepted_answer=action.solution,
            ),
        )


class PendingThenAcceptingEvaluator:
    def __init__(self) -> None:
        self.last_usage: dict[str, Any] = {}
        self.submissions = 0
        self.pending = True

    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback:
        del task, observations
        self.submissions += 1
        if self.pending:
            return EvaluatorFeedback(
                status="pending",
                message="fixture evaluator is still processing the submission",
                submission_id=f"submission-{self.submissions}",
                receipt=EvaluatorReceipt(
                    evaluator_id="fixture-evaluator",
                    disposition="pending",
                    completion="unknown",
                ),
            )
        return EvaluatorFeedback(
            status="accepted",
            message="fixture evaluator accepted the resumed submission",
            submission_id=f"submission-{self.submissions}",
            score=1.0,
            receipt=EvaluatorReceipt(
                evaluator_id="fixture-evaluator",
                disposition="accepted",
                completion="complete",
                accepted_answer=action.solution,
            ),
        )


class FakeTaskSolvingModel:
    def __init__(
        self,
        *,
        intents: list[dict[str, Any]],
        tool_id: str = "fixture.probe",
        worker_cost_usd: float = 0.005,
        planner_cost_usd: float = 0.002,
    ) -> None:
        self.plans = [intents]
        self.tool_id = tool_id
        self.worker_cost_usd = worker_cost_usd
        self.planner_cost_usd = planner_cost_usd
        self.last_usage: dict[str, Any] = {}
        self.planner_calls = 0
        self._worker_calls: dict[str, int] = {}
        self._lock = threading.Lock()
        self.worker_contexts: list[Any] = []

    def plan_invocation(
        self,
        context,
        capabilities,
        *,
        remaining_budget=None,
    ) -> dict[str, Any]:
        del context, capabilities, remaining_budget
        return {
            "max_tokens": 64,
            "projected_usage": {
                "prompt_tokens": 80,
                "completion_tokens": 16,
                "uncached_prompt_tokens": 80,
                "estimated_cost_usd": self.planner_cost_usd,
            },
        }

    def decide(
        self,
        context,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        del capabilities
        if ActionKind.TOOL not in context.allowed_actions:
            with self._lock:
                self.planner_calls += 1
                plan = self.plans.pop(0) if self.plans else []
            self.last_usage = {
                "prompt_tokens": 80,
                "completion_tokens": 16,
                "uncached_prompt_tokens": 80,
                "estimated_cost_usd": self.planner_cost_usd,
            }
            return AgentAction(
                kind=ActionKind.OBSERVATION,
                observation=json.dumps({"intents": plan}),
            )
        with self._lock:
            call_index = self._worker_calls.get(context.run_id, 0)
            self._worker_calls[context.run_id] = call_index + 1
            self.worker_contexts.append(context)
        self.last_usage = {
            "prompt_tokens": 20,
            "completion_tokens": 5,
            "uncached_prompt_tokens": 15,
            "estimated_cost_usd": self.worker_cost_usd,
        }
        if call_index == 0:
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id=self.tool_id,
                arguments={"probe": True},
            )
        if context.requires_official_submission:
            return AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="fixture{submitted-proof}",
            )
        return AgentAction(
            kind=ActionKind.FINISH,
            finish_reason="fixture intent completed",
        )


class UnplannableTaskSolvingModel(FakeTaskSolvingModel):
    def plan_invocation(
        self,
        context,
        capabilities,
        *,
        remaining_budget=None,
    ) -> dict[str, Any]:
        del context, capabilities, remaining_budget
        return {}


class OverAuxiliaryCapPlannerModel(FakeTaskSolvingModel):
    def plan_invocation(
        self,
        context,
        capabilities,
        *,
        remaining_budget=None,
    ) -> dict[str, Any]:
        projected = super().plan_invocation(
            context,
            capabilities,
            remaining_budget=remaining_budget,
        )
        projected["projected_usage"]["estimated_cost_usd"] = 0.2
        return projected


class FailingPlannerModel(FakeTaskSolvingModel):
    def decide(self, context, capabilities):
        if ActionKind.TOOL not in context.allowed_actions:
            self.last_usage = {
                "prompt_tokens": 80,
                "completion_tokens": 0,
                "uncached_prompt_tokens": 80,
                "estimated_cost_usd": 0.002,
            }
            raise ProviderUnavailableError(
                "fixture planner provider authentication failed",
                status_code=401,
                failure_kind="authentication",
                retryable=False,
            )
        return super().decide(context, capabilities)


def _capabilities() -> tuple[CapabilityDescriptor, ...]:
    return (
        CapabilityDescriptor(
            capability_id="fixture.probe",
            domains=("fixture",),
            description="Read a bounded fixture response.",
            effect_class=EffectClass.READ_ONLY,
            input_schema={"type": "object", "properties": {}},
        ),
        CapabilityDescriptor(
            capability_id="fixture.mutate",
            domains=("fixture",),
            description="Apply a bounded fixture mutation.",
            effect_class=EffectClass.MUTATING,
            input_schema={"type": "object", "properties": {}},
        ),
    )


def _task(
    *,
    evaluator_required: bool,
    config: dict[str, Any] | None = None,
) -> TaskSpec:
    capabilities = _capabilities()
    metadata: dict[str, Any] = {
        "task_solving": {
            "schema_version": TASK_SOLVING_SCHEMA_VERSION,
            "enabled": True,
            "lease_ttl_seconds": 60,
            "lease_heartbeat_seconds": 10,
            "max_worker_steps": 4,
            "max_planner_rounds": 1,
            **(config or {}),
        }
    }
    return TaskSpec(
        task_id="task-solving-fixture",
        objective="Solve the authorized fixture task with bounded evidence.",
        task_type="ctf" if evaluator_required else "general",
        target=TARGET,
        resource_scope_targets=(TARGET,),
        capability_ids=tuple(item.capability_id for item in capabilities),
        agent_instance_id=f"{RUN_ID}-root",
        outcome_contract=(
            OutcomeContract(
                outcome_id="fixture-outcome",
                kind=OutcomeKind.CTF,
                success_conditions=("official evaluator accepted",),
                evaluator_required=True,
            )
            if evaluator_required
            else OutcomeContract(
                outcome_id="fixture-outcome",
                kind=OutcomeKind.OBJECTIVE,
                success_conditions=("fixture objective verified",),
            )
        ),
        metadata=metadata,
    )


def _plan(
    count: int,
    *,
    effect_class: str = "read_only",
    titles: list[str] | None = None,
) -> list[dict[str, Any]]:
    names = titles or [f"Probe branch {index + 1}" for index in range(count)]
    return [
        {
            "title": title,
            "hypothesis": f"Validate the bounded fixture hypothesis for {title}.",
            "effect_class": effect_class,
            "priority": 50 - index,
            "depends_on": [],
        }
        for index, title in enumerate(names)
    ]


def _kernel(
    tmp_path: Path,
    task: TaskSpec,
    model: FakeTaskSolvingModel,
    tools: FakeProbeTools,
    *,
    evaluator: AcceptingEvaluator | None = None,
    ledger: ExecutionBudgetLedger | None = None,
    control_check=None,
) -> tuple[AgentKernel, RuntimeV3SQLiteStore, EvidenceLedger]:
    store = RuntimeV3SQLiteStore(tmp_path / "task-solving.sqlite3")
    store.create_run(RUN_ID, task)
    evidence = EvidenceLedger()
    kernel = AgentKernel(
        model=model,
        tools=tools,
        capabilities=_capabilities(),
        evaluator=evaluator,
        evidence_ledger=evidence,
        event_store=store,
        max_steps=10,
        context_builder=RuntimeV3ContextBuilder(),
        control_check=control_check,
        execution_budget=ledger,
        model_identity="fixture-model",
        provider_identity="fixture-provider",
    )
    return kernel, store, evidence


def _max_active_task_leases(events) -> int:
    active: set[str] = set()
    maximum = 0
    for event in events:
        if event.event_type is RunEventType.TASK_INTENT_LEASED:
            lease = event.payload.get("lease")
            if isinstance(lease, dict) and lease.get("lease_id"):
                active.add(str(lease["lease_id"]))
        elif event.event_type in {
            RunEventType.TASK_INTENT_YIELDED,
            RunEventType.TASK_INTENT_NEGATIVE,
            RunEventType.TASK_INTENT_FAILED,
            RunEventType.TASK_INTENT_CANCELLED,
            RunEventType.TASK_LEASE_EXPIRED,
            RunEventType.TASK_LEASE_REVOKED,
        }:
            lease = event.payload.get("lease")
            lease_id = str(lease.get("lease_id") or "") if isinstance(lease, dict) else ""
            if lease_id:
                active.discard(lease_id)
            elif event.event_type is RunEventType.TASK_INTENT_YIELDED:
                intent = event.payload.get("intent")
                current_lease_id = (
                    str(intent.get("current_lease_id") or "")
                    if isinstance(intent, dict)
                    else ""
                )
                if current_lease_id:
                    active.discard(current_lease_id)
        maximum = max(maximum, len(active))
    return maximum


def test_task_solving_single_worker_success_reaches_official_evaluator(
    tmp_path: Path,
) -> None:
    tools = FakeProbeTools(_capabilities())
    evaluator = AcceptingEvaluator()
    model = FakeTaskSolvingModel(intents=_plan(2))
    task = _task(
        evaluator_required=True,
        config={"max_workers_per_task": 1},
    )
    kernel, store, _evidence = _kernel(
        tmp_path,
        task,
        model,
        tools,
        evaluator=evaluator,
    )

    result = kernel.run(task, run_id=RUN_ID)
    snapshot = TaskBoardStore(store).snapshot(RUN_ID)

    assert result.status is RunStatus.SUCCEEDED
    assert result.reason is TerminationReason.EVALUATOR_ACCEPTED
    assert result.answer == "fixture{submitted-proof}"
    assert snapshot.facts
    assert snapshot.worker_traces
    assert snapshot.goals
    assert all(not lease.is_active for lease in snapshot.leases)
    assert all(intent.is_terminal for intent in snapshot.intents)
    assert tools.executions == 1
    assert evaluator.submissions == 1
    event_types = [event.event_type for event in store.events(RUN_ID)]
    assert RunEventType.AGENT_INSTANCE_STARTED in event_types
    assert RunEventType.AGENT_INSTANCE_COMPLETED in event_types
    assert RunEventType.RUN_FINISHED in event_types
    view = RuntimeV3ViewModelProjector().project(RUN_ID, store)
    assert view.summary.status is RunStatus.SUCCEEDED
    assert view.summary.accepted_result_present is True
    assert view.summary.accepted_result == "fixture{submitted-proof}"
    assert view.report.status == "final"


def test_evaluator_pending_pauses_and_resumes_same_durable_run(
    tmp_path: Path,
) -> None:
    tools = FakeProbeTools(_capabilities())
    evaluator = PendingThenAcceptingEvaluator()
    model = FakeTaskSolvingModel(intents=_plan(1))
    task = _task(
        evaluator_required=True,
        config={
            "max_worker_steps": 4,
            "max_workers_per_task": 1,
            "max_attempts_per_intent": 2,
        },
    )
    kernel, store, _evidence = _kernel(
        tmp_path,
        task,
        model,
        tools,
        evaluator=evaluator,
    )

    paused = kernel.run(task, run_id=RUN_ID)
    paused_snapshot = TaskBoardStore(store).snapshot(RUN_ID)

    assert paused.status is RunStatus.PAUSED
    assert paused.reason is TerminationReason.EVALUATOR_PENDING
    assert evaluator.submissions == 1
    assert all(not lease.is_active for lease in paused_snapshot.leases)
    assert all(not intent.is_terminal for intent in paused_snapshot.intents)
    paused_event_count = len(store.events(RUN_ID))

    evaluator.pending = False
    resumed = kernel.run(task, run_id=RUN_ID)

    assert resumed.status is RunStatus.SUCCEEDED
    assert resumed.reason is TerminationReason.EVALUATOR_ACCEPTED
    assert evaluator.submissions == 2
    assert resumed.answer == "fixture{submitted-proof}"
    assert len(store.events(RUN_ID)) > paused_event_count
    assert all(
        not lease.is_active for lease in TaskBoardStore(store).snapshot(RUN_ID).leases
    )


def test_planner_usage_is_durable_and_hydrates_after_restart(
    tmp_path: Path,
) -> None:
    limits = ExecutionBudgetLimits(max_cost_usd=1.0)
    ledger = ExecutionBudgetLedger(
        run_limits=limits,
        root_instance_id=f"{RUN_ID}-root",
    )
    tools = FakeProbeTools(_capabilities())
    evaluator = PendingThenAcceptingEvaluator()
    model = FakeTaskSolvingModel(
        intents=_plan(1),
        planner_cost_usd=0.1,
        worker_cost_usd=0.005,
    )
    task = _task(
        evaluator_required=True,
        config={
            "max_worker_steps": 4,
            "max_workers_per_task": 1,
            "max_attempts_per_intent": 2,
        },
    )
    kernel, store, _evidence = _kernel(
        tmp_path,
        task,
        model,
        tools,
        evaluator=evaluator,
        ledger=ledger,
    )

    paused = kernel.run(task, run_id=RUN_ID)

    assert paused.status is RunStatus.PAUSED
    planner_events = [
        event
        for event in store.events(RUN_ID)
        if event.event_type is RunEventType.MODEL_DECISION
        and event.payload.get("planner") is True
    ]
    assert len(planner_events) == 1
    assert planner_events[0].payload["usage"]["estimated_cost_usd"] == 0.1
    assert planner_events[0].payload["role"] == "planner"

    restarted_ledger = ExecutionBudgetLedger(
        run_limits=limits,
        root_instance_id=f"{RUN_ID}-root",
    )
    restarted_ledger.hydrate(
        store.events(RUN_ID),
        root_instance_id=f"{RUN_ID}-root",
    )
    assert restarted_ledger.snapshot(f"{RUN_ID}-root")["run"]["usage"] == (
        ledger.snapshot(f"{RUN_ID}-root")["run"]["usage"]
    )
    restarted_budget = TaskSolvingBudget(
        task=task,
        run_id=RUN_ID,
        ledger=restarted_ledger,
        config=task.task_solving_config,
        event_store=store,
    )
    assert restarted_budget._planner_spent["cost_usd"] == 0.1
    assert round(
        restarted_budget._auxiliary_cap_remaining()["cost_usd"],
        9,
    ) == 0.05

    evaluator.pending = False
    restarted_kernel = AgentKernel(
        model=model,
        tools=tools,
        capabilities=_capabilities(),
        evaluator=evaluator,
        evidence_ledger=EvidenceLedger(),
        event_store=store,
        max_steps=10,
        context_builder=RuntimeV3ContextBuilder(),
        execution_budget=restarted_ledger,
    )
    resumed = restarted_kernel.run(task, run_id=RUN_ID)

    assert resumed.status is RunStatus.SUCCEEDED
    assert round(
        restarted_ledger.snapshot(f"{RUN_ID}-root")["run"]["usage"][
            "estimated_cost_usd"
        ],
        9,
    ) == 0.12


def test_read_only_ready_intents_fan_out_within_target_limit(
    tmp_path: Path,
) -> None:
    tools = FakeProbeTools(_capabilities(), delay=0.15)
    model = FakeTaskSolvingModel(intents=_plan(2))
    task = _task(
        evaluator_required=False,
        config={
            "max_workers_per_task": 2,
            "max_read_concurrency_per_target": 2,
        },
    )
    kernel, store, evidence = _kernel(tmp_path, task, model, tools)

    result = kernel.run(task, run_id=RUN_ID)
    snapshot = TaskBoardStore(store).snapshot(RUN_ID)

    assert result.status is RunStatus.PARTIAL
    assert tools.max_active == 2
    assert len(snapshot.worker_traces) == 2
    assert all(not lease.is_active for lease in snapshot.leases)
    assert len(evidence.evidence_records()) >= 2
    assert _max_active_task_leases(store.events(RUN_ID)) == 2


def test_mutating_or_unknown_ready_intents_use_single_worker_and_serialize(
    tmp_path: Path,
) -> None:
    tools = FakeProbeTools(_capabilities(), delay=0.08)
    model = FakeTaskSolvingModel(intents=_plan(2, effect_class="unknown"))
    task = _task(
        evaluator_required=False,
        config={
            "max_workers_per_task": 2,
            "max_worker_steps": 3,
        },
    )
    kernel, store, _evidence = _kernel(tmp_path, task, model, tools)

    result = kernel.run(task, run_id=RUN_ID)
    snapshot = TaskBoardStore(store).snapshot(RUN_ID)

    assert result.status is RunStatus.PARTIAL
    assert tools.max_active == 1
    assert len(snapshot.worker_traces) == 2
    assert all(not lease.is_active for lease in snapshot.leases)
    assert _max_active_task_leases(store.events(RUN_ID)) == 1


def test_remaining_budget_below_threshold_forces_single_worker_fast_path(
    tmp_path: Path,
) -> None:
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(
            max_cost_usd=1.0,
            max_total_tokens=1000,
            max_uncached_tokens=800,
            max_tool_calls=10,
        ),
        root_instance_id=f"{RUN_ID}-root",
    )
    ledger.record_model_usage(
        f"{RUN_ID}-root",
        {
            "prompt_tokens": 200,
            "completion_tokens": 100,
            "cached_prompt_tokens": 100,
            "estimated_cost_usd": 0.8,
        },
    )
    tools = FakeProbeTools(_capabilities(), delay=0.05)
    model = FakeTaskSolvingModel(
        intents=_plan(2),
        worker_cost_usd=0.005,
        planner_cost_usd=0.002,
    )
    task = _task(
        evaluator_required=False,
        config={
            "max_workers_per_task": 2,
            "single_worker_budget_threshold_ratio": 0.3,
        },
    )
    kernel, store, _evidence = _kernel(
        tmp_path,
        task,
        model,
        tools,
        ledger=ledger,
    )

    kernel.run(task, run_id=RUN_ID)

    assert tools.max_active == 1
    usage = ledger.snapshot(f"{RUN_ID}-root")["run"]["usage"]
    assert usage["estimated_cost_usd"] <= 1.0
    assert usage["total_tokens"] <= 1000
    assert usage["tool_calls"] <= 10
    snapshot = TaskBoardStore(store, budget_ledger=ledger).snapshot(RUN_ID)
    assert all(not lease.is_active for lease in snapshot.leases)
    assert all(
        lease.reservation_status.value in {"none", "released"}
        for lease in snapshot.leases
    )


def test_pause_stops_new_leases_and_releases_active_intent_for_resume(
    tmp_path: Path,
) -> None:
    tools = FakeProbeTools(_capabilities())
    model = FakeTaskSolvingModel(intents=_plan(2))
    task = _task(
        evaluator_required=False,
        config={
            "max_worker_steps": 4,
            "max_workers_per_task": 1,
        },
    )
    kernel_holder: dict[str, AgentKernel] = {}

    def control(_run_id: str, _step: int) -> str | None:
        return "pause" if tools.finished_event.is_set() else None

    kernel, store, _evidence = _kernel(
        tmp_path,
        task,
        model,
        tools,
        control_check=control,
    )
    kernel_holder["kernel"] = kernel

    result = kernel.run(task, run_id=RUN_ID)
    snapshot = TaskBoardStore(store).snapshot(RUN_ID)

    assert result.status is RunStatus.PAUSED
    assert len(snapshot.intents) == 2
    assert len(snapshot.leases) == 1
    assert all(not intent.is_terminal for intent in snapshot.intents)
    assert all(not lease.is_active for lease in snapshot.leases)
    assert store.run_row(RUN_ID)["status"] == RunStatus.PAUSED.value


def test_cancel_revokes_active_lease_and_leaves_no_nonterminal_intent(
    tmp_path: Path,
) -> None:
    tools = FakeProbeTools(_capabilities())
    model = FakeTaskSolvingModel(intents=_plan(2))
    task = _task(
        evaluator_required=False,
        config={
            "max_worker_steps": 4,
            "max_workers_per_task": 1,
        },
    )

    def control(_run_id: str, _step: int) -> str | None:
        return "cancel" if tools.finished_event.is_set() else None

    kernel, store, _evidence = _kernel(
        tmp_path,
        task,
        model,
        tools,
        control_check=control,
    )

    result = kernel.run(task, run_id=RUN_ID)
    snapshot = TaskBoardStore(store).snapshot(RUN_ID)

    assert result.status is RunStatus.CANCELLED
    assert len(snapshot.intents) == 2
    assert all(intent.is_terminal for intent in snapshot.intents)
    assert all(not lease.is_active for lease in snapshot.leases)


def test_read_only_lease_rejects_mutating_tool_before_execution(
    tmp_path: Path,
) -> None:
    tools = FakeProbeTools(_capabilities())
    model = FakeTaskSolvingModel(
        intents=_plan(1, effect_class="read_only"),
        tool_id="fixture.mutate",
    )
    task = _task(evaluator_required=False, config={"max_worker_steps": 3})
    kernel, store, _evidence = _kernel(tmp_path, task, model, tools)

    kernel.run(task, run_id=RUN_ID)

    assert tools.executions == 0
    blocked_events = [
        event
        for event in store.events(RUN_ID)
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and event.payload.get("observation", {}).get("status") == "blocked"
    ]
    assert blocked_events


def test_worker_receives_bounded_intent_projection_and_steer(
    tmp_path: Path,
) -> None:
    task = _task(
        evaluator_required=False,
        config={
            "max_worker_steps": 3,
            "worker_projection_max_facts": 2,
            "worker_projection_max_hints": 1,
            "worker_projection_max_traces": 1,
        },
    )
    tools = FakeProbeTools(_capabilities())
    model = FakeTaskSolvingModel(intents=_plan(1))
    kernel, store, _evidence = _kernel(tmp_path, task, model, tools)
    board = TaskBoardStore(store)
    board.apply(
        RUN_ID,
        CreateTaskGoal(
            goal_id="goal-seeded",
            title="Seeded goal",
            description="Exercise bounded worker projection.",
            scope_targets=(TARGET,),
            acceptance_conditions=("fixture objective verified",),
        ),
        actor="planner",
    )
    for index in range(5):
        board.apply(
            RUN_ID,
            RecordTaskFact(
                fact_id=f"fact-{index}",
                trust_level=TaskFactTrustLevel.OBSERVED_FACT,
                kind="fixture",
                summary=(
                    "Observed fixture fact 4. password=do-not-leak"
                    if index == 4
                    else f"Observed fixture fact {index}."
                ),
                normalized_value={"index": index},
                target=TARGET,
                target_generation=1,
                observation_id=f"seed-obs-{index}",
                evidence_ids=(f"seed-evidence-{index}",),
                 artifact_refs=(
                    (f"artifact-seed-{index}",)
                    if index >= 3
                    else ()
                 ),
                source_capability="fixture.probe",
            ),
            actor="platform",
        )
    for index in range(3):
        board.apply(
            RUN_ID,
            QueueTaskSteer(
                hint_id=f"steer-{index}",
                source="operator",
                message=f"Operator steer {index}",
                scope="run",
                intent_id="",
                target_generation=1,
            ),
            actor="operator",
        )

    kernel.run(task, run_id=RUN_ID)

    assert model.worker_contexts
    worker_context = model.worker_contexts[0]
    assert len(worker_context.workboard.verified_facts) <= 2
    guidance_text = "\n".join(worker_context.guidance)
    assert "Operator steer 2" in guidance_text
    assert "Operator steer 0" not in guidance_text
    assert {
        item.get("artifact_ref")
        for item in worker_context.evidence_pointers
    } == {"artifact-seed-3", "artifact-seed-4"}
    assert all(
        "artifact_id" not in item
        for item in worker_context.evidence_pointers
    )
    assert worker_context.workboard.evidence_pointer_count == 2
    assert "never invent one" in guidance_text
    assert "do-not-leak" not in json.dumps(
        worker_context.evidence_pointers,
        ensure_ascii=False,
    )


def test_task_solving_harness_recovers_suspect_lease_before_redispatch(
    tmp_path: Path,
) -> None:
    task = _task(
        evaluator_required=False,
        config={
            "max_worker_steps": 3,
            "max_attempts_per_intent": 2,
        },
    )
    store = RuntimeV3SQLiteStore(tmp_path / "task-solving.sqlite3")
    store.create_run(RUN_ID, task)
    store.append_event(
        RUN_ID,
        RunEventType.RUN_STARTED,
        {"status": "running"},
        idempotency_key="seed-running",
    )
    run_lease = store.acquire_lease(RUN_ID, "seed-run-owner", ttl_seconds=60)
    board = TaskBoardStore(store)
    board.apply(
        RUN_ID,
        CreateTaskGoal(
            goal_id="goal-recovery",
            title="Recovery goal",
            description="Recover an active lease left by a crashed worker.",
            scope_targets=(TARGET,),
            acceptance_conditions=("fixture objective verified",),
        ),
        actor="planner",
    )
    board.apply(
        RUN_ID,
        ProposeTaskIntent(
            intent_id="intent-recovery",
            goal_id="goal-recovery",
            title="Recovered probe branch",
            hypothesis="Continue the previously leased fixture branch.",
            target=TARGET,
            target_generation=1,
            effect_class=EffectClass.READ_ONLY,
            prerequisites=(),
            depends_on_intent_ids=(),
            requested_budget=TaskBudget(),
            priority=50,
        ),
        actor="planner",
    )
    leased = board.apply(
        RUN_ID,
        LeaseTaskIntent(
            intent_id="intent-recovery",
            worker_instance_id="crashed-worker",
        ),
        actor="dispatcher",
    )
    assert leased.events
    store.release_lease(run_lease)
    tools = FakeProbeTools(_capabilities())
    model = FakeTaskSolvingModel(intents=[])
    kernel = AgentKernel(
        model=model,
        tools=tools,
        capabilities=_capabilities(),
        event_store=store,
        evidence_ledger=EvidenceLedger(),
        max_steps=6,
        context_builder=RuntimeV3ContextBuilder(),
    )

    result = kernel.run(task, run_id=RUN_ID)
    snapshot = TaskBoardStore(store).snapshot(RUN_ID)

    assert result.status is not RunStatus.FAILED
    recovered = next(
        intent for intent in snapshot.intents if intent.intent_id == "intent-recovery"
    )
    assert recovered.attempts >= 2
    assert recovered.fencing_token >= 2
    assert all(not lease.is_active for lease in snapshot.leases)


def test_unreconciled_reservation_that_no_longer_fits_fails_closed(
    tmp_path: Path,
) -> None:
    task = _task(
        evaluator_required=False,
        config={
            "max_worker_steps": 3,
            "max_attempts_per_intent": 2,
            "max_single_intent_budget_ratio": 1.0,
        },
    )
    store = RuntimeV3SQLiteStore(tmp_path / "task-solving.sqlite3")
    store.create_run(RUN_ID, task)
    store.append_event(
        RUN_ID,
        RunEventType.RUN_STARTED,
        {"status": "running"},
        idempotency_key="seed-running",
    )
    run_lease = store.acquire_lease(RUN_ID, "seed-run-owner", ttl_seconds=60)
    large_ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(max_cost_usd=1.0),
        root_instance_id=f"{RUN_ID}-root",
    )
    large_ledger.register_instance("crashed-worker")
    board = TaskBoardStore(store, budget_ledger=large_ledger)
    board.apply(
        RUN_ID,
        CreateTaskGoal(
            goal_id="goal-reserved",
            title="Reserved recovery goal",
            description="Recover a large unknown usage reservation.",
            scope_targets=(TARGET,),
            acceptance_conditions=("fixture objective verified",),
        ),
        actor="planner",
    )
    board.apply(
        RUN_ID,
        ProposeTaskIntent(
            intent_id="intent-reserved",
            goal_id="goal-reserved",
            title="Previously leased branch",
            hypothesis="Continue only if its orphaned reservation can be restored.",
            target=TARGET,
            target_generation=1,
            effect_class=EffectClass.READ_ONLY,
            prerequisites=(),
            depends_on_intent_ids=(),
            requested_budget=TaskBudget(cost_usd=0.8),
            priority=50,
        ),
        actor="planner",
    )
    leased = board.apply(
        RUN_ID,
        LeaseTaskIntent(
            intent_id="intent-reserved",
            worker_instance_id="crashed-worker",
            budget_grant=TaskBudget(cost_usd=0.8),
        ),
        actor="dispatcher",
    )
    assert leased.events
    store.release_lease(run_lease)

    smaller_ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(max_cost_usd=0.5),
        root_instance_id=f"{RUN_ID}-root",
    )
    tools = FakeProbeTools(_capabilities())
    kernel = AgentKernel(
        model=FakeTaskSolvingModel(intents=_plan(1)),
        tools=tools,
        capabilities=_capabilities(),
        event_store=store,
        evidence_ledger=EvidenceLedger(),
        max_steps=6,
        context_builder=RuntimeV3ContextBuilder(),
        execution_budget=smaller_ledger,
    )

    result = kernel.run(task, run_id=RUN_ID)
    recovered_board = TaskBoardStore(
        store,
        budget_ledger=smaller_ledger,
    )
    snapshot = recovered_board.snapshot(RUN_ID)

    assert result.status is RunStatus.PARTIAL
    assert result.reason is TerminationReason.BUDGET_EXHAUSTED
    assert tools.executions == 0
    assert all(not lease.is_active for lease in snapshot.leases)
    assert all(intent.is_terminal for intent in snapshot.intents)
    assert recovered_board.metrics(RUN_ID).unreconciled_reservation_count == 1


def test_worker_construction_failure_settles_lease_instead_of_leaking(
    tmp_path: Path,
    monkeypatch,
) -> None:
    task = _task(
        evaluator_required=False,
        config={
            "max_worker_steps": 3,
            "max_workers_per_task": 1,
        },
    )
    tools = FakeProbeTools(_capabilities())
    model = FakeTaskSolvingModel(intents=_plan(1))
    kernel, store, _evidence = _kernel(tmp_path, task, model, tools)

    from agent.kernel import kernel as kernel_module

    def fail_worker_construction(*_args, **_kwargs):
        raise RuntimeError("fixture Worker construction failure")

    monkeypatch.setattr(kernel_module, "AgentKernel", fail_worker_construction)

    result = kernel.run(task, run_id=RUN_ID)
    snapshot = TaskBoardStore(store).snapshot(RUN_ID)

    assert result.status is RunStatus.PARTIAL
    assert result.reason is TerminationReason.PLATFORM_FAILED
    assert tools.executions == 0
    assert snapshot.worker_traces
    assert all(not lease.is_active for lease in snapshot.leases)
    assert all(intent.is_terminal for intent in snapshot.intents)
    assert "fixture Worker construction failure" in snapshot.worker_traces[0].summary


def test_exhausted_auxiliary_budget_falls_back_to_deterministic_worker(
    tmp_path: Path,
) -> None:
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(
            max_cost_usd=1.0,
            max_total_tokens=10_000,
            max_uncached_tokens=8_000,
        ),
        root_instance_id=f"{RUN_ID}-root",
    )
    tools = FakeProbeTools(_capabilities())
    model = OverAuxiliaryCapPlannerModel(intents=_plan(1))
    task = _task(evaluator_required=False)
    kernel, store, _evidence = _kernel(
        tmp_path,
        task,
        model,
        tools,
        ledger=ledger,
    )

    result = kernel.run(task, run_id=RUN_ID)
    snapshot = TaskBoardStore(
        store,
        budget_ledger=ledger,
    ).snapshot(RUN_ID)

    assert result.status is RunStatus.PARTIAL
    assert result.reason is TerminationReason.MODEL_FINISHED
    assert model.planner_calls == 0
    assert tools.executions == 1
    assert snapshot.goals
    assert snapshot.intents
    assert all(not lease.is_active for lease in snapshot.leases)
    assert all(intent.is_terminal for intent in snapshot.intents)


def test_planner_rewakes_after_worker_trace_instead_of_draining_stale_plan(
    tmp_path: Path,
) -> None:
    tools = FakeProbeTools(_capabilities())
    model = FakeTaskSolvingModel(
        intents=[],
        worker_cost_usd=0.001,
        planner_cost_usd=0.001,
    )
    model.plans = [
        _plan(1, titles=["Initial direction"]),
        _plan(1, titles=["Trace-informed follow-up"]),
        [],
    ]
    task = _task(
        evaluator_required=False,
        config={
            "max_worker_steps": 2,
            "max_workers_per_task": 1,
            "max_planner_rounds": 4,
        },
    )
    kernel, store, _evidence = _kernel(tmp_path, task, model, tools)

    kernel.run(task, run_id=RUN_ID)
    snapshot = TaskBoardStore(store).snapshot(RUN_ID)

    assert model.planner_calls >= 2
    assert [intent.title for intent in snapshot.intents] == [
        "Initial direction",
        "Trace-informed follow-up",
    ]
    assert snapshot.worker_traces
    assert all(not lease.is_active for lease in snapshot.leases)


def test_planner_provider_failure_is_durable_and_keeps_terminal_cause(
    tmp_path: Path,
) -> None:
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(max_cost_usd=1.0),
        root_instance_id=f"{RUN_ID}-root",
    )
    tools = FakeProbeTools(_capabilities())
    model = FailingPlannerModel(intents=_plan(1))
    task = _task(evaluator_required=False)
    kernel, store, _evidence = _kernel(
        tmp_path,
        task,
        model,
        tools,
        ledger=ledger,
    )

    result = kernel.run(task, run_id=RUN_ID)
    planner_errors = [
        event
        for event in store.events(RUN_ID)
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and isinstance(event.payload.get("observation"), dict)
        and event.payload["observation"].get("payload", {}).get("planner") is True
    ]

    assert result.status is RunStatus.PARTIAL
    assert result.reason is TerminationReason.PROVIDER_FAILED
    assert len(planner_errors) == 1
    assert planner_errors[0].payload["observation"]["kind"] == "provider_error"
    assert (
        planner_errors[0].payload["observation"]["payload"]["usage"][
            "estimated_cost_usd"
        ]
        == 0.002
    )
    assert ledger.snapshot(f"{RUN_ID}-root")["run"]["usage"][
        "estimated_cost_usd"
    ] == 0.002
    assert tools.executions == 0


def test_dispatcher_exposes_budget_denial_separately_from_platform_failure() -> None:
    task = _task(evaluator_required=False)
    intent = TaskIntent(
        run_id=RUN_ID,
        intent_id="intent-budget-denied",
        goal_id="goal-budget-denied",
        title="Bounded branch",
        hypothesis="Exercise a rejected TaskBoard budget reservation.",
        target=TARGET,
        effect_class=TaskEffectClass.READ_ONLY,
        priority=50,
    )
    snapshot = TaskBoardSnapshot(
        run_id=RUN_ID,
        task_solving_enabled=True,
        intents=(intent,),
    )

    class Board:
        def apply(self, *_args, **_kwargs):
            raise TaskBudgetConflict("fixture reservation denied")

    class Budget:
        def below_single_worker_threshold(self) -> bool:
            return False

        def grant_for_intent(self, *_args, **_kwargs) -> TaskBudget:
            return TaskBudget(cost_usd=0.01, wall_seconds=60)

        def register_worker(self, *_args, **_kwargs) -> None:
            return None

    dispatcher = TaskDispatcher(
        board=Board(),
        budget=Budget(),
        config=task.task_solving_config,
        run_id=RUN_ID,
    )

    outcome = dispatcher.dispatch(snapshot, remaining_steps=4)

    assert outcome.leased == ()
    assert outcome.budget_denied is True
    assert "fixture reservation denied" in outcome.failures[0]


def test_task_adapter_metadata_is_the_headless_enable_surface() -> None:
    adapter = TaskAdapterSpec(
        adapter_id="fixture-adapter",
        task_type="general",
        objective="Enable task solving from declarative task metadata.",
        target=TARGET,
        target_mode=AdapterTargetMode.FIXED,
        outcome_contract=OutcomeContract(
            outcome_id="fixture-adapter-outcome",
            kind=OutcomeKind.OBJECTIVE,
        ),
        metadata={
            "task_solving": {
                "schema_version": TASK_SOLVING_SCHEMA_VERSION,
                "enabled": True,
                "max_workers_per_task": 2,
            }
        },
    )

    task = adapter.compile_task(task_id="fixture-compiled")

    assert task.task_solving_enabled is True
    assert task.task_solving_config is not None
    assert task.task_solving_config.max_workers_per_task == 2
