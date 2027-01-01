from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from netsec_runtime_v3_contracts import (
    CancelTaskIntent,
    CreateTaskGoal,
    ExpireTaskLeases,
    ProposeTaskIntent,
    ReconcileTargetGeneration,
    RevokeTaskLease,
    RunStatus,
    SetTaskConstraints,
    TaskBoardSnapshot,
    TaskConstraint,
    TaskEffectClass,
    TaskGoalStatus,
    TaskLeaseStatus,
    TaskReservationStatus,
    TaskSpec,
    TerminationReason,
)

from agent.harness.task_solving_budget import (
    PlannerBudgetExhausted,
    TaskSolvingBudget,
)
from agent.harness.task_solving_dispatcher import (
    DispatchOutcome,
    TaskDispatcher,
)
from agent.harness.task_solving_models import (
    PlannedTaskIntent,
    TaskSolvingOutcome,
    WorkerExecutionResult,
)
from agent.harness.task_solving_planner import (
    TaskPlanner,
    TaskPlannerProtocolError,
    planned_intent_id,
    planner_state_signature,
)
from agent.harness.task_solving_runtime import (
    SharedProviderGate,
    TaskSolvingControlState,
)
from agent.harness.task_solving_worker import (
    TaskWorkerRunner,
    persist_worker_outcome,
)
from agent.kernel.execution_budget import ExecutionBudgetReservationError
from agent.kernel.errors import (
    DeadlineExceededError,
    ModelProtocolError,
    ProviderUnavailableError,
)
from agent.runtime import TaskBoardStore
from agent.runtime.event_store import EventStoreError


def _scope_targets(task: TaskSpec) -> tuple[str, ...]:
    raw = task.metadata.get("scope_targets")
    values = [task.target, *task.resource_scope_targets]
    if isinstance(raw, (list, tuple)):
        values.extend(str(item) for item in raw)
    return tuple(
        dict.fromkeys(item.strip() for item in values if str(item or "").strip())
    )


def _dedupe_observations(
    existing: list,
    incoming: tuple,
) -> None:
    known = {item.observation_id for item in existing}
    for observation in incoming:
        if observation.observation_id in known:
            continue
        existing.append(observation)
        known.add(observation.observation_id)


class TaskSolvingHarness:
    """Planner-Dispatcher-Worker orchestration over one durable Run."""

    def __init__(self, kernel: Any) -> None:
        self.kernel = kernel

    def run(
        self,
        task: TaskSpec,
        *,
        run_id: str,
        restore_observations=(),
        latest_evaluator=None,
        start_step: int = 0,
    ) -> TaskSolvingOutcome:
        del latest_evaluator
        config = task.task_solving_config
        if config is None or not config.enabled:
            raise EventStoreError("task solving is disabled for this Run")
        if self.kernel.event_store is None:
            raise EventStoreError(
                "task solving requires the durable Runtime V3 SQLite store"
            )
        if self.kernel.lease is None:
            raise EventStoreError("task solving requires an active parent Run lease")
        self.board = TaskBoardStore(
            self.kernel.event_store,
            budget_ledger=self.kernel.execution_budget,
        )
        self.budget = TaskSolvingBudget(
            task=task,
            run_id=run_id,
            ledger=self.kernel.execution_budget,
            config=config,
            event_store=self.kernel.event_store,
        )
        self.gate = SharedProviderGate()
        self.control = TaskSolvingControlState()
        self.run_id = run_id
        self.task = task
        self.config = config
        self.parent_instance_id = str(task.agent_instance_id or f"{run_id}-root")
        self.parent_capabilities = tuple(self.kernel._capabilities_for_task(task))
        self.dispatcher = TaskDispatcher(
            board=self.board,
            budget=self.budget,
            config=config,
            run_id=run_id,
        )
        self.planner = TaskPlanner(
            model=self.kernel.model,
            gate=self.gate,
            budget=self.budget,
            config=config,
            parent_task=task,
            capabilities=self.parent_capabilities,
            run_id=run_id,
            write_event=self._write_planner_event,
        )
        self.worker_runner = TaskWorkerRunner(
            kernel=self.kernel,
            board=self.board,
            budget=self.budget,
            config=config,
            gate=self.gate,
            parent_task=task,
            parent_capabilities=self.parent_capabilities,
            run_id=run_id,
            parent_instance_id=self.parent_instance_id,
            run_lease=self.kernel.lease,
            parent_control_check=self.kernel.control_check,
            control_state=self.control,
        )
        observations = list(restore_observations)
        steps_used = max(0, int(start_step))
        planner_rounds = 0
        last_plan_signature = ""
        last_failure_hint: TerminationReason | None = None
        needs_replanning = True

        snapshot = self.board.snapshot(run_id)
        snapshot, _recovered = self._recover_suspect_leases(snapshot)
        try:
            self._restore_unreconciled_reservations(snapshot)
        except ExecutionBudgetReservationError:
            return self._terminal_partial(
                TerminationReason.BUDGET_EXHAUSTED,
                steps_used,
                observations,
            )
        snapshot, goal_id = self._ensure_bootstrap(snapshot)
        while True:
            parent_control = self._parent_control(steps_used)
            if parent_control == "cancel":
                return self._finish_partial_or_cancel(
                    status=RunStatus.CANCELLED,
                    reason=TerminationReason.CANCELLED,
                    steps_used=steps_used,
                    observations=observations,
                )
            if parent_control == "pause":
                self._settle_remaining_active_leases("run_paused")
                self._refresh_parent_evidence()
                return TaskSolvingOutcome(
                    status=RunStatus.PAUSED,
                    reason=TerminationReason.AWAITING_USER,
                    step=steps_used,
                    observations=tuple(observations),
                )

            snapshot = self._reconcile_target_generation()
            ready = self.dispatcher.ready_intents(snapshot)
            if ready and not needs_replanning:
                remaining_steps = max(0, self.kernel.max_steps - steps_used)
                if remaining_steps <= 0:
                    return self._terminal_partial(
                        TerminationReason.BUDGET_EXHAUSTED,
                        steps_used,
                        observations,
                    )
                dispatch = self.dispatcher.dispatch(
                    snapshot,
                    remaining_steps=remaining_steps,
                )
                if not dispatch.leased:
                    reason = (
                        TerminationReason.BUDGET_EXHAUSTED
                        if dispatch.budget_denied or self._budget_exhausted()
                        else TerminationReason.PLATFORM_FAILED
                    )
                    return self._terminal_partial(
                        reason,
                        steps_used,
                        observations,
                    )
                batch, winner, batch_steps = self._run_batch(
                    dispatch,
                    observations,
                )
                steps_used = min(
                    self.kernel.max_steps,
                    steps_used + batch_steps,
                )
                if winner is not None:
                    self._shutdown_board("task_completed")
                    self._refresh_parent_evidence()
                    return TaskSolvingOutcome(
                        status=RunStatus.SUCCEEDED,
                        reason=winner.reason,
                        step=steps_used,
                        observations=tuple(observations),
                        answer=winner.answer,
                        latest_evaluator=winner.latest_evaluator,
                    )
                failure = next(
                    (
                        item.reason
                        for item in batch
                        if item.status is RunStatus.FAILED
                        or item.reason
                        in {
                            TerminationReason.PROVIDER_FAILED,
                            TerminationReason.DEADLINE_EXCEEDED,
                        }
                    ),
                    None,
                )
                if failure is not None:
                    last_failure_hint = failure
                parent_control = self._parent_control(steps_used)
                if parent_control == "cancel" or self.control.requested() == "cancel":
                    if not self.control.success_stop_requested:
                        return self._finish_partial_or_cancel(
                            status=RunStatus.CANCELLED,
                            reason=TerminationReason.CANCELLED,
                            steps_used=steps_used,
                            observations=observations,
                        )
                evaluator_pending = next(
                    (
                        item
                        for item in batch
                        if item.reason is TerminationReason.EVALUATOR_PENDING
                    ),
                    None,
                )
                if evaluator_pending is not None:
                    self._settle_remaining_active_leases("evaluator_pending")
                    self._refresh_parent_evidence()
                    return TaskSolvingOutcome(
                        status=RunStatus.PAUSED,
                        reason=TerminationReason.EVALUATOR_PENDING,
                        step=steps_used,
                        observations=tuple(observations),
                        latest_evaluator=evaluator_pending.latest_evaluator,
                    )
                if parent_control == "pause" or self.control.requested() == "pause":
                    self._settle_remaining_active_leases("run_paused")
                    self._refresh_parent_evidence()
                    return TaskSolvingOutcome(
                        status=RunStatus.PAUSED,
                        reason=TerminationReason.AWAITING_USER,
                        step=steps_used,
                        observations=tuple(observations),
                    )
                # Worker traces and yielded/failed Intents changed the durable
                # TaskBoard. Let the Planner re-evaluate priority before
                # mechanically draining a stale initial plan.
                needs_replanning = True
                continue

            remaining_steps = max(0, self.kernel.max_steps - steps_used)
            if remaining_steps <= 0:
                return self._terminal_partial(
                    TerminationReason.BUDGET_EXHAUSTED,
                    steps_used,
                    observations,
                )
            signature = planner_state_signature(snapshot)
            if (
                planner_rounds >= self.config.max_planner_rounds
                or signature == last_plan_signature
            ):
                if ready:
                    needs_replanning = False
                    continue
                reason = (
                    TerminationReason.BUDGET_EXHAUSTED
                    if self._budget_exhausted()
                    else last_failure_hint or TerminationReason.MODEL_FINISHED
                )
                return self._terminal_partial(
                    reason,
                    steps_used,
                    observations,
                )
            target_generation = (
                self.board.current_target_generation(run_id, task.target)
                if task.target
                else 1
            )
            plan_revision = self.kernel.event_store.latest_sequence(run_id)
            request = self.planner.prepare(
                snapshot,
                step=steps_used,
                remaining_steps=remaining_steps,
                target_generation=target_generation,
            )
            planner_call_made = True
            try:
                planned = self.planner.plan(
                    request,
                    target_generation=target_generation,
                    plan_revision=plan_revision,
                )
            except PlannerBudgetExhausted:
                # The auxiliary reserve must never make a solvable task dead
                # on arrival. Deterministic bootstrap/continuing policy uses
                # Workers under the solving budget; it cannot borrow auxiliary
                # money or pretend a Planner model call happened.
                planned = ()
                planner_call_made = False
            except ProviderUnavailableError:
                return self._terminal_partial(
                    TerminationReason.PROVIDER_FAILED,
                    steps_used,
                    observations,
                )
            except DeadlineExceededError:
                return self._terminal_partial(
                    TerminationReason.DEADLINE_EXCEEDED,
                    steps_used,
                    observations,
                )
            except (
                TaskPlannerProtocolError,
                ModelProtocolError,
                ValueError,
            ):
                planned = ()
            if planner_call_made:
                steps_used = min(self.kernel.max_steps, steps_used + 1)
            planner_rounds += 1
            last_plan_signature = signature
            needs_replanning = False
            if not planned and self._bootstrap_intent_allowed(snapshot):
                planned = (
                    PlannedTaskIntent(
                        intent_id=planned_intent_id(
                            run_id=run_id,
                            task_id=task.task_id,
                            title="Establish initial target observations",
                            hypothesis=(
                                "Collect bounded current-generation evidence "
                                "from the authorized target before selecting a "
                                "deeper direction."
                            ),
                            target_generation=target_generation,
                            plan_revision=plan_revision,
                        ),
                        title="Establish initial target observations",
                        hypothesis=(
                            "Collect bounded current-generation evidence from "
                            "the authorized target before selecting a deeper "
                            "direction."
                        ),
                        effect_class=TaskEffectClass.UNKNOWN,
                        priority=50,
                        depends_on_intent_ids=(),
                    ),
                )
            if not planned:
                continue
            self._propose_intents(
                planned,
                goal_id=goal_id,
                target=task.target,
                target_generation=target_generation,
            )

    def _parent_control(self, step: int) -> str | None:
        checker = self.kernel.control_check
        if checker is None:
            return None
        return checker(self.run_id, step)

    def _write_planner_event(
        self,
        event_type,
        payload,
        idempotency_key: str,
    ) -> None:
        self.kernel._append_event(
            self.run_id,
            event_type,
            payload,
            actor="model",
            idempotency_key=idempotency_key,
        )

    def _budget_exhausted(self) -> bool:
        ledger = self.kernel.execution_budget
        if ledger is None:
            return False
        if ledger.check(self.parent_instance_id) is not None:
            return True
        remaining = ledger.remaining(self.parent_instance_id)
        return any(
            value is not None and float(value) <= 0.0 for value in remaining.values()
        )

    def _recover_suspect_leases(
        self,
        snapshot: TaskBoardSnapshot,
    ) -> tuple[TaskBoardSnapshot, bool]:
        active = [lease for lease in snapshot.leases if lease.is_active]
        if not active:
            return snapshot, False
        self.board.apply(
            self.run_id,
            ExpireTaskLeases(
                recovery_id=(
                    f"restart:{self.kernel.event_store.latest_sequence(self.run_id)}"
                ),
                force=True,
                reconciled_usage_by_lease=self._reconciled_usage_map(active),
            ),
            actor="dispatcher",
        )
        return self.board.snapshot(self.run_id), True

    def _reconciled_usage_map(self, leases) -> dict:
        reconciled = {}
        for lease in leases:
            usage = self.budget.reconciled_usage_for_worker(
                lease.worker_instance_id,
                wall_seconds=0,
            )
            if usage is not None:
                reconciled[lease.lease_id] = usage
        return reconciled

    def _restore_unreconciled_reservations(
        self,
        snapshot: TaskBoardSnapshot,
    ) -> None:
        for lease in snapshot.leases:
            if lease.reservation_status is not TaskReservationStatus.UNRECONCILED:
                continue
            self.budget.restore_unreconciled_reservation(lease)

    def _ensure_bootstrap(
        self,
        snapshot: TaskBoardSnapshot,
    ) -> tuple[TaskBoardSnapshot, str]:
        scope = _scope_targets(self.task)
        if not snapshot.goals:
            goal_id = "goal-" + planned_intent_id(
                run_id=self.run_id,
                task_id=self.task.task_id,
                title=self.task.task_id,
                hypothesis=self.task.objective,
                target_generation=1,
                plan_revision=0,
            ).removeprefix("intent-")
            outcome = self.task.outcome_contract
            acceptance = (
                tuple(outcome.success_conditions)
                if outcome is not None and outcome.success_conditions
                else ("Complete the authorized objective with verified evidence.",)
            )
            self.board.apply(
                self.run_id,
                CreateTaskGoal(
                    goal_id=goal_id,
                    title=(self.task.task_id or "Authorized task")[:300],
                    description=(self.task.objective or "Authorized task")[:4000],
                    scope_targets=scope,
                    acceptance_conditions=acceptance,
                ),
                actor="planner",
            )
            snapshot = self.board.snapshot(self.run_id)
        active_goal = next(
            (goal for goal in snapshot.goals if goal.status is TaskGoalStatus.ACTIVE),
            snapshot.goals[0],
        )
        if not active_goal.constraints_locked:
            constraints = (
                TaskConstraint(
                    constraint_id="scope",
                    kind="scope",
                    statement=("Stay within the frozen TaskSpec target scope."),
                ),
                TaskConstraint(
                    constraint_id="model",
                    kind="model",
                    statement=("Use only the configured model and provider route."),
                ),
                TaskConstraint(
                    constraint_id="budget",
                    kind="budget",
                    statement=(
                        "Do not exceed the shared Run, Intent or Worker budgets."
                    ),
                ),
                TaskConstraint(
                    constraint_id="target-generation",
                    kind="target",
                    statement=(
                        "Use only facts and leases bound to the current target "
                        "generation."
                    ),
                ),
            )
            self.board.apply(
                self.run_id,
                SetTaskConstraints(
                    goal_id=active_goal.goal_id,
                    constraints=constraints,
                ),
                actor="operator",
            )
            snapshot = self.board.snapshot(self.run_id)
        return snapshot, active_goal.goal_id

    def _reconcile_target_generation(self) -> TaskBoardSnapshot:
        snapshot = self.board.snapshot(self.run_id)
        for target in snapshot.target_generations:
            if not target:
                continue
            current = self.board.current_target_generation(
                self.run_id,
                target,
            )
            has_stale_fact = any(
                not fact.stale
                and fact.target == target
                and fact.target_generation != current
                for fact in snapshot.facts
            )
            has_stale_lease = any(
                lease.is_active
                and lease.target == target
                and lease.target_generation != current
                for lease in snapshot.leases
            )
            if has_stale_fact or has_stale_lease:
                self.board.apply(
                    self.run_id,
                    ReconcileTargetGeneration(target=target),
                    actor="dispatcher",
                )
                snapshot = self.board.snapshot(self.run_id)
        return snapshot

    def _bootstrap_intent_allowed(self, snapshot: TaskBoardSnapshot) -> bool:
        has_fact = any(
            fact.trust_level.value in {"ObservedFact", "DerivedFact"} and not fact.stale
            for fact in snapshot.facts
        )
        return not snapshot.intents and not has_fact

    def _propose_intents(
        self,
        planned: tuple[PlannedTaskIntent, ...],
        *,
        goal_id: str,
        target: str,
        target_generation: int,
    ) -> None:
        requested_budget = self.budget.requested_intent_budget()
        for item in planned:
            try:
                self.board.apply(
                    self.run_id,
                    ProposeTaskIntent(
                        intent_id=item.intent_id,
                        goal_id=goal_id,
                        title=item.title,
                        hypothesis=item.hypothesis,
                        target=target,
                        target_generation=target_generation,
                        effect_class=item.effect_class,
                        prerequisites=(),
                        depends_on_intent_ids=item.depends_on_intent_ids,
                        requested_budget=requested_budget,
                        priority=item.priority,
                    ),
                    actor="planner",
                )
            except EventStoreError:
                continue

    def _run_batch(
        self,
        dispatch: DispatchOutcome,
        observations: list,
    ) -> tuple[
        tuple[WorkerExecutionResult, ...],
        WorkerExecutionResult | None,
        int,
    ]:
        leased_items = dispatch.leased
        processed: list[WorkerExecutionResult] = []
        winner: WorkerExecutionResult | None = None
        if len(leased_items) == 1:
            result = self.worker_runner.execute(leased_items[0])
            winner_ref = {"winner": None}
            self._process_worker_result(
                result,
                observations,
                winner_ref,
            )
            winner = winner_ref["winner"]
            processed.append(result)
            return (
                tuple(processed),
                winner,
                max(1, result.step + 1),
            )

        winner_ref: dict[str, WorkerExecutionResult | None] = {"winner": None}
        with ThreadPoolExecutor(
            max_workers=len(leased_items),
            thread_name_prefix=f"task-solving-{self.run_id}",
        ) as pool:
            futures = {
                pool.submit(self.worker_runner.execute, item): item
                for item in leased_items
            }
            for future in as_completed(futures):
                result = future.result()
                self._process_worker_result(
                    result,
                    observations,
                    winner_ref,
                )
                if winner_ref["winner"] is not None:
                    self.control.request_success_stop()
                processed.append(result)
        winner = winner_ref["winner"]
        steps = min(
            max(1, self.kernel.max_steps),
            sum(max(1, item.step + 1) for item in processed),
        )
        return tuple(processed), winner, steps

    def _process_worker_result(
        self,
        result: WorkerExecutionResult,
        observations: list,
        winner_ref: dict[str, WorkerExecutionResult | None],
    ) -> None:
        _dedupe_observations(observations, result.observations)
        writeback = persist_worker_outcome(
            board=self.board,
            run_id=self.run_id,
            config=self.config,
            result=result,
        )
        if result.reason is TerminationReason.EVALUATOR_PENDING:
            self.control.request_pause()
        if writeback.success_verified and winner_ref["winner"] is None:
            winner_ref["winner"] = result

    def _settle_remaining_active_leases(self, reason: str) -> None:
        snapshot = self.board.snapshot(self.run_id)
        active = [lease for lease in snapshot.leases if lease.is_active]
        for lease in active:
            usage = self.budget.reconciled_usage_for_worker(
                lease.worker_instance_id,
                wall_seconds=0,
            )
            try:
                self.board.apply(
                    self.run_id,
                    RevokeTaskLease(
                        lease_id=lease.lease_id,
                        reason=reason,
                        reconciled_usage=usage,
                    ),
                    actor="dispatcher",
                )
            except EventStoreError:
                continue

    def _shutdown_board(self, reason: str) -> None:
        self._settle_remaining_active_leases(reason)
        snapshot = self.board.snapshot(self.run_id)
        for intent in snapshot.intents:
            if intent.is_terminal:
                continue
            active = [
                lease
                for lease in snapshot.leases
                if lease.intent_id == intent.intent_id
                and lease.status is TaskLeaseStatus.ACTIVE
            ]
            try:
                self.board.apply(
                    self.run_id,
                    CancelTaskIntent(
                        intent_id=intent.intent_id,
                        reason=reason,
                        reconciled_usage_by_lease=self._reconciled_usage_map(active),
                    ),
                    actor="dispatcher",
                )
            except EventStoreError:
                continue

    def _terminal_partial(
        self,
        reason: TerminationReason,
        steps_used: int,
        observations: list,
    ) -> TaskSolvingOutcome:
        self._shutdown_board(reason.value)
        self._refresh_parent_evidence()
        return TaskSolvingOutcome(
            status=RunStatus.PARTIAL,
            reason=reason,
            step=steps_used,
            observations=tuple(observations),
        )

    def _finish_partial_or_cancel(
        self,
        *,
        status: RunStatus,
        reason: TerminationReason,
        steps_used: int,
        observations: list,
    ) -> TaskSolvingOutcome:
        self._shutdown_board(reason.value)
        self._refresh_parent_evidence()
        return TaskSolvingOutcome(
            status=status,
            reason=reason,
            step=steps_used,
            observations=tuple(observations),
        )

    def _refresh_parent_evidence(self) -> None:
        ledger = getattr(self.kernel, "evidence_ledger", None)
        restore = getattr(ledger, "restore_from_events", None)
        if not callable(restore):
            return
        restore(self.kernel.event_store.events(self.run_id))


__all__ = ["TaskSolvingHarness"]
