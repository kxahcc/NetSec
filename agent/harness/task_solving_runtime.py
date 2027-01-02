from __future__ import annotations

import copy
import threading
import time
from typing import Any

from netsec_runtime_v3_contracts import (
    AgentAction,
    CapabilityDescriptor,
    Claim,
    JudgeDecision,
    ModelVisibleContext,
    Observation,
    TaskLeaseWriteback,
    TaskSpec,
    TraceInvocationContext,
)

from agent.kernel.errors import DeadlineExceededError


class SharedProviderGate:
    """Serialize stateful provider ports and capture per-call usage atomically."""

    def __init__(self) -> None:
        self._lock = threading.RLock()

    def model_decide(
        self,
        model: Any,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
        *,
        trace_context: TraceInvocationContext | None = None,
    ) -> tuple[AgentAction | dict[str, Any], dict[str, Any], bool]:
        with self._lock:
            traced = getattr(model, "decide_traced", None)
            if trace_context is not None and callable(traced):
                action = traced(
                    context,
                    capabilities,
                    trace_context=trace_context,
                )
            else:
                action = model.decide(context, capabilities)
            usage = copy.deepcopy(dict(getattr(model, "last_usage", {}) or {}))
            invoked = bool(getattr(model, "last_model_invocation", True))
            return action, usage, invoked

    def judge_decide(
        self,
        judge: Any,
        claim: Claim,
        evidence: tuple[dict[str, Any], ...],
        *,
        trace_context: TraceInvocationContext | None = None,
    ):
        with self._lock:
            traced = getattr(judge, "judge_traced", None)
            if trace_context is not None and callable(traced):
                decision = traced(
                    claim,
                    evidence,
                    trace_context=trace_context,
                )
            else:
                decision = judge.judge(claim, evidence)
            usage = copy.deepcopy(dict(getattr(judge, "last_usage", {}) or {}))
            return decision, usage

    def verifier_verify(
        self,
        verifier: Any,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
        *,
        trace_context: TraceInvocationContext | None = None,
    ):
        with self._lock:
            traced = getattr(verifier, "verify_traced", None)
            if trace_context is not None and callable(traced):
                verification = traced(
                    task,
                    action,
                    observations,
                    trace_context=trace_context,
                )
            else:
                verification = verifier.verify(task, action, observations)
            decision = copy.deepcopy(dict(getattr(verifier, "last_decision", {}) or {}))
            usage = copy.deepcopy(dict(getattr(verifier, "last_usage", {}) or {}))
            if not decision and hasattr(verification, "model_dump"):
                decision = verification.model_dump(mode="json")
            return verification, decision, usage

    def verifier_plan(self, verifier: Any, *args: Any, **kwargs: Any):
        planner = getattr(verifier, "plan_verification", None)
        if not callable(planner):
            return None, {}
        with self._lock:
            planned = planner(*args, **kwargs)
            usage = copy.deepcopy(dict(getattr(verifier, "last_usage", {}) or {}))
            return planned, usage

    def evaluator_submit(
        self,
        evaluator: Any,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
        *,
        trace_context: TraceInvocationContext | None = None,
    ):
        with self._lock:
            traced = getattr(evaluator, "submit_traced", None)
            if trace_context is not None and callable(traced):
                feedback = traced(
                    task,
                    action,
                    observations,
                    trace_context=trace_context,
                )
            else:
                feedback = evaluator.submit(task, action, observations)
            usage = copy.deepcopy(dict(getattr(evaluator, "last_usage", {}) or {}))
            return feedback, usage


class TaskSolvingControlState:
    """Run-local control fan-out for concurrently active Workers."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._pause = False
        self._cancel = False
        self._success_stop = False

    def request_pause(self) -> None:
        with self._lock:
            self._pause = True

    def request_cancel(self) -> None:
        with self._lock:
            self._cancel = True
            self._pause = False
            self._success_stop = False

    def request_success_stop(self) -> None:
        with self._lock:
            self._success_stop = True
            self._pause = False

    @property
    def success_stop_requested(self) -> bool:
        with self._lock:
            return self._success_stop

    def requested(self) -> str | None:
        with self._lock:
            if self._cancel or self._success_stop:
                return "cancel"
            if self._pause:
                return "pause"
            return None


class RunLeaseGuard:
    """Acquire a parent Run lease when the execution manager did not provide one."""

    def __init__(self, kernel: Any, *, run_id: str) -> None:
        self.kernel = kernel
        self.run_id = run_id
        self.lease = getattr(kernel, "lease", None)
        self.owned = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def __enter__(self):
        if self.lease is not None:
            return self.lease
        store = getattr(self.kernel, "event_store", None)
        if store is None:
            raise RuntimeError("task solving requires a durable Run event store")
        owner = f"task-solving:{self.run_id}"
        self.lease = store.acquire_lease(
            self.run_id,
            owner,
            ttl_seconds=300,
        )
        self.owned = True
        self.kernel.lease = self.lease

        def renew() -> None:
            while not self._stop.wait(60):
                try:
                    store.acquire_lease(
                        self.run_id,
                        owner,
                        ttl_seconds=300,
                    )
                except Exception:
                    return

        self._thread = threading.Thread(
            target=renew,
            name=f"task-solving-run-lease-{self.run_id}",
            daemon=True,
        )
        self._thread.start()
        return self.lease

    def __exit__(self, *_args: Any) -> None:
        if not self.owned:
            return
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        store = getattr(self.kernel, "event_store", None)
        if store is not None and self.lease is not None:
            store.release_lease(self.lease)
        self.kernel.lease = None


class WorkerModelProxy:
    """Per-worker model accounting with one-intent wall-time enforcement."""

    def __init__(
        self,
        base_model: Any,
        *,
        gate: SharedProviderGate,
        deadline: float | None,
    ) -> None:
        self.base_model = base_model
        self.gate = gate
        self.deadline = deadline
        self.last_usage: dict[str, Any] = {}
        self.last_model_invocation = True

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction | dict[str, Any]:
        return self._decide(
            context,
            capabilities,
            trace_context=None,
        )

    def decide_traced(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
        *,
        trace_context: TraceInvocationContext,
    ) -> AgentAction | dict[str, Any]:
        return self._decide(
            context,
            capabilities,
            trace_context=trace_context,
        )

    def _decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
        *,
        trace_context: TraceInvocationContext | None,
    ) -> AgentAction | dict[str, Any]:
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise DeadlineExceededError("intent wall-time budget exceeded")
        action, usage, invoked = self.gate.model_decide(
            self.base_model,
            context,
            capabilities,
            trace_context=trace_context,
        )
        if self.deadline is not None and time.monotonic() >= self.deadline:
            self.last_usage = usage
            self.last_model_invocation = invoked
            raise DeadlineExceededError("intent wall-time budget exceeded")
        self.last_usage = usage
        self.last_model_invocation = invoked
        return action


class SerializedJudgePort:
    def __init__(self, target: Any, *, gate: SharedProviderGate) -> None:
        self.target = target
        self.gate = gate
        self.last_usage: dict[str, Any] = {}

    def judge(
        self,
        claim: Claim,
        evidence: tuple[dict[str, Any], ...],
    ) -> JudgeDecision:
        return self._judge(claim, evidence, trace_context=None)

    def judge_traced(
        self,
        claim: Claim,
        evidence: tuple[dict[str, Any], ...],
        *,
        trace_context: TraceInvocationContext,
    ) -> JudgeDecision:
        return self._judge(
            claim,
            evidence,
            trace_context=trace_context,
        )

    def _judge(
        self,
        claim: Claim,
        evidence: tuple[dict[str, Any], ...],
        *,
        trace_context: TraceInvocationContext | None,
    ) -> JudgeDecision:
        decision, usage = self.gate.judge_decide(
            self.target,
            claim,
            evidence,
            trace_context=trace_context,
        )
        self.last_usage = usage
        return decision

    def __getattr__(self, name: str) -> Any:
        return getattr(self.target, name)


class SerializedVerifierPort:
    def __init__(self, target: Any, *, gate: SharedProviderGate) -> None:
        self.target = target
        self.gate = gate
        self.last_usage: dict[str, Any] = {}
        self.last_decision: dict[str, Any] = {}

    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ):
        return self._verify(
            task,
            action,
            observations,
            trace_context=None,
        )

    def verify_traced(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
        *,
        trace_context: TraceInvocationContext,
    ):
        return self._verify(
            task,
            action,
            observations,
            trace_context=trace_context,
        )

    def _verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
        *,
        trace_context: TraceInvocationContext | None,
    ):
        verification, decision, usage = self.gate.verifier_verify(
            self.target,
            task,
            action,
            observations,
            trace_context=trace_context,
        )
        self.last_decision = decision
        self.last_usage = usage
        return verification

    def plan_verification(self, *args: Any, **kwargs: Any):
        planned, usage = self.gate.verifier_plan(
            self.target,
            *args,
            **kwargs,
        )
        if usage:
            self.last_usage = usage
        return planned

    def __getattr__(self, name: str) -> Any:
        return getattr(self.target, name)


class SerializedEvaluatorPort:
    def __init__(self, target: Any, *, gate: SharedProviderGate) -> None:
        self.target = target
        self.gate = gate
        self.last_usage: dict[str, Any] = {}
        self.last_feedback: Any = None

    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ):
        return self._submit(
            task,
            action,
            observations,
            trace_context=None,
        )

    def submit_traced(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
        *,
        trace_context: TraceInvocationContext,
    ):
        return self._submit(
            task,
            action,
            observations,
            trace_context=trace_context,
        )

    def _submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
        *,
        trace_context: TraceInvocationContext | None,
    ):
        feedback, usage = self.gate.evaluator_submit(
            self.target,
            task,
            action,
            observations,
            trace_context=trace_context,
        )
        self.last_feedback = feedback
        self.last_usage = usage
        return feedback

    def __getattr__(self, name: str) -> Any:
        return getattr(self.target, name)


class LeaseHeartbeat:
    """Renew one TaskBoard lease while a Worker is executing."""

    def __init__(
        self,
        *,
        board: Any,
        run_id: str,
        writeback: TaskLeaseWriteback,
        ttl_seconds: int,
        interval_seconds: int,
    ) -> None:
        self.board = board
        self.run_id = run_id
        self.writeback = writeback
        self.ttl_seconds = max(1, int(ttl_seconds))
        self.interval_seconds = max(1, int(interval_seconds))
        self.lost = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._run,
            name=f"task-solving-heartbeat-{self.writeback.intent_id}",
            daemon=True,
        )
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self.interval_seconds):
            try:
                self.board.heartbeat(
                    self.run_id,
                    self.writeback,
                    ttl_seconds=self.ttl_seconds,
                )
            except Exception:
                self.lost.set()
                return

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.interval_seconds + 1.0)

    def __enter__(self) -> LeaseHeartbeat:
        self.start()
        return self

    def __exit__(self, *_args: Any) -> None:
        self.stop()


__all__ = [
    "LeaseHeartbeat",
    "SerializedEvaluatorPort",
    "SerializedJudgePort",
    "SerializedVerifierPort",
    "SharedProviderGate",
    "RunLeaseGuard",
    "TaskSolvingControlState",
    "WorkerModelProxy",
]
