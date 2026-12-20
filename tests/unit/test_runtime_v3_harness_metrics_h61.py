from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from agent.harness.harness_context import (  # noqa: E402
    build_context_metric_sample,
)
from agent.harness.memory_policy import (  # noqa: E402
    memory_scope_context,
)
from agent.providers.model_runtime import metered_usage  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    HarnessMetricGateStatus,
    HarnessMetricsStatus,
    ModelVisibleContext,
    Observation,
    RunEventType,
    TaskSpec,
    VerificationResult,
)


class CachedQueueModel:
    def __init__(self, actions: list[AgentAction], rates: list[tuple[int, int]]) -> None:
        self.actions = list(actions)
        self.rates = list(rates)
        self.last_usage: dict[str, object] = {}
        self.last_model_invocation = True
        self.contexts: list[ModelVisibleContext] = []

    def decide(self, context: ModelVisibleContext, capabilities) -> AgentAction:
        del capabilities
        self.contexts.append(context)
        prompt, cached = self.rates[len(self.contexts) - 1]
        self.last_usage = {
            "provider": "fixture",
            "model": "fixture-model",
            "prompt_tokens": prompt,
            "cached_prompt_tokens": cached,
            "uncached_prompt_tokens": prompt - cached,
            "completion_tokens": 5,
            "estimated_cost_usd": 0.001,
            "cache_telemetry_reported": True,
        }
        return self.actions.pop(0)


class QueueTools:
    def execute(self, run_id: str, step: int, action: AgentAction, task: TaskSpec) -> Observation:
        return Observation(
            observation_id=f"obs-{run_id}-{step}",
            run_id=run_id,
            step=step,
            kind="tool",
            status="ok",
            target=task.target,
            source_capability=action.tool_id,
            summary="fixture tool completed",
            payload={"output_excerpt": "ok"},
        )


class AcceptedVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted")


def _task(**metadata) -> TaskSpec:
    return TaskSpec(
        task_id="task-h61",
        objective="Measure the harness without changing model ownership.",
        task_type="general",
        target="https://target.test",
        metadata=dict(metadata),
    )


def _action(kind: ActionKind = ActionKind.TOOL) -> AgentAction:
    if kind is ActionKind.FINISH:
        return AgentAction(kind=kind, finish_reason="done")
    if kind is ActionKind.DELEGATE:
        return AgentAction(kind=kind, role="web_security_analyst", objective="Inspect")
    return AgentAction(kind=kind, tool_id="inspect", arguments={"sequence": 1})


def _append_decision(
    store: RuntimeV3SQLiteStore,
    run_id: str,
    index: int,
    *,
    usage: dict | None = None,
    context_sample: dict | None = None,
    action: AgentAction | None = None,
) -> None:
    store.append_event(
        run_id,
        RunEventType.MODEL_DECISION,
        {
            "step": index,
            "action_id": f"action-{index}",
            "action": (action or _action()).model_dump(mode="json"),
            "usage": usage or {},
            "context_sample": context_sample or {},
            "model_invocation": True,
        },
        idempotency_key=f"model-{index}",
    )


def _gate(report, gate_id: str) -> HarnessMetricGateStatus:
    return next(gate.status for gate in report.gates if gate.gate_id == gate_id)


def test_metered_usage_marks_cache_telemetry_presence_without_inventing_missing() -> None:
    reported = metered_usage(
        {"prompt_tokens": 1_000, "prompt_cache_hit_tokens": 950},
        provider_identity="fixture",
        model_identity="fixture-model",
        cost_estimator=lambda *_args: 0.0,
    )
    assert reported["cache_telemetry_reported"] is True
    assert reported["cached_prompt_tokens"] == 950
    assert reported["uncached_prompt_tokens"] == 50

    missing = metered_usage(
        {"prompt_tokens": 1_000},
        provider_identity="fixture",
        model_identity="fixture-model",
        cost_estimator=lambda *_args: 0.0,
    )
    assert missing["cache_telemetry_reported"] is False
    assert missing["cached_prompt_tokens"] == 0


def test_real_kernel_samples_steady_cache_context_and_active_tools(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    task = _task()
    model = CachedQueueModel(
        [
            AgentAction(kind=ActionKind.TOOL, tool_id="inspect", arguments={"sequence": 1}),
            AgentAction(kind=ActionKind.TOOL, tool_id="inspect", arguments={"sequence": 2}),
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
        ],
        [(1_000, 0), (1_000, 950), (1_000, 970)],
    )
    result = AgentKernel(
        model=model,
        tools=QueueTools(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="inspect",
                domains=("general",),
                description="Read-only fixture inspection.",
            ),
        ),
        verifier=AcceptedVerifier(),
        event_store=store,
        max_steps=4,
    ).run(task, run_id="run-h61-cache")

    view = RuntimeV3ViewModelProjector().project("run-h61-cache", store)
    metrics = view.harness_metrics
    assert metrics is not None
    assert result.status.value == "succeeded"
    assert metrics.status is HarnessMetricsStatus.PASSED
    assert view.summary.model_calls == 3
    assert view.summary.prompt_tokens == 3_000
    assert view.summary.cached_prompt_tokens == 1_920
    assert view.summary.cache_hit_rate == 0.64
    assert metrics.cache.agent_invocations == 3
    assert metrics.cache.measured_samples == 3
    assert metrics.cache.measured_prompt_tokens == 3_000
    assert metrics.cache.measured_cached_prompt_tokens == 1_920
    assert metrics.cache.cold_start_samples == 1
    assert metrics.cache.steady_state_samples == 2
    assert metrics.cache.steady_state_cache_hit_rate == 0.96
    assert metrics.context.model_decisions == 3
    assert metrics.context.samples == 3
    assert metrics.context.missing_samples == 0
    assert metrics.context.stable_prefix_changes == 0
    assert metrics.context.max_prompt_tokens == 1_000
    assert metrics.active_tools.samples == 3
    assert metrics.active_tools.min_active_tools == 1
    assert metrics.active_tools.max_active_tools == 1
    assert metrics.active_tools.tool_surface_changes == 0
    assert metrics.memory.recall_samples == 3
    assert metrics.memory.scope_violation_count == 0
    assert _gate(metrics, "steady_state_cache_hit_rate") is HarnessMetricGateStatus.PASSED
    assert _gate(metrics, "stable_prefix_changes") is HarnessMetricGateStatus.PASSED


def test_cache_regression_fails_and_missing_telemetry_is_not_zero(tmp_path: Path) -> None:
    missing_store = RuntimeV3SQLiteStore(tmp_path / "missing.sqlite3")
    missing_task = _task()
    missing_store.create_run("run-missing", missing_task)
    sample = build_context_metric_sample(
        run_id="run-missing",
        task=missing_task,
        context=ModelVisibleContext(
            run_id="run-missing",
            step=0,
            objective=missing_task.objective,
            stable_prefix_sha256="a" * 64,
            active_capabilities=("inspect",),
            allowed_actions=(ActionKind.TOOL, ActionKind.FINISH),
        ),
    ).model_dump(mode="json")
    _append_decision(
        missing_store,
        "run-missing",
        0,
        usage={"provider": "fixture", "model": "m", "prompt_tokens": 1_000},
        context_sample=sample,
    )
    missing = RuntimeV3ViewModelProjector().project("run-missing", missing_store)
    assert missing.harness_metrics is not None
    assert missing.harness_metrics.status is HarnessMetricsStatus.INCOMPLETE
    assert missing.harness_metrics.cache.measured_samples == 0
    assert missing.harness_metrics.cache.missing_telemetry_samples == 1
    assert missing.harness_metrics.cache.measured_prompt_tokens == 0
    assert missing.harness_metrics.cache.measured_cached_prompt_tokens == 0
    assert missing.harness_metrics.cache.overall_cache_hit_rate is None
    assert missing.harness_metrics.cache.steady_state_cache_hit_rate is None
    assert _gate(missing.harness_metrics, "steady_state_cache_hit_rate") is (
        HarnessMetricGateStatus.NOT_MEASURED
    )

    regression_store = RuntimeV3SQLiteStore(tmp_path / "regression.sqlite3")
    regression_task = _task()
    regression_store.create_run("run-regression", regression_task)
    for step, cached in ((0, 0), (1, 800)):
        _append_decision(
            regression_store,
            "run-regression",
            step,
            usage={
                "provider": "fixture",
                "model": "fixture-model",
                "prompt_tokens": 1_000,
                "cached_prompt_tokens": cached,
                "uncached_prompt_tokens": 1_000 - cached,
            },
            context_sample=sample,
        )
    regression = RuntimeV3ViewModelProjector().project("run-regression", regression_store)
    assert regression.harness_metrics is not None
    assert regression.harness_metrics.cache.steady_state_cache_hit_rate == 0.8
    assert regression.harness_metrics.status is HarnessMetricsStatus.FAILED
    assert _gate(regression.harness_metrics, "steady_state_cache_hit_rate") is (
        HarnessMetricGateStatus.FAILED
    )


def test_context_and_memory_gates_detect_prefix_drift_tool_churn_and_scope_leak(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "scope.sqlite3")
    task = _task(target_context="competition")
    store.create_run("run-scope", task)
    scope = memory_scope_context(task, "run-scope")
    context = ModelVisibleContext(
        run_id="run-scope",
        step=0,
        objective=task.objective,
        stable_prefix_sha256="a" * 64,
        active_capabilities=("shell.exec", "capability.search", "fixture.tool"),
        allowed_actions=(ActionKind.TOOL, ActionKind.FINISH),
    )
    first_sample = build_context_metric_sample(
        run_id="run-scope",
        task=task,
        context=context,
        raw_memory_records=(
            {"layer": "agent_instance", "scope_key": scope.instance_key},
            {"layer": "project", "scope_key": "project:foreign"},
            {"layer": "global_knowledge", "scope_key": "global"},
        ),
    )
    assert first_sample.active_tool_count == 3
    assert first_sample.resident_tool_count == 2
    assert first_sample.memory_scope_violation_count == 2
    changed_context = context.model_copy(
        update={
            "stable_prefix_sha256": "b" * 64,
            "active_capabilities": ("fixture.tool",),
        }
    )
    second_sample = build_context_metric_sample(
        run_id="run-scope",
        task=task,
        context=changed_context,
    )
    for step, sample in ((0, first_sample), (1, second_sample)):
        _append_decision(
            store,
            "run-scope",
            step,
            usage={
                "provider": "fixture",
                "model": "fixture-model",
                "prompt_tokens": 1_000,
                "cached_prompt_tokens": 990,
                "uncached_prompt_tokens": 10,
            },
            context_sample=sample.model_dump(mode="json"),
        )

    view = RuntimeV3ViewModelProjector().project("run-scope", store)
    metrics = view.harness_metrics
    assert metrics is not None
    assert metrics.status is HarnessMetricsStatus.FAILED
    assert metrics.context.stable_prefix_changes == 1
    assert metrics.active_tools.min_active_tools == 1
    assert metrics.active_tools.max_active_tools == 3
    assert metrics.active_tools.mean_active_tools == 2.0
    assert metrics.active_tools.tool_surface_changes == 1
    assert metrics.active_tools.distinct_tool_surfaces == 2
    assert metrics.memory.cross_run_policy_enabled is False
    assert metrics.memory.recall_record_samples == 3
    assert metrics.memory.project_record_samples == 1
    assert metrics.memory.global_knowledge_record_samples == 1
    assert metrics.memory.scope_violation_count == 2
    assert _gate(metrics, "stable_prefix_changes") is HarnessMetricGateStatus.FAILED
    assert _gate(metrics, "memory_scope_violations") is HarnessMetricGateStatus.FAILED
    assert _gate(metrics, "steady_state_cache_hit_rate") is HarnessMetricGateStatus.PASSED
