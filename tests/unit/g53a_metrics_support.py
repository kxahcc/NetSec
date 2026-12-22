from __future__ import annotations

import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]


for relative in ("packages/contracts", "services/control_plane", "services/web_intel"):
    sys.path.insert(0, str(ROOT / relative))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    CapabilityRegistry,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    model_visible_capabilities,
)
from agent.harness.context_compaction import (  # noqa: E402
    COMPACTION_TARGET_RATIO,
    compaction_watermark_tokens,
    context_compacted_event_payload,
    plan_context_compaction,
)
from agent.harness.harness_metrics import project_harness_metrics  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    HarnessMetricsReport,
    Observation,
    RunEventType,
    TaskSpec,
    ToolInvocation,
    VerificationResult,
)


class _AcceptedVerifier:
    last_usage: dict[str, object] = {}

    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted")


class _SteadyMeasurementModel:
    def __init__(self, actions: Sequence[AgentAction]) -> None:
        self.actions = list(actions)
        self.calls = 0
        self.last_usage: dict[str, object] = {}
        self.last_model_invocation = True

    def decide(self, context, capabilities) -> AgentAction:
        del context, capabilities
        call = self.calls
        self.calls += 1
        prompt = 320_000 if call < 4 else 80_000
        cached = 0 if call == 0 else 304_000 if call < 4 else 76_000
        self.last_usage = {
            "provider": "fixture",
            "model": "fixture-model",
            "prompt_tokens": prompt,
            "cached_prompt_tokens": cached,
            "uncached_prompt_tokens": prompt - cached,
            "completion_tokens": 100,
            "estimated_cost_usd": 0.0005,
            "cache_telemetry_reported": True,
        }
        return self.actions.pop(0)


def _task(
    task_id: str,
    *,
    window_tokens: int = 1_000_000,
    capabilities: Sequence[str] = (),
    compaction: Mapping[str, Any] | None = None,
) -> TaskSpec:
    metadata: dict[str, Any] = {
        "model_bindings": {
            "planner": {
                "provider": "fixture",
                "model": "fixture-model",
                "max_context_tokens": window_tokens,
                "context_window_tokens": window_tokens,
            }
        }
    }
    if compaction:
        metadata["context_compaction"] = dict(compaction)
    return TaskSpec(
        task_id=task_id,
        objective="Measure canonical Runtime V3 harness metrics.",
        task_type="general",
        target="https://target.test",
        capability_ids=tuple(capabilities),
        metadata=metadata,
    )


def _steady_registry() -> CapabilityRegistry:
    descriptors = tuple(
        CapabilityDescriptor(
            capability_id=capability_id,
            domains=("fixture",),
            description=f"Bounded measurement fixture {capability_id}.",
            input_schema={
                "target": {"type": "string", "required": True},
                "sample_index": {"type": "integer", "required": False},
            },
            scope_type="network",
            requires_scope=True,
            effect_class=EffectClass.READ_ONLY,
            risk="low",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        )
        for capability_id in (
            "fixture.read",
            "fixture.scan",
            "fixture.inspect",
        )
    )
    registry = CapabilityRegistry(descriptors, {})
    for descriptor in descriptors:

        def handler(
            arguments: Mapping[str, Any],
            task: TaskSpec,
            provider: CapabilityProviderKind,
            *,
            capability_id: str = descriptor.capability_id,
        ) -> Mapping[str, Any]:
            del arguments, task, provider
            time.sleep(0.002)
            return {
                "kind": "fixture_measurement",
                "status": "ok",
                "summary": f"{capability_id} fixture completed",
                "payload": {"capability_id": capability_id, "bounded": True},
            }

        registry.register_handler(
            descriptor.capability_id,
            CapabilityProviderKind.PYTHON_RUNTIME,
            handler,
        )
    return registry


def _report_dict(report: HarnessMetricsReport) -> dict[str, Any]:
    return report.model_dump(mode="json")


def run_steady_context_cost(root: Path, *, run_id: str) -> dict[str, Any]:
    registry = _steady_registry()
    task = _task(
        f"task-{run_id}",
        window_tokens=1_000_000,
        capabilities=("fixture.read", "fixture.scan", "fixture.inspect"),
        compaction={"retain_entries": 8},
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="g53a-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_persistent_workspace=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(root / f"{run_id}-artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    actions = [
        AgentAction(
            kind=ActionKind.TOOL,
            tool_id=("fixture.read", "fixture.scan", "fixture.inspect")[step % 3],
            arguments={"target": task.target, "sample_index": step},
        )
        for step in range(6)
    ] + [AgentAction(kind=ActionKind.FINISH, finish_reason="steady workload complete")]
    model = _SteadyMeasurementModel(actions)
    store = RuntimeV3SQLiteStore(root / f"{run_id}.sqlite3")
    try:
        result = AgentKernel(
            model=model,
            tools=ToolRuntimeAdapter(runtime),
            capabilities=model_visible_capabilities(
                registry.capabilities_for_task(task)
            ),
            verifier=_AcceptedVerifier(),
            event_store=store,
            max_steps=10,
        ).run(task, run_id=run_id)
        view = RuntimeV3ViewModelProjector().project(run_id, store)
        assert view.harness_metrics is not None
        events = store.events(run_id)
        event_counts = {
            event_type.value: sum(event.event_type is event_type for event in events)
            for event_type in (
                RunEventType.MODEL_DECISION,
                RunEventType.TOOL_STARTED,
                RunEventType.TOOL_COMPLETED,
                RunEventType.TOOL_FAILED,
                RunEventType.CONTEXT_COMPACTED,
                RunEventType.RUN_FINISHED,
            )
        }
        return {
            "run_id": run_id,
            "status": result.status.value,
            "turn_count": view.summary.turn_count,
            "event_counts": event_counts,
            "report": _report_dict(view.harness_metrics),
            "summary": {
                "turn_count": view.summary.turn_count,
                "model_calls": view.summary.model_calls,
                "prompt_tokens": view.summary.prompt_tokens,
                "cached_prompt_tokens": view.summary.cached_prompt_tokens,
                "uncached_prompt_tokens": view.summary.uncached_prompt_tokens,
                "completion_tokens": view.summary.completion_tokens,
                "cache_hit_rate": view.summary.cache_hit_rate,
                "estimated_cost_usd": view.summary.estimated_cost_usd,
                "contract_failure_count": view.summary.contract_failure_count,
                "duplicate_action_count": view.summary.duplicate_action_count,
            },
        }
    finally:
        store.close()


def run_missing_telemetry(root: Path, *, run_id: str) -> dict[str, Any]:
    task = _task(f"task-{run_id}", window_tokens=1_000_000)
    store = RuntimeV3SQLiteStore(root / f"{run_id}.sqlite3")
    try:
        store.create_run(run_id, task)
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        store.append_event(
            run_id,
            RunEventType.MODEL_DECISION,
            {
                "step": 0,
                "action_id": "action-missing-telemetry",
                "action": AgentAction(
                    kind=ActionKind.FINISH,
                    finish_reason="missing telemetry fixture",
                ).model_dump(mode="json"),
                "usage": {
                    "provider": "fixture",
                    "model": "fixture-model",
                    "prompt_tokens": 1_000,
                    "completion_tokens": 10,
                    "estimated_cost_usd": 0.0,
                },
                "model_invocation": True,
            },
            idempotency_key="missing-model-decision",
        )
        store.append_event(
            run_id,
            RunEventType.TOOL_STARTED,
            {
                "action_id": "action-missing-finish",
                "capability_id": "fixture.inflight",
                "invocation": _tool_invocation(
                    run_id=run_id,
                    step=0,
                    capability_id="fixture.inflight",
                    started_at=start,
                ),
            },
            idempotency_key="missing-tool-start",
        )
        store.append_event(
            run_id,
            RunEventType.TOOL_COMPLETED,
            {
                "action_id": "action-missing-start",
                "capability_id": "fixture.orphan",
                "invocation": {
                    "completed_at": (start + timedelta(milliseconds=50)).isoformat()
                },
            },
            idempotency_key="missing-tool-orphan",
        )
        store.append_event(
            run_id,
            RunEventType.TOOL_STARTED,
            {
                "action_id": "action-invalid-timestamp",
                "capability_id": "fixture.invalid",
                "invocation": {"started_at": "not-a-timestamp"},
            },
            idempotency_key="invalid-tool-start",
        )
        store.append_event(
            run_id,
            RunEventType.TOOL_COMPLETED,
            {
                "action_id": "action-invalid-timestamp",
                "capability_id": "fixture.invalid",
                "invocation": {
                    "completed_at": (start + timedelta(milliseconds=80)).isoformat()
                },
            },
            idempotency_key="invalid-tool-finish",
        )
        report = project_harness_metrics(store.events(run_id), task)
        return {
            "run_id": run_id,
            "status": "incomplete_telemetry",
            "report": _report_dict(report),
        }
    finally:
        store.close()


def _compaction_rows(count: int, *, summary_size: int, output_size: int):
    observations: list[Observation] = []
    rows: list[dict[str, Any]] = []
    for step in range(count):
        observation = Observation(
            observation_id=f"obs-compaction-{step}",
            run_id="run-compaction-target",
            step=step,
            kind="fixture_observation",
            status="ok",
            source_capability="fixture.tool",
            trust_level="capability",
            target="https://target.test",
            summary=(f"observation {step} " + "evidence " * 300)[:summary_size],
            payload={"output_excerpt": ("output " + str(step)) * output_size},
        )
        observations.append(observation)
        rows.extend(
            (
                {
                    "_id": f"action-compaction-{step}",
                    "entry_type": "action",
                    "turn": step,
                    "action": AgentAction(
                        kind=ActionKind.TOOL,
                        tool_id="fixture.tool",
                        arguments={"step": step},
                    ).model_dump(mode="json"),
                },
                {
                    "_id": observation.observation_id,
                    "entry_type": "observation",
                    "turn": step,
                    "observation": observation.model_dump(mode="json"),
                },
            )
        )
    return tuple(rows), tuple(observations)


def _append_compaction_event(
    store: RuntimeV3SQLiteStore,
    task: TaskSpec,
    compaction,
) -> HarnessMetricsReport:
    store.create_run("run-compaction-target", task)
    store.append_event(
        "run-compaction-target",
        RunEventType.CONTEXT_COMPACTED,
        context_compacted_event_payload(compaction),
        idempotency_key="compaction-target",
    )
    return project_harness_metrics(store.events("run-compaction-target"), task)


def run_compaction_target(root: Path, *, unsplittable: bool = False) -> dict[str, Any]:
    window = 4_000 if unsplittable else 900_000
    summary_size = 6_000 if unsplittable else 1_200
    output_size = 120 if unsplittable else 80
    task = _task(
        "task-compaction-target",
        window_tokens=window,
        compaction={"retain_entries": 8},
    )
    rows, observations = _compaction_rows(
        14 if unsplittable else 20,
        summary_size=summary_size,
        output_size=output_size,
    )
    watermark = compaction_watermark_tokens(window)
    target_tokens = int(watermark * COMPACTION_TARGET_RATIO)
    compaction = plan_context_compaction(
        task=task,
        run_id="run-compaction-target",
        transcript=rows,
        previous=None,
        last_prompt_tokens=watermark,
        observations=observations,
        latest_evaluator=None,
    )
    assert compaction is not None
    store = RuntimeV3SQLiteStore(
        root
        / ("compaction-unsplittable.sqlite3" if unsplittable else "compaction.sqlite3")
    )
    try:
        report = _append_compaction_event(store, task, compaction)
        return {
            "run_id": "run-compaction-target",
            "watermark_tokens": watermark,
            "target_tokens": target_tokens,
            "compaction": compaction.model_dump(mode="json"),
            "report": _report_dict(report),
        }
    finally:
        store.close()


def _tool_invocation(
    *,
    run_id: str = "run-latency-percentiles",
    step: int,
    capability_id: str,
    started_at: datetime,
    completed_at: datetime | None = None,
) -> dict[str, Any]:
    return ToolInvocation(
        invocation_id=f"invocation-{step}",
        run_id=run_id,
        step=step,
        action_id=f"action-{step}",
        capability_id=capability_id,
        provider_id="fixture",
        status="completed" if completed_at else "running",
        started_at=started_at,
        completed_at=completed_at,
    ).model_dump(mode="json")


def run_latency_percentiles(root: Path) -> dict[str, Any]:
    task = _task("task-latency-percentiles", window_tokens=1_000_000)
    store = RuntimeV3SQLiteStore(root / "latency-percentiles.sqlite3")
    store.create_run("run-latency-percentiles", task)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    durations = (10, 20, 30, 40, 1_000)
    caps = (
        "fixture.alpha",
        "fixture.beta",
        "fixture.gamma",
        "fixture.alpha",
        "fixture.delta",
    )
    for index, (duration_ms, capability_id) in enumerate(zip(durations, caps)):
        started = start + timedelta(milliseconds=index * 2_000)
        completed = started + timedelta(milliseconds=duration_ms)
        store.append_event(
            "run-latency-percentiles",
            RunEventType.TOOL_STARTED,
            {
                "action_id": f"action-{index}",
                "call_id": f"call-{index}",
                "capability_id": capability_id,
                "invocation": _tool_invocation(
                    step=index,
                    capability_id=capability_id,
                    started_at=started,
                ),
            },
            idempotency_key=f"start-{index}",
        )
        store.append_event(
            "run-latency-percentiles",
            RunEventType.TOOL_FAILED if index == 4 else RunEventType.TOOL_COMPLETED,
            {
                "action_id": f"action-{index}",
                "call_id": f"call-{index}",
                "capability_id": capability_id,
                "invocation": _tool_invocation(
                    step=index,
                    capability_id=capability_id,
                    started_at=started,
                    completed_at=completed,
                ),
            },
            idempotency_key=f"finish-{index}",
        )
    inflight_start = start + timedelta(milliseconds=12_000)
    store.append_event(
        "run-latency-percentiles",
        RunEventType.TOOL_STARTED,
        {
            "action_id": "action-inflight",
            "capability_id": "fixture.inflight",
            "invocation": _tool_invocation(
                step=5,
                capability_id="fixture.inflight",
                started_at=inflight_start,
            ),
        },
        idempotency_key="start-inflight",
    )
    store.append_event(
        "run-latency-percentiles",
        RunEventType.TOOL_COMPLETED,
        {
            "action_id": "action-orphan",
            "capability_id": "fixture.orphan",
            "invocation": {
                "completed_at": (start + timedelta(milliseconds=500)).isoformat()
            },
        },
        idempotency_key="finish-orphan",
    )
    store.append_event(
        "run-latency-percentiles",
        RunEventType.TOOL_STARTED,
        {
            "action_id": "action-invalid-start",
            "capability_id": "fixture.invalid",
            "invocation": {"started_at": "not-a-timestamp"},
        },
        idempotency_key="start-invalid",
    )
    store.append_event(
        "run-latency-percentiles",
        RunEventType.TOOL_COMPLETED,
        {
            "action_id": "action-invalid-start",
            "capability_id": "fixture.invalid",
            "invocation": {
                "completed_at": (start + timedelta(milliseconds=700)).isoformat()
            },
        },
        idempotency_key="finish-invalid",
    )
    reversed_start = start + timedelta(milliseconds=14_000)
    store.append_event(
        "run-latency-percentiles",
        RunEventType.TOOL_STARTED,
        {
            "action_id": "action-reversed",
            "capability_id": "fixture.reversed",
            "invocation": _tool_invocation(
                step=6,
                capability_id="fixture.reversed",
                started_at=reversed_start,
            ),
        },
        idempotency_key="start-reversed",
    )
    store.append_event(
        "run-latency-percentiles",
        RunEventType.TOOL_COMPLETED,
        {
            "action_id": "action-reversed",
            "capability_id": "fixture.reversed",
            "invocation": _tool_invocation(
                step=6,
                capability_id="fixture.reversed",
                started_at=reversed_start,
                completed_at=reversed_start - timedelta(milliseconds=5),
            ),
        },
        idempotency_key="finish-reversed",
    )
    try:
        report = project_harness_metrics(store.events("run-latency-percentiles"), task)
        return {"report": _report_dict(report)}
    finally:
        store.close()


def run_g53a_measurement_suite(root: Path, *, latency_runs: int = 3) -> dict[str, Any]:
    steady = [
        run_steady_context_cost(root, run_id=f"run-g53a-steady-{index}")
        for index in range(max(1, latency_runs))
    ]
    return {
        "steady_context_cost": steady,
        "missing_telemetry": run_missing_telemetry(root, run_id="run-g53a-missing"),
        "compaction_target": run_compaction_target(root),
        "compaction_unsplittable": run_compaction_target(root, unsplittable=True),
        "latency_percentiles": run_latency_percentiles(root),
    }
