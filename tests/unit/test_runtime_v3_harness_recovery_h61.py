from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
    project_harness_metrics,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EffectClass,
    EvidenceRef,
    HarnessMetricGateStatus,
    HarnessMetricsStatus,
    ModelVisibleContext,
    Observation,
    RunCheckpoint,
    RunEventType,
    TaskSpec,
    VerificationResult,
)


class QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(self, context: ModelVisibleContext, capabilities) -> AgentAction:
        del context, capabilities
        return self.actions.pop(0)


class NoCallTools:
    def execute(self, run_id: str, step: int, action: AgentAction, task: TaskSpec) -> Observation:
        del run_id, step, action, task
        raise AssertionError("pending recovered tool must not execute")


class AcceptedVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted")


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-h61-recovery",
        objective="Recover without replaying a pending side effect.",
        task_type="general",
        target="https://target.test",
    )


def _gate(report, gate_id: str) -> HarnessMetricGateStatus:
    return next(gate.status for gate in report.gates if gate.gate_id == gate_id)


def _append_observation(
    store: RuntimeV3SQLiteStore,
    run_id: str,
    index: int,
    observation: Observation,
) -> None:
    store.append_event(
        run_id,
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        idempotency_key=f"observation-{index}",
    )


def test_delegation_quality_metrics_are_objective_and_contract_gated(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "delegation.sqlite3")
    task = _task()
    store.create_run("run-delegation", task)
    delegate = AgentAction(
        kind=ActionKind.DELEGATE,
        role="web_security_analyst",
        objective="Inspect one bounded target surface.",
    ).model_dump(mode="json")
    for step in range(4):
        store.append_event(
            "run-delegation",
            RunEventType.MODEL_DECISION,
            {
                "step": step,
                "action_id": f"delegate-{step}",
                "action": delegate,
                "usage": {},
                "model_invocation": False,
            },
            idempotency_key=f"model-{step}",
        )
    evidence = EvidenceRef(
        evidence_id="evidence-delegation",
        observation_id="obs-delegation",
        target="https://target.test",
        kind="finding",
        summary="delegated evidence",
    )
    observations = (
        Observation(
            observation_id="obs-completed",
            run_id="run-delegation",
            step=0,
            kind="delegation_result",
            status="ok",
            source_capability="delegation",
            summary="completed delegation",
            evidence_refs=(evidence,),
            payload={
                "delegation_status": "completed",
                "delegation_role": "web_security_analyst",
                "delegation_depth": 1,
                "steps_used": 2,
                "prompt_tokens": 100,
            },
        ),
        Observation(
            observation_id="obs-partial",
            run_id="run-delegation",
            step=1,
            kind="delegation_result",
            status="ok",
            source_capability="delegation",
            summary="partial delegation",
            evidence_refs=(evidence,),
            payload={
                "delegation_status": "partial",
                "delegation_role": "cryptography_analyst",
                "delegation_depth": 2,
                "steps_used": 1,
                "prompt_tokens": 50,
                "unresolved_gaps": ["key schedule", "padding oracle"],
            },
        ),
        Observation(
            observation_id="obs-policy-blocked",
            run_id="run-delegation",
            step=2,
            kind="delegation_policy_blocked",
            status="blocked",
            source_capability="delegation",
            summary="role is not allowed",
        ),
        Observation(
            observation_id="obs-malformed",
            run_id="run-delegation",
            step=3,
            kind="delegation_result",
            status="ok",
            source_capability="delegation",
            summary="unknown status",
            payload={"delegation_status": "mystery", "delegation_role": "web_security_analyst"},
        ),
    )
    for index, observation in enumerate(observations):
        _append_observation(store, "run-delegation", index, observation)

    view = RuntimeV3ViewModelProjector().project("run-delegation", store)
    metrics = view.harness_metrics
    assert metrics is not None
    assert metrics.status is HarnessMetricsStatus.FAILED
    assert metrics.delegation.requests == 4
    assert metrics.delegation.outcomes == 4
    assert metrics.delegation.completed == 1
    assert metrics.delegation.partial == 1
    assert metrics.delegation.blocked == 1
    assert metrics.delegation.unknown == 1
    assert metrics.delegation.malformed_results == 1
    assert metrics.delegation.completed_rate == 0.25
    assert metrics.delegation.evidence_bearing_results == 2
    assert metrics.delegation.evidence_bearing_rate == 1.0
    assert metrics.delegation.evidence_refs_returned == 2
    assert metrics.delegation.unresolved_gap_count == 2
    assert metrics.delegation.steps_used == 3
    assert metrics.delegation.prompt_tokens == 150
    assert metrics.delegation.distinct_role_count == 2
    assert metrics.delegation.max_depth == 2
    assert _gate(metrics, "delegation_result_contract") is HarnessMetricGateStatus.FAILED


def test_real_recovery_is_sampled_without_replay_and_detector_catches_replay(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "recovery.sqlite3")
    task = _task()
    store.create_run("run-recovery", task)
    pending_action = AgentAction(kind=ActionKind.TOOL, tool_id="state.inspect")
    pending = {
        "kind": "tool",
        "step": 0,
        "action_id": "action-original",
        "call_id": "tool-original",
        "capability_id": "state.inspect",
        "action": pending_action.model_dump(mode="json"),
    }
    store.append_event(
        "run-recovery",
        RunEventType.RUN_STARTED,
        {"task_id": task.task_id},
        idempotency_key="run-started",
        checkpoint=RunCheckpoint(
            run_id="run-recovery",
            event_sequence=0,
            pending_action=pending,
        ),
    )
    result = AgentKernel(
        model=QueueModel([AgentAction(kind=ActionKind.FINISH, finish_reason="done")]),
        tools=NoCallTools(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="state.inspect",
                domains=("general",),
                description="Inspect or clean target state.",
                effect_class=EffectClass.MUTATING,
            ),
        ),
        verifier=AcceptedVerifier(),
        event_store=store,
        max_steps=2,
    ).run(task, run_id="run-recovery")
    assert result.status.value == "partial"
    recovered_observation = next(
        event.payload["observation"]
        for event in store.events("run-recovery")
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and event.payload.get("observation", {}).get("kind") == "recovery_required"
    )
    assert recovered_observation["payload"]["recovery_kind"] == "tool"

    view = RuntimeV3ViewModelProjector().project("run-recovery", store)
    metrics = view.harness_metrics
    assert metrics is not None
    assert metrics.recovery.resume_count == 1
    assert metrics.recovery.tool_recovery_count == 1
    assert metrics.recovery.replayed_pending_action_count == 0
    assert metrics.recovery.cleanup_unverified_terminal_events == 0
    assert _gate(metrics, "recovered_pending_action_replays") is HarnessMetricGateStatus.PASSED

    replay_store = RuntimeV3SQLiteStore(tmp_path / "replay.sqlite3")
    replay_task = _task()
    replay_store.create_run("run-replay", replay_task)
    replay_store.append_event(
        "run-replay",
        RunEventType.RUN_STARTED,
        {"task_id": replay_task.task_id},
        idempotency_key="started",
    )
    _append_observation(
        replay_store,
        "run-replay",
        0,
        Observation(
            observation_id="obs-recovery",
            run_id="run-replay",
            step=0,
            kind="recovery_required",
            status="unknown",
            source_capability="state.inspect",
            summary="pending tool outcome is unknown",
            payload={"action_id": "action-replayed", "recovery_kind": "tool"},
        ),
    )
    replay_store.append_event(
        "run-replay",
        RunEventType.TOOL_STARTED,
        {
            "action_id": "action-replayed",
            "call_id": "tool-replayed",
            "capability_id": "state.inspect",
        },
        idempotency_key="tool-started-replayed",
    )
    replay_report = project_harness_metrics(
        replay_store.events("run-replay"),
        replay_task,
    )
    assert replay_report.recovery.replayed_pending_action_count == 1
    assert replay_report.status is HarnessMetricsStatus.FAILED
    assert _gate(replay_report, "recovered_pending_action_replays") is (
        HarnessMetricGateStatus.FAILED
    )


def test_malformed_context_sample_is_explicitly_counted_without_breaking_projection(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "malformed.sqlite3")
    task = _task()
    store.create_run("run-malformed", task)
    store.append_event(
        "run-malformed",
        RunEventType.MODEL_DECISION,
        {
            "step": 0,
            "action_id": "action-0",
            "action": AgentAction(
                kind=ActionKind.TOOL,
                tool_id="inspect",
            ).model_dump(mode="json"),
            "usage": {
                "provider": "fixture",
                "model": "fixture-model",
                "prompt_tokens": 1_000,
                "cached_prompt_tokens": 950,
                "uncached_prompt_tokens": 50,
            },
            "context_sample": {"schema_version": "invalid"},
            "model_invocation": True,
        },
        idempotency_key="model-0",
    )

    view = RuntimeV3ViewModelProjector().project("run-malformed", store)
    metrics = view.harness_metrics
    assert metrics is not None
    assert metrics.context.model_decisions == 1
    assert metrics.context.samples == 0
    assert metrics.context.missing_samples == 0
    assert metrics.context.malformed_samples == 1
    assert metrics.status is HarnessMetricsStatus.INCOMPLETE
    assert _gate(metrics, "stable_prefix_changes") is HarnessMetricGateStatus.NOT_MEASURED


def test_partial_context_sample_coverage_cannot_report_a_clean_pass(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "partial-context.sqlite3")
    task = _task()
    store.create_run("run-partial-context", task)
    sample = {
        "schema_version": "netsec.runtime_v3_harness_context/1",
        "agent_instance_id": "run-partial-context-root",
        "stable_prefix_sha256": "a" * 64,
        "active_tool_surface_sha256": "b" * 64,
        "active_tool_count": 1,
        "allowed_action_count": 2,
    }
    for index, cached, context_sample in ((0, 0, sample), (1, 990, None)):
        store.append_event(
            "run-partial-context",
            RunEventType.MODEL_DECISION,
            {
                "step": index,
                "action_id": f"action-{index}",
                "action": AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="inspect",
                ).model_dump(mode="json"),
                "usage": {
                    "provider": "fixture",
                    "model": "fixture-model",
                    "prompt_tokens": 1_000,
                    "cached_prompt_tokens": cached,
                    "uncached_prompt_tokens": 1_000 - cached,
                    "cache_telemetry_reported": True,
                },
                "context_sample": context_sample or {},
                "model_invocation": True,
            },
            idempotency_key=f"model-{index}",
        )

    metrics = RuntimeV3ViewModelProjector().project(
        "run-partial-context", store
    ).harness_metrics
    assert metrics is not None
    assert metrics.context.samples == 1
    assert metrics.context.missing_samples == 1
    assert metrics.status is HarnessMetricsStatus.INCOMPLETE
    assert _gate(metrics, "context_sample_coverage") is HarnessMetricGateStatus.NOT_MEASURED
