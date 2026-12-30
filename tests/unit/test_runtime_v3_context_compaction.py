from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    ProviderNativeModelCall,
    RuntimeV3ContextBuilder,
    RuntimeV3SQLiteStore,
)
from agent.harness.context_compaction import (  # noqa: E402
    COMPACTION_TARGET_RATIO,
    compaction_watermark_tokens,
    context_compacted_event_payload,
    context_window_tokens,
    plan_context_compaction,
    restore_context_compaction_state,
)
from agent.kernel.errors import RecoveryConflict  # noqa: E402
from agent.providers.model_tools import (  # noqa: E402
    capability_tool_name,
)
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
    _freeze_model_binding,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ArtifactRef,
    CapabilityDescriptor,
    EvaluatorFeedback,
    EvidenceRef,
    ModelVisibleContext,
    Observation,
    OutcomeContract,
    OutcomeKind,
    RunCheckpoint,
    RunContextCompaction,
    RunEvent,
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


def _task(
    *,
    metadata: dict[str, Any] | None = None,
    objective: str = "Complete the authorized task.",
    task_type: str = "general",
    target: str = "https://target.test",
) -> TaskSpec:
    return TaskSpec(
        task_id="task-compaction",
        objective=objective,
        task_type=task_type,
        target=target,
        capability_ids=("fixture.tool",),
        metadata=metadata or {},
    )


def _artifact(name: str, *, summary: str = "artifact") -> ArtifactRef:
    return ArtifactRef(
        artifact_id=name,
        uri=f"memory://artifacts/{name}",
        sha256="0" * 64,
        media_type="text/plain",
        size=128,
        summary=summary,
    )


def _observation(
    step: int,
    *,
    run_id: str = "run-1",
    status: str = "ok",
    summary: str | None = None,
    artifact: ArtifactRef | None = None,
    payload: dict[str, Any] | None = None,
) -> Observation:
    evidence_refs: tuple[EvidenceRef, ...] = ()
    if artifact is not None:
        evidence_refs = (
            EvidenceRef(
                evidence_id=f"ev-{run_id}-{step}",
                observation_id=f"obs-{run_id}-{step}",
                artifact=artifact,
                target="https://target.test",
                kind="tool_output",
                summary=summary or f"observation {step}",
            ),
        )
    return Observation(
        observation_id=f"obs-{run_id}-{step}",
        run_id=run_id,
        step=step,
        kind="tool",
        status=status,
        source_capability="fixture.tool",
        trust_level="capability",
        summary=summary if summary is not None else f"observation {step}",
        target="https://target.test",
        evidence_refs=evidence_refs,
        payload=payload or {"output_excerpt": f"result {step}"},
    )


def _pair(
    step: int,
    *,
    run_id: str = "run-1",
    observation: Observation | None = None,
) -> list[dict[str, Any]]:
    action = AgentAction(
        kind=ActionKind.TOOL,
        tool_id="fixture.tool",
        arguments={"step": step},
    )
    item = observation or _observation(step, run_id=run_id)
    return [
        {
            "_id": f"action-{run_id}-{step}",
            "entry_type": "action",
            "turn": step,
            "action": action.model_dump(mode="json"),
        },
        {
            "_id": item.observation_id,
            "entry_type": "observation",
            "turn": step,
            "observation": item.model_dump(mode="json"),
        },
    ]


def _transcript(pairs: int) -> tuple[dict[str, Any], ...]:
    rows: list[dict[str, Any]] = []
    for step in range(pairs):
        rows.extend(_pair(step))
    return tuple(rows)


def _assert_model_context_has_no_internal_keys(context: ModelVisibleContext) -> None:
    encoded = json.dumps(context.model_dump(mode="json"), ensure_ascii=False)
    for key in ("observation_id", "evidence_id", "artifact_id", "memory_id"):
        assert key not in encoded


def test_large_profile_watermarks_and_frozen_model_window_are_preserved() -> None:
    binding = _freeze_model_binding(
        SimpleNamespace(
            configured=True,
            provider="fixture",
            model="flash",
            base_url="https://provider.test/v1",
            api_path="/chat/completions",
            auth_env="FIXTURE_KEY",
            backend="openai",
            max_context_tokens=900_000,
            context_window_tokens=1_000_000,
        ),
        role="planner",
    )
    task = _task(metadata={"model_bindings": {"planner": binding}})

    assert binding["max_context_tokens"] == 900_000
    assert binding["context_window_tokens"] == 1_000_000
    assert context_window_tokens(task) == 900_000
    assert compaction_watermark_tokens(900_000) == 316_800
    assert compaction_watermark_tokens(1_000_000) == 320_000
    assert compaction_watermark_tokens(128_000) < 128_000
    assert COMPACTION_TARGET_RATIO <= 0.25


def test_run_manager_freezes_context_limits_into_the_task(tmp_path: Path) -> None:
    status = SimpleNamespace(
        configured=True,
        provider="fixture",
        model="flash",
        base_url="https://provider.test/v1",
        api_path="/chat/completions",
        auth_env="FIXTURE_KEY",
        backend="openai",
        max_context_tokens=900_000,
        context_window_tokens=1_000_000,
    )
    store = RuntimeV3SQLiteStore(tmp_path / "manager.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: status,
        secret_provider=lambda: {},
    )
    task = manager._task_for(
        "run-frozen-context",
        RuntimeV3RunRequest(
            objective="Freeze context limits.",
            target="https://target.test",
            task_type="web",
            scope_targets=("https://target.test",),
        ),
    )

    binding = task.metadata["model_bindings"]["planner"]
    assert binding["max_context_tokens"] == 900_000
    assert binding["context_window_tokens"] == 1_000_000
    assert context_window_tokens(task) == 900_000
    assert compaction_watermark_tokens(context_window_tokens(task)) == 316_800
    store.close()


def test_context_stays_append_only_until_explicit_compaction_checkpoint() -> None:
    builder = RuntimeV3ContextBuilder()
    task = _task(
        objective="Recover the required artifact without losing the goal.",
        metadata={
            "scope_targets": ["https://target.test/app"],
            "context_compaction": {
                "trigger_entries": 20,
                "retain_entries": 6,
            },
        },
    )
    transcript = _transcript(9)
    assert (
        plan_context_compaction(
            task=task,
            run_id="run-1",
            transcript=transcript,
            previous=None,
            last_prompt_tokens=0,
            observations=(_observation(0),),
            latest_evaluator=None,
        )
        is None
    )

    ten_pairs = _transcript(10)
    compaction = plan_context_compaction(
        task=task,
        run_id="run-1",
        transcript=ten_pairs,
        previous=None,
        last_prompt_tokens=0,
        observations=tuple(_observation(i) for i in range(10)),
        latest_evaluator=None,
    )
    assert compaction is not None
    assert compaction.generation == 1
    assert compaction.trigger_reason == "entries"
    assert ten_pairs[compaction.through_entry_count]["entry_type"] == "action"
    assert 2 <= compaction.retained_entry_count <= 6
    assert compaction.through_entry_count + compaction.retained_entry_count == len(
        ten_pairs
    )

    installed_ctx = builder.build(
        run_id="run-1",
        step=10,
        task=task,
        observations=tuple(_observation(i) for i in range(10)),
        capabilities=(),
    )
    compacted_ctx = builder.build(
        run_id="run-1",
        step=10,
        task=task,
        observations=tuple(_observation(i) for i in range(10)),
        capabilities=(),
        transcript=ten_pairs,
        context_compaction=compaction,
    )

    assert builder.stable_prefix(task)["scope_targets"] == "https://target.test/app"
    assert compacted_ctx.stable_prefix_sha256 == installed_ctx.stable_prefix_sha256
    assert compacted_ctx.prompt_bundle_hash == installed_ctx.prompt_bundle_hash
    assert compacted_ctx.history[0]["entry_type"] == "checkpoint"
    assert compacted_ctx.history[0]["checkpoint"]["generation"] == 1
    assert len(compacted_ctx.history) == 1 + compaction.retained_entry_count
    assert compacted_ctx.history[1]["entry_type"] == "action"
    _assert_model_context_has_no_internal_keys(compacted_ctx)


def test_prompt_watermark_compacts_once_and_retains_bounded_target_tail() -> None:
    task = _task(
        metadata={
            "model_bindings": {"planner": {
                "max_context_tokens": 900_000,
                "context_window_tokens": 1_000_000,
            }}
        }
    )
    observations: list[Observation] = []
    transcript: list[dict[str, Any]] = []
    for step in range(20):
        observation = _observation(
            step,
            summary=(f"observation {step} " + "evidence " * 220)[:1200],
            payload={"output_excerpt": ("output " + str(step)) * 80},
        )
        observations.append(observation)
        transcript.extend(_pair(step, observation=observation))
    rows = tuple(transcript)

    assert (
        plan_context_compaction(
            task=task,
            run_id="run-watermark",
            transcript=rows,
            previous=None,
            last_prompt_tokens=316_799,
            observations=tuple(observations),
            latest_evaluator=None,
        )
        is None
    )
    compaction = plan_context_compaction(
        task=task,
        run_id="run-watermark",
        transcript=rows,
        previous=None,
        last_prompt_tokens=316_800,
        observations=tuple(observations),
        latest_evaluator=None,
    )
    assert compaction is not None
    assert compaction.trigger_reason == "prompt_high_watermark"
    assert compaction.trigger_prompt_tokens == 316_800
    target_tokens = int(compaction_watermark_tokens(900_000) * COMPACTION_TARGET_RATIO)
    compacted_wire = {
        "checkpoint": compaction.summary,
        "tail": rows[compaction.through_entry_count :],
    }
    assert len(json.dumps(compacted_wire, separators=(",", ":"))) // 4 <= target_tokens


def test_second_compaction_accumulates_previous_state_without_double_counting() -> None:
    task = _task(
        metadata={"context_compaction": {"trigger_entries": 12, "retain_entries": 4}}
    )
    first_rows: list[dict[str, Any]] = []
    observations: list[Observation] = []
    old_obs = _observation(
        0,
        artifact=_artifact("artifact-old"),
        summary="artifact observed token=old-secret",
    )
    first_rows.extend(_pair(0, observation=old_obs))
    observations.append(old_obs)
    for step in range(1, 6):
        obs = _observation(
            step,
            status="error" if step == 1 else "ok",
            summary="blocked by missing credential" if step == 1 else f"ok {step}",
        )
        observations.append(obs)
        first_rows.extend(_pair(step, observation=obs))

    first = plan_context_compaction(
        task=task,
        run_id="run-multi",
        transcript=tuple(first_rows),
        previous=None,
        last_prompt_tokens=0,
        observations=tuple(observations),
        latest_evaluator=EvaluatorFeedback(status="pending", message="first pending"),
        terminal_candidates=("evaluator_pending",),
    )
    assert first is not None
    assert first.generation == 1

    all_rows = list(first_rows)
    for step in range(6, 12):
        obs = _observation(step, summary=f"later observation {step}")
        observations.append(obs)
        all_rows.extend(_pair(step, observation=obs))

    second = plan_context_compaction(
        task=task,
        run_id="run-multi",
        transcript=tuple(all_rows),
        previous=first,
        last_prompt_tokens=0,
        observations=tuple(observations),
        latest_evaluator=EvaluatorFeedback(status="rejected", message="second rejected"),
        terminal_candidates=("evaluator_rejected",),
    )
    assert second is not None
    assert second.generation == 2
    assert second.through_entry_count > first.through_entry_count
    summary = second.summary
    assert sum(summary["action_counts"].values()) == second.through_entry_count // 2
    assert "artifact-old" in summary["artifact_refs"]
    assert any(
        item["status"] == "error" for item in summary["unresolved_observations"]
    )
    assert summary["latest_evaluator"]["status"] == "rejected"
    assert summary["terminal_candidates"] == [
        "evaluator_pending",
        "evaluator_rejected",
    ]

    no_new_turn = plan_context_compaction(
        task=task,
        run_id="run-multi",
        transcript=tuple(all_rows),
        previous=second,
        last_prompt_tokens=0,
        observations=tuple(observations),
        latest_evaluator=None,
    )
    assert no_new_turn is None


def test_compaction_summary_preserves_contract_pending_work_and_redacts_secrets() -> None:
    task = TaskSpec(
        task_id="task-public-contract",
        objective="Recover api_key=objective-secret and submit proof.",
        task_type="benchmark",
        target="https://challenge.test?token=target-secret",
        resource_scope_targets=("cloud://account-1",),
        outcome_contract=OutcomeContract(
            outcome_id="official",
            kind=OutcomeKind.BENCHMARK,
            success_conditions=("Submit candidate token=condition-secret.",),
            evaluator_required=True,
        ),
        metadata={
            "scope_targets": ["https://challenge.test"],
            "context_compaction": {"trigger_entries": 8, "retain_entries": 4},
        },
    )
    obs = _observation(
        0,
        summary="Authorization: Bearer top-secret-output",
        payload={
            "output_excerpt": "cookie=session-secret",
            "mutation_id": "mutation-internal",
            "side_excerpt": "ok",
        },
    )
    transcript = _pair(0, observation=obs) * 4
    compaction = plan_context_compaction(
        task=task,
        run_id="run-summary",
        transcript=tuple(transcript),
        previous=None,
        last_prompt_tokens=0,
        observations=(obs,),
        latest_evaluator=EvaluatorFeedback(
            status="pending",
            message="api_key=evaluator-secret pending",
            submission_id="submission-public",
        ),
        mutation_state={
            "pending": {
                "mutation-internal": {
                    "target": "https://challenge.test/app?token=mutation-secret",
                    "capability_id": "fixture.tool",
                }
            }
        },
        terminal_candidates=("official_submission_pending",),
    )
    assert compaction is not None
    summary = compaction.summary
    encoded = json.dumps(summary, ensure_ascii=False)
    for secret in (
        "objective-secret",
        "target-secret",
        "condition-secret",
        "top-secret-output",
        "session-secret",
        "evaluator-secret",
        "mutation-secret",
    ):
        assert secret not in encoded
    assert "mutation-internal" not in encoded
    assert summary["task_contract"]["objective"]
    assert summary["task_contract"]["success_conditions"]
    assert summary["task_contract"]["requires_official_submission"] is True
    assert summary["restoration_required"] is True
    assert summary["pending_mutation_count"] == 1
    assert summary["latest_evaluator"]["status"] == "pending"
    assert summary["terminal_candidates"] == ["official_submission_pending"]


def test_invalid_compaction_boundaries_policies_and_restore_state_fail_closed() -> None:
    rows = _transcript(4)
    task = _task(
        metadata={"context_compaction": {"trigger_entries": 8, "retain_entries": 4}}
    )
    good = RunContextCompaction(
        run_id="child-1",
        generation=1,
        through_entry_count=4,
        retained_entry_count=4,
        summary={"checkpoint": "bounded"},
    )
    with pytest.raises(ValueError, match="another run"):
        plan_context_compaction(
            task=task,
            run_id="run-1",
            transcript=rows,
            previous=good,
            last_prompt_tokens=0,
            observations=(),
            latest_evaluator=None,
        )
    with pytest.raises(ValueError, match="does not leave a tail"):
        plan_context_compaction(
            task=task,
            run_id="child-1",
            transcript=rows,
            previous=good.model_copy(update={"through_entry_count": 8}),
            last_prompt_tokens=0,
            observations=(),
            latest_evaluator=None,
        )
    bad_policy = _task(
        metadata={"context_compaction": {"trigger_entries": 4, "retain_entries": 4}}
    )
    with pytest.raises(ValueError, match="must exceed"):
        plan_context_compaction(
            task=bad_policy,
            run_id="run-policy",
            transcript=rows,
            previous=None,
            last_prompt_tokens=0,
            observations=(),
            latest_evaluator=None,
        )
    with pytest.raises(ValueError, match="not an object"):
        plan_context_compaction(
            task=_task(),
            run_id="run-bad",
            transcript=(rows[0], "not-a-row"),  # type: ignore[arg-type]
            previous=None,
            last_prompt_tokens=0,
            observations=(),
            latest_evaluator=None,
        )

    builder = RuntimeV3ContextBuilder()
    with pytest.raises(ValueError, match="another run"):
        builder.build(
            run_id="run-1",
            step=4,
            task=_task(),
            observations=(),
            capabilities=(),
            transcript=_transcript(8),
            context_compaction=good,
        )
    wrong_cutoff = good.model_copy(
        update={"run_id": "run-1", "through_entry_count": 8}
    )
    with pytest.raises(ValueError, match="valid transcript tail"):
        builder.build(
            run_id="run-1",
            step=4,
            task=_task(),
            observations=(),
            capabilities=(),
            transcript=_transcript(4),
            context_compaction=wrong_cutoff,
        )
    with pytest.raises(ValueError, match="missing transcript"):
        builder.build(
            run_id="run-1",
            step=4,
            task=_task(),
            observations=(),
            capabilities=(),
            transcript=(),
            context_compaction=good.model_copy(update={"run_id": "run-1"}),
        )

    event_payload = context_compacted_event_payload(good)
    event_payload["agent_instance_id"] = "child-1"
    event = RunEvent(
        event_id="event-compacted",
        run_id="parent-run",
        sequence=1,
        event_type=RunEventType.CONTEXT_COMPACTED,
        payload=event_payload,
    )
    restored, tokens = restore_context_compaction_state(
        events=(event,),
        checkpoint=None,
        run_id="child-1",
        transcript_entry_count=8,
        agent_instance_id="child-1",
    )
    assert restored == good
    assert tokens == 0
    with pytest.raises(RecoveryConflict, match="does not leave"):
        restore_context_compaction_state(
            events=(event,),
            checkpoint=None,
            run_id="child-1",
            transcript_entry_count=4,
            agent_instance_id="child-1",
        )

    mismatched_checkpoint = RunCheckpoint(
        run_id="child-1",
        event_sequence=0,
        context_generation=1,
        context_compaction=good.model_copy(update={"summary": {"different": True}}),
    )
    with pytest.raises(RecoveryConflict, match="does not match"):
        restore_context_compaction_state(
            events=(event,),
            checkpoint=mismatched_checkpoint,
            run_id="child-1",
            transcript_entry_count=8,
            agent_instance_id="child-1",
        )
    with pytest.raises(RecoveryConflict, match="lacks compaction"):
        restore_context_compaction_state(
            events=(),
            checkpoint=RunCheckpoint(
                run_id="child-1",
                event_sequence=0,
                context_generation=1,
            ),
            run_id="child-1",
            transcript_entry_count=8,
            agent_instance_id="child-1",
        )
    with pytest.raises(RecoveryConflict, match="absent"):
        restore_context_compaction_state(
            events=(),
            checkpoint=RunCheckpoint(
                run_id="child-1",
                event_sequence=0,
                context_generation=1,
                context_compaction=good,
            ),
            run_id="child-1",
            transcript_entry_count=8,
            agent_instance_id="child-1",
        )


class _RecordingModel:
    def __init__(self, actions_by_run: dict[str, list[Any]]) -> None:
        self.actions_by_run = {
            run_id: list(actions) for run_id, actions in actions_by_run.items()
        }
        self.contexts: dict[str, list[ModelVisibleContext]] = {}
        self.last_usage: dict[str, Any] = {}
        self.last_model_invocation = True

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        del capabilities
        self.contexts.setdefault(context.run_id, []).append(context)
        actions = self.actions_by_run.setdefault(
            context.run_id,
            [AgentAction(kind=ActionKind.FINISH, finish_reason="done")],
        )
        action = actions.pop(0)
        if isinstance(action, BaseException):
            raise action
        return action


class _GeneratingTools:
    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        del action, task
        return _observation(
            step,
            run_id=run_id,
            summary=f"{run_id} action result {step}",
            artifact=_artifact(f"art-{run_id}-{step}"),
            payload={"output_excerpt": f"{run_id} output {step}"},
        )


class _AcceptedVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted")


def _tool_action(step: int) -> AgentAction:
    return AgentAction(
        kind=ActionKind.TOOL,
        tool_id="fixture.tool",
        arguments={"step": step},
    )


def _tool_actions(count: int) -> list[AgentAction]:
    return [_tool_action(step) for step in range(count)]


def _capabilities() -> tuple[CapabilityDescriptor, ...]:
    return (
        CapabilityDescriptor(
            capability_id="fixture.tool",
            domains=("general",),
            description="Run a bounded fixture observation.",
        ),
    )


def test_kernel_compaction_is_one_checkpoint_transaction_and_preserves_history(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "events.sqlite3")
    task = _task(
        metadata={"context_compaction": {"trigger_entries": 12, "retain_entries": 4}}
    )
    model = _RecordingModel(
        {
            "run-kernel": _tool_actions(8)
            + [AgentAction(kind=ActionKind.FINISH, finish_reason="done")]
        }
    )
    result = AgentKernel(
        model=model,
        tools=_GeneratingTools(),
        capabilities=_capabilities(),
        verifier=_AcceptedVerifier(),
        event_store=store,
        max_steps=10,
    ).run(task, run_id="run-kernel")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.OBJECTIVE_VERIFIED
    events = store.events("run-kernel")
    compaction_events = [
        event for event in events if event.event_type == RunEventType.CONTEXT_COMPACTED
    ]
    assert len(compaction_events) == 1
    assert (
        len(
            [
                event
                for event in events
                if event.event_type == RunEventType.OBSERVATION_RECORDED
            ]
        )
        == 8
    )
    checkpoint = store.load_checkpoint("run-kernel")
    assert checkpoint is not None
    assert checkpoint.context_generation == 1
    assert checkpoint.context_compaction is not None
    assert checkpoint.context_compaction.generation == 1
    assert checkpoint.observation_pointers
    assert checkpoint.artifact_pointers

    contexts = model.contexts["run-kernel"]
    prefix_hashes = {context.stable_prefix_sha256 for context in contexts}
    assert len(prefix_hashes) == 1
    for index in range(1, 6):
        previous = contexts[index - 1].history
        current = contexts[index].history
        assert current[: len(previous)] == previous
    compacted_context = contexts[6]
    assert compacted_context.history[0]["entry_type"] == "checkpoint"
    root = compacted_context.history[0]
    assert (
        contexts[7].history[: len(compacted_context.history)]
        == compacted_context.history
    )
    assert contexts[8].history[: len(contexts[7].history)] == contexts[7].history
    assert contexts[8].history[0] == root
    _assert_model_context_has_no_internal_keys(compacted_context)
    store.close()


def test_kernel_uses_prompt_watermark_and_does_not_recompact_from_stale_tokens(
    tmp_path: Path,
) -> None:
    class WatermarkModel(_RecordingModel):
        def decide(self, context, capabilities):
            action = super().decide(context, capabilities)
            self.last_usage = {"prompt_tokens": 320_000}
            return action

    store = RuntimeV3SQLiteStore(tmp_path / "watermark.sqlite3")
    task = _task(
        metadata={
            "model_bindings": {"planner": {
                "max_context_tokens": 1_000_000,
                "context_window_tokens": 1_000_000,
            }},
            "context_compaction": {"retain_entries": 8},
        }
    )
    model = WatermarkModel(
        {
            "run-watermark": _tool_actions(5)
            + [AgentAction(kind=ActionKind.FINISH, finish_reason="done")]
        }
    )
    AgentKernel(
        model=model,
        tools=_GeneratingTools(),
        capabilities=_capabilities(),
        verifier=_AcceptedVerifier(),
        event_store=store,
        max_steps=8,
    ).run(task, run_id="run-watermark")

    compactions = [
        event
        for event in store.events("run-watermark")
        if event.event_type == RunEventType.CONTEXT_COMPACTED
    ]
    assert len(compactions) == 1
    assert compactions[0].payload["trigger_reason"] == "prompt_high_watermark"
    assert compactions[0].payload["compaction"]["trigger_prompt_tokens"] == 320_000
    assert any(
        context.history and context.history[0]["entry_type"] == "checkpoint"
        for context in model.contexts["run-watermark"]
    )
    store.close()


def test_sqlite_restart_restores_the_same_compaction_summary_once(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "resume.sqlite3")
    task = _task(
        metadata={"context_compaction": {"trigger_entries": 8, "retain_entries": 4}}
    )
    crashing_model = _RecordingModel(
        {
            "run-resume": _tool_actions(4)
            + [KeyboardInterrupt("simulated crash after compaction")]
        }
    )
    kernel = AgentKernel(
        model=crashing_model,
        tools=_GeneratingTools(),
        capabilities=_capabilities(),
        verifier=_AcceptedVerifier(),
        event_store=store,
        max_steps=8,
    )
    with pytest.raises(KeyboardInterrupt):
        kernel.run(task, run_id="run-resume")

    before = [
        event
        for event in store.events("run-resume")
        if event.event_type == RunEventType.CONTEXT_COMPACTED
    ]
    assert len(before) == 1
    first_checkpoint = store.load_checkpoint("run-resume")
    assert first_checkpoint is not None
    assert first_checkpoint.context_compaction is not None
    original_summary = first_checkpoint.context_compaction.summary

    resumed_model = _RecordingModel(
        {
            "run-resume": [
                AgentAction(kind=ActionKind.FINISH, finish_reason="resumed")
            ]
        }
    )
    resumed = AgentKernel(
        model=resumed_model,
        tools=_GeneratingTools(),
        capabilities=_capabilities(),
        verifier=_AcceptedVerifier(),
        event_store=store,
        max_steps=8,
    ).run(task, run_id="run-resume")

    assert resumed.status == RunStatus.SUCCEEDED
    after = [
        event
        for event in store.events("run-resume")
        if event.event_type == RunEventType.CONTEXT_COMPACTED
    ]
    assert len(after) == 1
    assert (
        resumed_model.contexts["run-resume"][0].history[0]["entry_type"]
        == "checkpoint"
    )
    assert (
        resumed_model.contexts["run-resume"][0].history[0]["checkpoint"]["summary"]
        == json.loads(json.dumps(original_summary))
    )
    final_checkpoint = store.load_checkpoint("run-resume")
    assert final_checkpoint is not None
    assert final_checkpoint.context_compaction is not None
    assert final_checkpoint.context_compaction.summary == original_summary
    store.close()


def test_parent_and_child_run_ids_have_independent_context_and_compaction() -> None:
    trigger = {"trigger_entries": 6, "retain_entries": 2}
    task_parent = _task(metadata={"context_compaction": trigger}).model_copy(
        update={"agent_instance_id": "parent-root"}
    )
    task_child = _task(metadata={"context_compaction": trigger}).model_copy(
        update={
            "agent_instance_id": "child-1",
            "parent_agent_instance_id": "parent-root",
        }
    )
    model = _RecordingModel(
        {
            "run-parent": _tool_actions(4)
            + [AgentAction(kind=ActionKind.FINISH, finish_reason="parent done")],
            "run-child": _tool_actions(4)
            + [AgentAction(kind=ActionKind.FINISH, finish_reason="child done")],
        }
    )
    kernel = AgentKernel(
        model=model,
        tools=_GeneratingTools(),
        capabilities=_capabilities(),
        verifier=_AcceptedVerifier(),
        max_steps=8,
    )
    parent_result = kernel.run(task_parent, run_id="run-parent")
    child_result = kernel.run(task_child, run_id="run-child")

    assert parent_result.status == RunStatus.SUCCEEDED
    assert child_result.status == RunStatus.SUCCEEDED
    assert kernel._context_compactions["run-parent"].run_id == "run-parent"
    assert kernel._context_compactions["run-child"].run_id == "run-child"
    assert kernel._context_compactions["run-parent"].generation == 1
    assert kernel._context_compactions["run-child"].generation == 1
    parent_encoded = json.dumps(
        [context.history for context in model.contexts["run-parent"]],
        ensure_ascii=False,
    )
    child_encoded = json.dumps(
        [context.history for context in model.contexts["run-child"]],
        ensure_ascii=False,
    )
    assert "run-parent action result" not in child_encoded
    assert "run-child action result" not in parent_encoded
    assert any(
        context.history and context.history[0]["entry_type"] == "checkpoint"
        for context in model.contexts["run-parent"]
    )
    assert any(
        context.history and context.history[0]["entry_type"] == "checkpoint"
        for context in model.contexts["run-child"]
    )


class _PrefixCacheProvider:
    def __init__(self, *, capability_id: str) -> None:
        self.capability_id = capability_id
        self.previous_payload: dict[str, Any] | None = None
        self.rates: list[tuple[int, int]] = []
        self.messages: list[list[dict[str, Any]]] = []
        self.payloads: list[dict[str, Any]] = []
        self.turn = 0

    @staticmethod
    def _wire(payload: dict[str, Any]) -> str:
        def encoded(value: Any) -> str:
            return json.dumps(
                value,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )

        return (
            '{"tools":'
            + encoded(payload.get("tools", []))
            + ',"tool_choice":'
            + encoded(payload.get("tool_choice", ""))
            + ',"temperature":'
            + encoded(payload.get("temperature", 0))
            + ',"messages":'
            + encoded(payload.get("messages", []))
            + "}"
        )

    @staticmethod
    def _common_prefix_length(left: str, right: str) -> int:
        limit = min(len(left), len(right))
        index = 0
        while index < limit and left[index] == right[index]:
            index += 1
        return index

    def chat(self, messages: list[dict[str, Any]], **kwargs: Any) -> object:
        payload = {"messages": messages, **kwargs}
        current_wire = self._wire(payload)
        previous_wire = (
            self._wire(self.previous_payload) if self.previous_payload else ""
        )
        common_chars = self._common_prefix_length(previous_wire, current_wire)
        prompt_tokens = max(1, (len(current_wire) + 3) // 4)
        cached_tokens = min(prompt_tokens, common_chars // 4)
        self.rates.append((prompt_tokens, cached_tokens))
        self.messages.append(messages)
        self.payloads.append(payload)
        self.previous_payload = payload

        tool_call = {
            "id": f"call_{self.turn}",
            "type": "function",
            "function": {
                "name": capability_tool_name(self.capability_id),
                "arguments": json.dumps({"index": self.turn}),
            },
        }
        self.turn += 1
        return SimpleNamespace(
            tool_calls=(tool_call,),
            message={"content": "", "tool_calls": [tool_call]},
            usage={
                "prompt_tokens": prompt_tokens,
                "cached_prompt_tokens": cached_tokens,
                "completion_tokens": 8,
            },
        )


def test_provider_native_replay_keeps_stable_prefix_and_steady_cache_above_ninety_percent() -> None:
    task = _task(
        objective="Exercise a long append-only trajectory with one compaction.",
        metadata={"context_compaction": {"trigger_entries": 60, "retain_entries": 8}},
    )
    capabilities = (
        CapabilityDescriptor(
            capability_id="fixture.tool",
            domains=("general",),
            description=("Stable native fixture tool. " + ("catalog detail " * 240))[
                :1900
            ],
            input_schema={
                "index": {"type": "integer", "description": "fixture index"},
                "note": {"type": "string", "description": "fixture note"},
            },
        ),
        *(
            CapabilityDescriptor(
                capability_id=f"fixture.tool.{index}",
                domains=("general",),
                description=(
                    "Bounded fixture capability with a stable native schema. "
                    + ("schema-detail " * 35)
                )[:1400],
                input_schema={
                    "index": {"type": "integer", "description": "fixture index"},
                    "note": {"type": "string", "description": "fixture note"},
                },
            )
            for index in range(1, 7)
        ),
    )
    provider = _PrefixCacheProvider(capability_id="fixture.tool")
    model = ProviderNativeModelCall(
        provider,
        provider_identity="fixture",
        model_identity="fixture-flash",
    )
    builder = RuntimeV3ContextBuilder()
    transcript: list[dict[str, Any]] = []
    compaction: RunContextCompaction | None = None
    compaction_turn = -1
    for turn in range(52):
        observations = [
            _observation(
                index,
                summary=("evidence " + str(index) + " " + "detail " * 110)[:800],
                payload={
                    "output_excerpt": (
                        "result " + str(index) + " " + "data " * 100
                    )[:600]
                },
            )
            for index in range(turn)
        ]
        proposed = plan_context_compaction(
            task=task,
            run_id="run-cache",
            transcript=tuple(transcript),
            previous=compaction,
            last_prompt_tokens=int(model.last_usage.get("prompt_tokens") or 0),
            observations=tuple(observations),
            latest_evaluator=None,
        )
        if proposed is not None:
            compaction = proposed
            compaction_turn = turn
        context = builder.build(
            run_id="run-cache",
            step=turn,
            task=task,
            observations=tuple(observations),
            capabilities=capabilities,
            transcript=tuple(transcript),
            context_compaction=compaction,
        )
        action = model(context, capabilities)
        assert action["kind"] == ActionKind.TOOL.value
        observation = _observation(
            turn,
            summary=("evidence " + str(turn) + " " + "detail " * 110)[:800],
            payload={
                "output_excerpt": (
                    "result " + str(turn) + " " + "data " * 100
                )[:600]
            },
        )
        transcript.extend(_pair(turn, observation=observation))

    assert compaction is not None
    assert compaction_turn == 30
    assert compaction.generation == 1
    first_system = provider.messages[0][0]
    assert all(messages[0] == first_system for messages in provider.messages)
    assert provider.messages[compaction_turn][1]["role"] == "user"
    assert provider.messages[compaction_turn][1]["content"].startswith(
        "Compacted history checkpoint:"
    )
    assert provider.messages[-1][1] == provider.messages[compaction_turn][1]

    for label, steady in (
        ("before_compaction", provider.rates[compaction_turn - 10 : compaction_turn]),
        ("after_compaction", provider.rates[compaction_turn + 12 : compaction_turn + 22]),
    ):
        assert len(steady) == 10
        total_prompt = sum(item[0] for item in steady)
        total_cached = sum(item[1] for item in steady)
        cache_hit_rate = total_cached / total_prompt
        assert cache_hit_rate >= 0.90, {
            "window": label,
            "cache_hit_rate": cache_hit_rate,
            "rates": provider.rates[compaction_turn:],
        }


def test_proof_graph_workboard_preserves_prefix_and_steady_cache_floor() -> None:
    task = _task(
        objective="Exercise proof-graph working memory without rewriting cache prefix.",
        metadata={
            "context_compaction": {
                "trigger_entries": 80,
                "retain_entries": 8,
            },
            "context_selection_policy": {
                "mode": "proof_graph",
                "max_evidence": 24,
                "max_observations": 12,
                "recent_tail": 6,
                "max_facts": 8,
                "max_checks": 5,
            },
        },
    ).model_copy(
        update={
            "outcome_contract": OutcomeContract(
                outcome_id="proof-cache-outcome",
                kind=OutcomeKind.OBJECTIVE,
                evaluator_required=False,
                required_evidence_kinds=(
                    "impact_proof",
                    "cleanup_proof",
                ),
            )
        }
    )
    capabilities = (
        CapabilityDescriptor(
            capability_id="fixture.tool",
            domains=("general",),
            description=("Stable native fixture tool. " + ("catalog detail " * 160))[
                :1400
            ],
            input_schema={
                "index": {"type": "integer", "description": "fixture index"},
                "note": {"type": "string", "description": "fixture note"},
            },
        ),
    )
    provider = _PrefixCacheProvider(capability_id="fixture.tool")
    model = ProviderNativeModelCall(
        provider,
        provider_identity="fixture",
        model_identity="fixture-flash",
    )
    builder = RuntimeV3ContextBuilder()
    transcript: list[dict[str, Any]] = []
    compaction: RunContextCompaction | None = None
    previous_generation = 0
    compaction_turns: list[int] = []
    proof_artifact = _artifact("proof-impact", summary="Verified impact detail")
    impact_evidence = EvidenceRef(
        evidence_id="ev-proof-impact",
        observation_id="obs-proof-impact",
        artifact=proof_artifact,
        target="https://target.test",
        kind="impact_proof",
        summary="Impact is directly observed on the authorized target.",
    )
    impact_observation = Observation(
        observation_id="obs-proof-impact",
        run_id="run-cache",
        step=0,
        kind="tool",
        status="ok",
        source_capability="fixture.tool",
        trust_level="capability",
        summary="Impact proof collected.",
        target="https://target.test",
        evidence_refs=(impact_evidence,),
        payload={"output_excerpt": "impact confirmed"},
    )
    verdict_observation = Observation(
        observation_id="obs-proof-verdict",
        run_id="run-cache",
        step=1,
        kind="verdict",
        status="ok",
        source_capability="judge",
        trust_level="platform",
        summary="Accepted finding: the observed behavior proves the objective.",
        target="https://target.test",
        evidence_refs=(impact_evidence,),
        payload={"canonical_finding_id": "finding-proof-impact"},
    )

    for turn in range(70):
        observations = [
            _observation(
                index,
                summary=("evidence " + str(index) + " " + "detail " * 80)[:700],
                payload={
                    "output_excerpt": (
                        "result " + str(index) + " " + "data " * 80
                    )[:520]
                },
            )
            for index in range(turn)
        ]
        if turn >= 1:
            observations = [
                impact_observation,
                *( [verdict_observation] if turn >= 2 else [] ),
                *observations,
            ]
        proposed = plan_context_compaction(
            task=task,
            run_id="run-cache",
            transcript=tuple(transcript),
            previous=compaction,
            last_prompt_tokens=int(model.last_usage.get("prompt_tokens") or 0),
            observations=tuple(observations),
            latest_evaluator=None,
        )
        new_compaction = False
        if proposed is not None:
            compaction = proposed
            if proposed.generation > previous_generation:
                compaction_turns.append(turn)
                previous_generation = proposed.generation
                new_compaction = True
        context = builder.build(
            run_id="run-cache",
            step=turn,
            task=task,
            observations=tuple(observations),
            capabilities=capabilities,
            transcript=tuple(transcript),
            context_compaction=compaction,
        )
        assert context.workboard.proof_selection_mode == "proof_graph"
        if turn >= 2:
            assert context.workboard.open_requirements
            assert context.workboard.verified_facts
            assert context.workboard.next_evidence_checks
            assert context.workboard.proof_frontier
        previous_messages = provider.messages[-1] if provider.messages else None
        action = model(context, capabilities)
        assert action["kind"] == ActionKind.TOOL.value
        current_messages = provider.messages[-1]
        if previous_messages is not None and not new_compaction:
            assert current_messages[: len(previous_messages)] == previous_messages
        observation = _observation(
            turn,
            summary=("evidence " + str(turn) + " " + "detail " * 80)[:700],
            payload={
                "output_excerpt": (
                    "result " + str(turn) + " " + "data " * 80
                )[:520]
            },
        )
        transcript.extend(_pair(turn, observation=observation))
        if turn == 1:
            plan_action = AgentAction(
                kind=ActionKind.REFLECT,
                reflection="Build a bounded proof-obligation plan.",
                arguments={
                    "proof_plan": {
                        "revision": 1,
                        "nodes": [
                            {"label": "Prove objective", "operator": "and"},
                            {
                                "label": "Impact evidence",
                                "parent": "Prove objective",
                                "verification_signal": "evidence:impact_proof",
                            },
                            {
                                "label": "Cleanup obligation",
                                "parent": "Prove objective",
                                "verification_signal": "evidence:cleanup_proof",
                            },
                        ],
                    }
                },
            )
            transcript.extend(
                [
                    {
                        "_id": "action-cache-proof-plan",
                        "entry_type": "action",
                        "turn": 1,
                        "action": plan_action.model_dump(mode="json"),
                    },
                    {
                        "_id": "obs-cache-proof-plan",
                        "entry_type": "observation",
                        "turn": 1,
                        "kind": "reflection",
                        "status": "ok",
                        "summary": "Bounded proof plan recorded.",
                    },
                ]
            )

    assert all(
        payload.get("tools") == provider.payloads[0].get("tools")
        for payload in provider.payloads
    )
    assert compaction_turns
    assert all(messages[0] == provider.messages[0][0] for messages in provider.messages)
    excluded = {
        index
        for turn in compaction_turns
        for index in range(max(0, turn - 2), min(len(provider.rates), turn + 3))
    }
    steady = [
        rate
        for index, rate in enumerate(provider.rates)
        if index >= 5 and index not in excluded
    ]
    assert len(steady) >= 20
    cache_hit_rate = sum(cached for _prompt, cached in steady) / sum(
        prompt for prompt, _cached in steady
    )
    assert cache_hit_rate >= 0.90, {
        "cache_hit_rate": cache_hit_rate,
        "compaction_turns": compaction_turns,
        "rates": provider.rates,
    }


def test_sqlite_store_keeps_compaction_event_and_checkpoint_atomic(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "atomic.sqlite3")
    task = _task()
    store.create_run("run-atomic", task)
    compaction = RunContextCompaction(
        run_id="run-atomic",
        generation=1,
        through_entry_count=2,
        retained_entry_count=2,
        summary={"bounded": True},
    )
    event = store.append_event(
        "run-atomic",
        RunEventType.CONTEXT_COMPACTED,
        context_compacted_event_payload(compaction),
        idempotency_key="context-compacted:run-atomic:1",
        checkpoint=RunCheckpoint(
            run_id="run-atomic",
            event_sequence=0,
            context_generation=1,
            context_compaction=compaction,
        ),
    )
    checkpoint = store.load_checkpoint("run-atomic")
    assert checkpoint is not None
    assert checkpoint.event_sequence == event.sequence
    assert checkpoint.context_compaction == compaction
    store.close()
