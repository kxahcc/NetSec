from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from agent.harness.context import RuntimeV3ContextBuilder  # noqa: E402
from agent.harness.target_recovery import assess_target_recovery  # noqa: E402
from agent.kernel.lifecycle_state import mutation_state  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    CapabilityDescriptor,
    EffectClass,
    Observation,
    TaskSpec,
    TargetLifecycleMode,
)


def _observation(
    index: int,
    *,
    status: str,
    error_code: ActionErrorCode | None = None,
    generation: int = 1,
) -> Observation:
    return Observation(
        observation_id=f"obs-recovery-{index}",
        run_id="run-recovery",
        step=index,
        kind="tool_result",
        status=status,
        error_code=error_code,
        source_capability="http.request",
        trust_level="capability",
        summary="target probe",
        target="http://10.0.0.5:8080/",
        payload={"target_generation": generation},
    )


def test_recovery_belief_requires_repeated_target_failures_before_reset() -> None:
    validation_error = _observation(
        0,
        status="blocked",
        error_code=ActionErrorCode.INVALID_ARGUMENT,
    )
    after_validation = assess_target_recovery(
        (validation_error,),
        reset_available=True,
        current_generation=1,
    )
    assert after_validation.recommendation != "reset"

    first_timeout = _observation(
        1,
        status="error",
        error_code=ActionErrorCode.TIMEOUT,
    )
    second_timeout = _observation(
        2,
        status="unknown",
        error_code=ActionErrorCode.TRANSPORT_ERROR,
    )
    after_two = assess_target_recovery(
        (validation_error, first_timeout, second_timeout),
        reset_available=True,
        current_generation=1,
    )
    assert after_two.recommendation == "reset"
    assert after_two.consecutive_failures == 2
    assert after_two.expected_reset_gain > 0


def test_recovery_ignores_old_generation_failures_after_reset() -> None:
    old_fail = _observation(
        0,
        status="error",
        error_code=ActionErrorCode.TIMEOUT,
        generation=1,
    )
    old_fail_2 = _observation(
        1,
        status="error",
        error_code=ActionErrorCode.TIMEOUT,
        generation=1,
    )
    fresh_ok = _observation(2, status="ok", generation=2)
    assessment = assess_target_recovery(
        (old_fail, old_fail_2, fresh_ok),
        reset_available=True,
        current_generation=2,
    )

    assert assessment.recommendation == "continue"
    assert assessment.current_generation == 2


def test_pending_mutation_requires_cleanup_before_reset_or_continue() -> None:
    assessment = assess_target_recovery(
        (),
        pending_mutation_ids=("mutation-1",),
        reset_available=True,
        current_generation=1,
    )
    assert assessment.recommendation == "cleanup"
    assert assessment.health_probability == 0.35


def test_context_projects_recovery_assessment_without_private_ids() -> None:
    reset_capability = CapabilityDescriptor(
        capability_id="target.lifecycle.reset",
        domains=("platform", "recovery"),
        description="Platform reset.",
        input_schema={"type": "object", "additionalProperties": False},
        effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
        scope_type="none",
    )
    task = TaskSpec(
        task_id="task-recovery-context",
        objective="Recover a damaged target.",
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
        metadata={"target_lifecycle_handle": {"generation": 1}},
    )
    context = RuntimeV3ContextBuilder().build(
        run_id="run-recovery",
        step=3,
        task=task,
        observations=(
            _observation(0, status="error", error_code=ActionErrorCode.TIMEOUT),
            _observation(1, status="unknown", error_code=ActionErrorCode.TRANSPORT_ERROR),
        ),
        capabilities=(reset_capability,),
    )

    assert any("target.lifecycle.reset" in item for item in context.guidance)
    rendered = str(context.model_dump(mode="json"))
    assert "observation_id" not in rendered
    assert "target_generation" not in rendered


def test_verified_target_reset_supersedes_only_retired_target_mutations() -> None:
    target_mutation = Observation(
        observation_id="obs-mut-target",
        run_id="run-recovery",
        step=0,
        kind="tool_result",
        status="ok",
        source_capability="web.write",
        cleanup_required=True,
        target="http://10.0.0.5:8080/admin",
        payload={"mutation_id": "mut-target"},
    )
    auxiliary_mutation = Observation(
        observation_id="obs-mut-aux",
        run_id="run-recovery",
        step=1,
        kind="tool_result",
        status="ok",
        source_capability="web.write",
        cleanup_required=True,
        target="http://10.0.100.58/api",
        payload={"mutation_id": "mut-aux"},
    )
    reset = Observation(
        observation_id="obs-reset",
        run_id="run-recovery",
        step=2,
        kind="target_reset",
        status="ok",
        source_capability="target.lifecycle.reset",
        target="http://10.0.0.5:8080",
        payload={
            "cleanup_verified": True,
            "previous_endpoints": ["10.0.0.5:8080"],
        },
    )

    pending = mutation_state((target_mutation, auxiliary_mutation, reset))["pending"]
    assert "mut-target" not in pending
    assert "mut-aux" in pending
