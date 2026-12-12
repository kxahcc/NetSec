from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    ModelProviderAdapter,
    RuntimeV3ContextBuilder,
    RuntimeTerminationEvaluator,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    AgentStep,
    ContextWorkboard,
    Observation,
    RunStatus,
    TaskSpec,
    ToolInvocation,
)


def test_phase1_contracts_round_trip() -> None:
    step = AgentStep(
        run_id="run-1",
        step=1,
        action_id="action-1",
        status="accepted",
        observation_ids=("obs-1",),
    )
    invocation = ToolInvocation(
        invocation_id="tool-1",
        run_id="run-1",
        step=1,
        action_id="action-1",
        capability_id="fixture.read",
        status="completed",
    )
    workboard = ContextWorkboard(
        open_observation_count=1,
        latest_error="timeout",
        observation_ids=("obs-1",),
        evidence_ids=("evidence-1",),
    )

    assert step.observation_ids == ("obs-1",)
    assert invocation.capability_id == "fixture.read"
    assert workboard.latest_error == "timeout"
    assert AgentStep.model_validate_json(step.model_dump_json()) == step
    assert ToolInvocation.model_validate_json(invocation.model_dump_json()) == invocation


def test_context_workboard_carries_unresolved_facts_without_internal_dsl() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-1",
        step=2,
        task=TaskSpec(
            task_id="task-1",
            objective="Inspect the target.",
            task_type="general",
        ),
        observations=(
            Observation(
                observation_id="obs-1",
                run_id="run-1",
                step=0,
                kind="tool_error",
                status="error",
                summary="provider timed out",
            ),
            Observation(
                observation_id="obs-2",
                run_id="run-1",
                step=1,
                kind="model_observation",
                status="ok",
                trust_level="model",
                summary="retry with a narrower request",
            ),
        ),
        capabilities=(),
        pending_mutation_ids=("mutation-1",),
    )

    assert context.workboard.open_observation_count == 2
    assert context.workboard.latest_error == "provider timed out"
    assert context.workboard.restoration_required is True
    assert context.workboard.cleanup_pending == ()
    dumped = context.model_dump(mode="json")
    assert "obligation_id" not in dumped
    assert "repair_shape" not in dumped
    assert "mutation-1" not in str(dumped)


def test_provider_adapter_and_termination_evaluator_are_public_contracts() -> None:
    adapter = ModelProviderAdapter(call=lambda _context, _capabilities: None, max_attempts=2)
    evaluator = RuntimeTerminationEvaluator()

    assert adapter.max_attempts == 2
    assert evaluator.classify_verification(status="accepted").status == RunStatus.SUCCEEDED
