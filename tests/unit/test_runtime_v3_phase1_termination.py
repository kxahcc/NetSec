from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import RuntimeTerminationEvaluator  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunStatus,
    TaskSpec,
    TerminationReason,
)


def _task(task_type: str) -> TaskSpec:
    return TaskSpec(
        task_id=f"task-{task_type}",
        objective="Complete the task.",
        task_type=task_type,
    )


def test_finish_proposal_enforces_evaluator_and_cleanup_authority() -> None:
    evaluator = RuntimeTerminationEvaluator()

    evaluator_required = evaluator.evaluate_finish(
        _task("ctf"),
        has_verifier=True,
        pending_mutation_ids=(),
    )
    cleanup_blocked = evaluator.evaluate_finish(
        _task("web"),
        has_verifier=True,
        pending_mutation_ids=("mutation-1",),
    )
    no_verifier = evaluator.evaluate_finish(
        _task("general"),
        has_verifier=False,
        pending_mutation_ids=(),
    )

    assert evaluator_required.requires_evaluator is True
    assert evaluator_required.status is None
    assert cleanup_blocked.status is None
    assert "cleanup" in cleanup_blocked.feedback.casefold()
    assert no_verifier.status == RunStatus.PARTIAL
    assert no_verifier.reason == TerminationReason.MODEL_FINISHED


def test_verification_and_evaluator_terminal_classification() -> None:
    evaluator = RuntimeTerminationEvaluator()

    accepted = evaluator.classify_verification("accepted")
    pending = evaluator.classify_verification("pending", "waiting")
    rejected = evaluator.classify_verification("rejected", "missing proof")
    evaluator_pending = evaluator.classify_evaluator("pending", "waiting")
    evaluator_rejected = evaluator.classify_evaluator("rejected", "wrong")

    assert accepted.status == RunStatus.SUCCEEDED
    assert accepted.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert pending.pause is True
    assert pending.reason == TerminationReason.VERIFICATION_PENDING
    assert rejected.status is None
    assert evaluator_pending.pause is True
    assert evaluator_pending.reason == TerminationReason.EVALUATOR_PENDING
    assert evaluator_rejected.status is None
