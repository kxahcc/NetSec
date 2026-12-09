from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from netsec_runtime_v3_contracts import (
    RunStatus,
    TaskSpec,
    TerminationReason,
)

from .outcomes import outcome_contract_for_task


@dataclass(frozen=True)
class FinishProposalDecision:
    status: RunStatus | None = None
    reason: TerminationReason | None = None
    requires_evaluator: bool = False
    requires_cleanup: bool = False
    feedback: str = ""


@dataclass(frozen=True)
class TerminationDecision:
    status: RunStatus | None = None
    reason: TerminationReason | None = None
    pause: bool = False
    feedback: str = ""


class RuntimeTerminationEvaluator:
    """Single consumer for finish proposals and external verdict authority."""

    def evaluate_finish(
        self,
        task: TaskSpec,
        *,
        has_verifier: bool,
        pending_mutation_ids: Sequence[str],
    ) -> FinishProposalDecision:
        outcome = outcome_contract_for_task(task)
        if outcome.evaluator_required:
            return FinishProposalDecision(
                requires_evaluator=True,
                feedback=(
                    "This outcome succeeds only after an official evaluator "
                    "accepts a submitted solution."
                ),
            )
        if outcome.cleanup_required and pending_mutation_ids:
            return FinishProposalDecision(
                requires_cleanup=True,
                feedback=(
                    "Cleanup is still required because side effects remain "
                    "unverified. Inspect and restore the target before finishing."
                ),
            )
        if not has_verifier:
            return FinishProposalDecision(
                status=RunStatus.PARTIAL,
                reason=TerminationReason.MODEL_FINISHED,
            )
        return FinishProposalDecision()

    def classify_verification(
        self,
        status: str,
        message: str = "",
    ) -> TerminationDecision:
        if status == "accepted":
            return TerminationDecision(
                status=RunStatus.SUCCEEDED,
                reason=TerminationReason.OBJECTIVE_VERIFIED,
            )
        if status == "pending":
            return TerminationDecision(
                pause=True,
                reason=TerminationReason.VERIFICATION_PENDING,
                feedback=message,
            )
        return TerminationDecision(feedback=message)

    def classify_evaluator(
        self,
        status: str,
        message: str = "",
    ) -> TerminationDecision:
        if status == "accepted":
            return TerminationDecision(
                status=RunStatus.SUCCEEDED,
                reason=TerminationReason.EVALUATOR_ACCEPTED,
            )
        if status == "pending":
            return TerminationDecision(
                pause=True,
                reason=TerminationReason.EVALUATOR_PENDING,
                feedback=message,
            )
        return TerminationDecision(feedback=message)
