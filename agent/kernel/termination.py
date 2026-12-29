from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from netsec_runtime_v3_contracts import (
    RunStatus,
    TaskSpec,
    TerminationReason,
)

from agent.kernel.outcomes import outcome_contract_for_task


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

    @staticmethod
    def _cleanup_decision(
        pending_mutation_ids: Sequence[str],
    ) -> FinishProposalDecision:
        if not pending_mutation_ids:
            return FinishProposalDecision()
        return FinishProposalDecision(
            requires_cleanup=True,
            feedback=(
                "Cleanup is still required because side effects remain "
                "unverified. Inspect the target, restore it, and obtain a fresh "
                "read-only readback before completing the task."
            ),
        )

    def evaluate_submission(
        self,
        *,
        pending_mutation_ids: Sequence[str],
    ) -> FinishProposalDecision:
        """Block official submission while target side effects are unresolved."""

        return self._cleanup_decision(pending_mutation_ids)

    def evaluate_finish(
        self,
        task: TaskSpec,
        *,
        has_verifier: bool,
        pending_mutation_ids: Sequence[str],
    ) -> FinishProposalDecision:
        cleanup_decision = self._cleanup_decision(pending_mutation_ids)
        if cleanup_decision.requires_cleanup:
            return cleanup_decision
        outcome = outcome_contract_for_task(task)
        if outcome.evaluator_required:
            return FinishProposalDecision(
                requires_evaluator=True,
                feedback=(
                    "This outcome succeeds only after an official evaluator "
                    "accepts a submitted solution."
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
        *,
        completion: str = "complete",
    ) -> TerminationDecision:
        if status == "accepted":
            if completion != "complete":
                return TerminationDecision(
                    feedback=message
                    or (
                        "The official evaluator accepted this submission, but "
                        "the task is not complete yet; continue only with "
                        "unresolved work."
                    )
                )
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
