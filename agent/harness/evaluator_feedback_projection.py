from __future__ import annotations

from collections.abc import Callable

from netsec_runtime_v3_contracts import (
    EvaluatorFeedback,
    ModelVisibleEvaluatorFeedback,
)


def project_model_visible_evaluator_feedback(
    feedback: EvaluatorFeedback | None,
    *,
    redact: Callable[[str], str],
    summary_chars: int,
) -> ModelVisibleEvaluatorFeedback | None:
    if feedback is None:
        return None
    receipt = feedback.receipt
    return ModelVisibleEvaluatorFeedback(
        status=feedback.status,
        message=redact(feedback.message[:summary_chars]),
        submission_id=redact(feedback.submission_id),
        score=feedback.score,
        completion=(
            receipt.completion
            if receipt is not None
            else "complete"
            if feedback.status == "accepted"
            else "unknown"
        ),
        disposition=(
            receipt.disposition if receipt is not None else feedback.status
        ),
        completed_count=(
            receipt.completed_count if receipt is not None else None
        ),
        total_count=receipt.total_count if receipt is not None else None,
    )
