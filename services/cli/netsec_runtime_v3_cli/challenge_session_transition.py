"""Pure Session result-to-lifecycle transition rules."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .challenge_session_models import SessionStatus


@dataclass(frozen=True)
class SessionResultTransition:
    status: SessionStatus
    run_status: str
    run_reason: str
    exit_code: int
    error: str
    paused_at: str
    compensate_paused_wall_time: bool
    cleanup_terminal: bool
    provider_failure: dict[str, Any]


def transition_session_result(
    result: Any,
    *,
    initial_status: SessionStatus,
    deadline_exceeded: bool,
    deadline_text: str,
    compensate_paused_wall_time: bool,
    now_text: str,
) -> SessionResultTransition:
    status = initial_status
    run_status = result.status.value
    run_reason = result.reason.value
    exit_code = int(result.exit_code)
    error = ""
    raw_failure = getattr(result, "provider_failure", {})
    provider_failure = dict(raw_failure) if isinstance(raw_failure, Mapping) else {}
    if deadline_exceeded and status is not SessionStatus.CANCELLED:
        status = SessionStatus.FAILED
        run_status = "failed"
        run_reason = "deadline_exceeded"
        exit_code = 20
        error = f"ChallengeSession deadline exceeded: deadline {deadline_text} elapsed"
    resumable_budget_partial = (
        status is SessionStatus.PARTIAL
        and run_reason == "budget_exhausted"
    )
    resumable_provider_failure = bool(
        status is SessionStatus.FAILED
        and run_reason == "provider_failed"
        and provider_failure.get("retryable") is True
    )
    if resumable_provider_failure:
        # Keep the Run terminal record honest while the Session stays resumable.
        status = SessionStatus.PAUSED
    cleanup_terminal = (
        status is not SessionStatus.PAUSED
        and not resumable_budget_partial
        and not resumable_provider_failure
    )
    if cleanup_terminal or resumable_budget_partial:
        paused_at = ""
        compensate = False
    elif resumable_provider_failure:
        paused_at = now_text
        compensate = True
    else:
        paused_at = now_text
        compensate = bool(compensate_paused_wall_time)
    return SessionResultTransition(
        status=status,
        run_status=run_status,
        run_reason=run_reason,
        exit_code=exit_code,
        error=error,
        paused_at=paused_at,
        compensate_paused_wall_time=compensate,
        cleanup_terminal=cleanup_terminal,
        provider_failure=provider_failure,
    )


__all__ = ["SessionResultTransition", "transition_session_result"]
