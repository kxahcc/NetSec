"""Focused budget-continuation projections for CompetitionHarness."""

from __future__ import annotations

from typing import Any

from .challenge_session_models import ChallengeSessionRecord, SessionStatus
from .headless_budget import persisted_budget_state


def competition_budget_fields(database_path: str, run_id: str) -> dict[str, Any]:
    state = persisted_budget_state(database_path, run_id)
    snapshot = state.get("snapshot") if isinstance(state, dict) else None
    return {
        "execution_budget": (
            dict(snapshot) if isinstance(snapshot, dict) else None
        ),
        "budget_exhausted_fields": (
            tuple(state.get("exhausted_fields") or ())
            if isinstance(state, dict)
            else ()
        ),
    }


def is_budget_continuable(
    record: ChallengeSessionRecord,
    limit_overrides: Any,
) -> bool:
    return bool(
        record.status is SessionStatus.PARTIAL
        and str(record.result.get("run_reason") or "") == "budget_exhausted"
        and limit_overrides is not None
    )


def release_budget_resumable(
    harness: Any,
    session_id: str,
) -> ChallengeSessionRecord:
    record = harness.sessions.get(session_id)
    if (
        record.status is SessionStatus.PARTIAL
        and str(record.result.get("run_reason") or "") == "budget_exhausted"
    ):
        harness._cleanup_source_stage(record)
        return harness.sessions.finalize_budget_partial(session_id)
    return record


__all__ = [
    "competition_budget_fields",
    "is_budget_continuable",
    "release_budget_resumable",
]
