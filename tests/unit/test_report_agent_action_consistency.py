"""The report must not claim open operator cards the console refuses to show.

The console filters worker-report candidates down to the ones that are still
actionable (stale cards from cancelled/completed tasks, or from a proof-loop
that already finished, are hidden).  The report counted the raw candidate
stream, so one engagement read "7 open agent actions" in the report while the
operator saw an empty action list.  Both now come from the same filter, and the
raw number stays available under an explicit name.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web_intel"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.reporting import _actionable_agent_actions  # noqa: E402
from netsec_v2_contracts import AgentActionCandidateStatus  # noqa: E402


def _candidate(
    status: AgentActionCandidateStatus,
    *,
    task_id: str,
    action_type: str = "inspect_host_runtime",
) -> SimpleNamespace:
    return SimpleNamespace(
        status=status,
        action_type=action_type,
        suggested_profile_updates={"runtime.task_id": task_id},
    )


def test_cards_from_a_finished_host_run_are_not_reported_as_open() -> None:
    """A succeeded Host run leaves no resumable work behind."""

    candidates = (_candidate(AgentActionCandidateStatus.AWAITING_USER, task_id="t1"),)
    host_runs = (SimpleNamespace(status="succeeded"),)
    assert _actionable_agent_actions(
        candidates,
        engagement_id="eng-1",
        host_runs=host_runs,
    ) == ()


def test_cards_survive_when_the_run_did_not_succeed() -> None:
    candidates = (_candidate(AgentActionCandidateStatus.AWAITING_USER, task_id="t1"),)
    host_runs = (SimpleNamespace(status="failed"),)
    assert len(
        _actionable_agent_actions(candidates, engagement_id="eng-1", host_runs=host_runs)
    ) == 1
