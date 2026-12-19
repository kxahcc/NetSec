"""Two terminal shapes, and the daemon has to know both (C68, 2026-09-18).

The stage-boundary run read ``graph_run=completed`` with its report written and
``open_obligation_count=0`` on the ledger -- and the worker pool was still ``running``,
advancing generations of a run that had nothing left to advance, until it was stopped by
hand.  Two things were keyed on the disposal lane:

* the daemon's "is this engagement finished?" test required a Host run to exist at all, so
  a run whose obligations were proved without the lane could never look finished;
* the state projection called "selected targets and no Host runs yet" a blocker, which is
  simply what the run looks like before an obligation needs the lane.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for candidate in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane"):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from netsec_legacy_v2_runtime.agent_worker_daemon import _row_structurally_finished  # noqa: E402
from netsec_control_plane.app_helpers import _latest_graph_run_status  # noqa: E402


def _row(**metrics: object) -> dict:
    return {"engagement_id": "eng-1", "current_phase": "web_surface_assessment", "metrics": dict(metrics)}


def test_a_completed_graph_run_is_terminal_even_with_no_host_runs() -> None:
    assert _row_structurally_finished(
        _row(host_run_count=0, latest_graph_run_status="completed")
    )


def test_a_running_graph_is_not_terminal() -> None:
    """The graph's own last word, not a count of Host runs, decides."""

    for status in ("running", "interrupted", "blocked", ""):
        assert not _row_structurally_finished(
            _row(host_run_count=0, latest_graph_run_status=status)
        ), status


def test_a_running_host_run_keeps_the_engagement_unfinished() -> None:
    """A lane that is still working is work, whatever the graph said last."""

    assert not _row_structurally_finished(
        _row(
            host_run_count=1,
            running_host_run_count=1,
            latest_graph_run_status="completed",
        )
    )


def test_the_host_run_shape_still_counts_as_terminal() -> None:
    """The branch that existed before is kept: every Host run terminal, phase reviewed."""

    reviewed = {
        "engagement_id": "eng-1",
        "current_phase": "host_run_review",
        "metrics": {
            "host_run_count": 2,
            "running_host_run_count": 0,
            "prepared_host_run_count": 0,
            "completed_host_run_count": 2,
        },
    }
    assert _row_structurally_finished(reviewed)

    still_preparing = {
        **reviewed,
        "metrics": {**reviewed["metrics"], "prepared_host_run_count": 1},
    }
    assert not _row_structurally_finished(still_preparing)


def test_the_status_reading_comes_from_the_last_graph_generation() -> None:
    from types import SimpleNamespace

    events = (
        SimpleNamespace(event_type="agent_framework.graph_run", payload={"status": "blocked"}),
        SimpleNamespace(event_type="agent_runtime.task_created", payload={}),
        SimpleNamespace(event_type="agent_framework.graph_run", payload={"status": "completed"}),
    )

    assert _latest_graph_run_status(events) == "completed"
    assert _latest_graph_run_status(()) == ""
