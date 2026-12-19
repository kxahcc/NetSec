"""Cancelling a project is a decision, derived from the run's own records.

The console must be able to say "this project is cancelled, and cannot be resumed until it
is restored".  Keeping that as a flag on a record would mean two stores to migrate and a
fact nobody can explain; keeping it as an event means it has a time and an author, and the
latest decision wins.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.engagement_lifecycle import (  # noqa: E402
    CANCELLED_EVENT,
    RESTORED_EVENT,
    engagement_cancelled,
    lifecycle_reading,
)


class _Event:
    def __init__(self, event_type: str, *, actor: str = "operator", when: str = "2026-09-18T00:00:00Z") -> None:
        self.event_type = event_type
        self.actor = actor
        self.created_at = when


def test_a_project_with_no_decision_is_not_cancelled() -> None:
    assert engagement_cancelled(()) is False
    assert engagement_cancelled((_Event("engagement.created"),)) is False


def test_the_latest_decision_wins() -> None:
    """Cancel then restore is live again; restore then cancel is stopped."""

    assert engagement_cancelled((_Event(CANCELLED_EVENT), _Event(RESTORED_EVENT))) is False
    assert engagement_cancelled((_Event(RESTORED_EVENT), _Event(CANCELLED_EVENT))) is True


def test_the_reading_says_who_decided_and_when() -> None:
    reading = lifecycle_reading(
        (_Event("engagement.created"), _Event(CANCELLED_EVENT, actor="alice", when="2026-09-18T10:00:00Z"))
    )
    assert reading["cancelled"] is True
    assert reading["decided_by"] == "alice"
    assert reading["decided_at"] == "2026-09-18T10:00:00Z"


def test_plain_mappings_are_read_the_same_way() -> None:
    """The ledger and the event feed both hand this function what they hold."""

    assert engagement_cancelled(({"event_type": CANCELLED_EVENT},)) is True
