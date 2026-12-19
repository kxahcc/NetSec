"""Whether a project has been cancelled, derived from the run's own records.

Cancelling a project is a decision an operator makes about the whole engagement, so it is
recorded as an *event* -- the same way every other decision in this system is kept -- and
derived on read.  Two things follow, and both are why it is not a column:

* both stores (the in-memory one and the persistent one) agree without a schema change;
* "cancelled" is a fact with a time and an author, so the console can say who cancelled it
  and when instead of showing a flag nobody can explain.

The rule is "the latest decision wins": cancelling and restoring are two events, and the
most recent one is the state.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

CANCELLED_EVENT = "engagement.cancelled"
RESTORED_EVENT = "engagement.restored"


def _event_type(event: Any) -> str:
    value = getattr(event, "event_type", None)
    if value is None and isinstance(event, Mapping):
        value = event.get("event_type")
    return str(value or "")


def engagement_cancelled(events: Sequence[Any]) -> bool:
    """True when the most recent lifecycle decision was a cancellation."""

    for event in reversed(tuple(events)):
        event_type = _event_type(event)
        if event_type == CANCELLED_EVENT:
            return True
        if event_type == RESTORED_EVENT:
            return False
    return False


def lifecycle_reading(events: Sequence[Any]) -> dict[str, Any]:
    """What the console shows: the state, and the decision that put it there."""

    cancelled = engagement_cancelled(events)
    who = ""
    when = ""
    for event in reversed(tuple(events)):
        if _event_type(event) not in {CANCELLED_EVENT, RESTORED_EVENT}:
            continue
        who = str(getattr(event, "actor", "") or "")
        created = getattr(event, "created_at", "")
        when = created.isoformat() if hasattr(created, "isoformat") else str(created or "")
        break
    return {"cancelled": cancelled, "decided_by": who, "decided_at": when}
