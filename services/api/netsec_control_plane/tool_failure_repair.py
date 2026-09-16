"""Did a tool failure actually get repaired? (F29)

Every failure already carries a class, a summary and an actionable
``repair_guidance``.  What nothing measured is the outcome: did the next attempt
of that tool work, fail the same way again, or never happen?  Without that, "the
agent recovers from tool failures" is an opinion, and a failure that repeats for
a whole run looks exactly like one that was fixed.

The reading pairs a failure with the **next executed call of the same tool** in
the same engagement:

* ``repaired``  -- the next call completed (the guidance landed, or the tool just
  needed a second try);
* ``repeated``  -- the next call failed again ("the same class keeps failing" is
  the signal a repair actually has to fix);
* ``blocked``   -- the only further calls were refused by a platform bound
  (repeat limit / read budget): the agent tried, the harness said no;
* ``no_retry``  -- the tool was never called again (the run moved on, which is
  not a repair -- it is an unanswered failure).

Where the class comes from matters, so it is read from the producer rather than
guessed (the F38 lesson).  On a failed call the Agent Worker writes the
executor's ``failure_class`` into ``error_message`` and the envelope's
``failure_category`` into ``metadata.failure_category``; the two can disagree
(r11: three nuclei timeouts carry ``failure_category=dependency_missing``), so
the disagreement is counted and named instead of silently reconciled.  That is
what surfaced F41.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: A call the platform refused is a failure the model did not get to make; it is
#: counted apart from a real tool failure (F27 counts the same events as limits).
SUPPRESSED_STATUSES = frozenset(
    {"repeated_failure_suppressed", "repeated_read_suppressed", "read_budget_suppressed"}
)
#: Statuses that mean "this call produced no observation".  A live run only
#: writes ``failed``; the others are accepted so a future producer cannot make
#: failures vanish from the reading.
FAILED_STATUSES = frozenset({"failed", "error", "timeout"})
#: ``failure_category`` values that carry no information (they are the producer's
#: own "we could not tell" fills, not a class).
_EMPTY_CATEGORIES = frozenset({"", "unknown", "execution_error", "none"})


def _body(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return {}
    inner = payload.get("payload")
    return inner if isinstance(inner, Mapping) else payload


def _status(event: Any) -> str:
    return str(_body(event).get("status") or "").strip().lower()


def _class_of(body: Mapping[str, Any]) -> tuple[str, str]:
    """``(failure_class, envelope_category)`` for one call; either may be empty."""

    metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
    envelope_category = str(
        metadata.get("failure_category") or metadata.get("failure_class") or ""
    ).strip()
    # The worker writes the executor's failure class here on a failed call.
    failure_class = str(body.get("error_message") or "").strip()
    return (failure_class or envelope_category or "unclassified"), envelope_category


def summarize_tool_failures(events: Iterable[Any]) -> dict[str, Any]:
    """Pair every tool failure with what happened on the next call of that tool."""

    rows: list[tuple[str, str, str, str, bool]] = []
    suppressed = 0
    for event in events or ():
        if str(getattr(event, "event_type", "") or "") != "agent_runtime.tool_call_completed":
            continue
        body = _body(event)
        status = _status(event)
        is_suppressed = status in SUPPRESSED_STATUSES
        if is_suppressed:
            suppressed += 1
        failure_class, envelope_category = _class_of(body)
        rows.append(
            (
                str(body.get("tool_id") or "").strip() or "unknown_tool",
                status,
                failure_class,
                envelope_category,
                is_suppressed,
            )
        )

    outcomes = {"repaired": 0, "repeated": 0, "blocked": 0, "no_retry": 0}
    per_class: dict[str, dict[str, int]] = {}
    mismatches: list[str] = []
    failures = 0
    for index, (tool_id, status, failure_class, envelope_category, _live) in enumerate(rows):
        if status not in FAILED_STATUSES:
            continue
        failures += 1
        if (
            envelope_category
            and envelope_category.lower() not in _EMPTY_CATEGORIES
            and envelope_category != failure_class
            and len(mismatches) < 5
        ):
            mismatches.append(f"{tool_id}:{failure_class}!={envelope_category}")
        bucket = per_class.setdefault(
            failure_class, {"repaired": 0, "repeated": 0, "blocked": 0, "no_retry": 0}
        )
        later = [row for row in rows[index + 1 :] if row[0] == tool_id]
        following = next((row for row in later if not row[4]), None)
        if following is None:
            outcome = "blocked" if any(row[4] for row in later) else "no_retry"
        elif following[1] in FAILED_STATUSES:
            outcome = "repeated"
        else:
            outcome = "repaired"
        outcomes[outcome] += 1
        bucket[outcome] += 1

    return {
        "tool_failure_count": failures,
        "tool_failure_repaired_count": outcomes["repaired"],
        "tool_failure_repeated_count": outcomes["repeated"],
        "tool_failure_blocked_count": outcomes["blocked"],
        "tool_failure_no_retry_count": outcomes["no_retry"],
        "tool_failure_suppressed_count": suppressed,
        "tool_failure_repaired_ratio": (
            round(outcomes["repaired"] / failures, 4) if failures else 0.0
        ),
        "tool_failure_repeated_ratio": (
            round(outcomes["repeated"] / failures, 4) if failures else 0.0
        ),
        "tool_failure_by_class": {key: dict(value) for key, value in sorted(per_class.items())},
        "tool_failure_class_mismatch_count": len(mismatches),
        "tool_failure_class_mismatches": tuple(mismatches),
        "tool_failure_readable": (
            f"failures={failures} repaired={outcomes['repaired']} "
            f"repeated={outcomes['repeated']} blocked={outcomes['blocked']} "
            f"no_retry={outcomes['no_retry']}"
            if failures
            else "no tool failures recorded"
        ),
    }
