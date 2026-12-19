"""Did a tool failure actually get repaired?

Every failure already carries a class, a summary and an actionable
``repair_guidance``.  What nothing measured is the outcome: did the next attempt
of that tool work, fail the same way again, or never happen?  Without that, "the
agent recovers from tool failures" is an opinion, and a failure that repeats for
a whole run looks exactly like one that was fixed.

The reading pairs a failure with the **next executed call of the same tool** in
the same engagement:

The events are named after their status (``agent_runtime.tool_call_failed``), so
the prefix carries the state and the payload carries the detail -- reading only
``tool_call_completed`` reported "no failures" on a run that had nine of them
(r21, caught by the first real-run check of this module).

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
# counted apart from a real tool failure (F27 counts the same events as limits).
SUPPRESSED_STATUSES = frozenset(
    {"repeated_failure_suppressed", "repeated_read_suppressed", "read_budget_suppressed"}
)
#: Statuses that mean "this call produced no observation".  A live run only
#: writes ``failed``; the others are accepted so a future producer cannot make
#: failures vanish from the reading.
FAILED_STATUSES = frozenset(
    {"failed", "error", "timeout", "invalid_arguments", "blocked"}
)
#: ``failure_category`` values that carry no information (they are the producer's
#: own "we could not tell" fills, not a class).
_EMPTY_CATEGORIES = frozenset({"", "unknown", "execution_error", "none"})
#: The event type carries the status (``tool_call_completed`` / ``tool_call_failed``),
#: because the endpoint builds it as ``f"agent_runtime.tool_call_{status}"``.  Only
#: ``started`` is a non-terminal row: pairing against it would call a tool that is
#: still running "a repair".
_EVENT_PREFIX = "agent_runtime.tool_call_"
_NON_TERMINAL_STATUSES = frozenset({"started", "running", ""})
#: The two discovery tools.  A capability gap that was followed by one of these was
#: acted on as a capability gap; one that was not is the reading below (C10).
_DISCOVERY_TOOL_IDS = frozenset({"tool_search", "tool_detail"})
#: Failure classes where "the tool was wrong or absent" is a plausible reading, so a
#: next step that neither retried nor searched wasted the failure's information.
_CAPABILITY_GAP_CLASSES = frozenset(
    {
        "dependency_missing",
        "file_not_found",
        "tool_misuse",
        "invalid_arguments",
        "tool_failure",
        "unknown_tool",
    }
)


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
    seen_host_calls: set[str] = set()
    for event in events or ():
        event_type = str(getattr(event, "event_type", "") or "")
        # Host target-loop calls are persisted in the turn projection instead
        # of emitting one agent_runtime tool event per call. Reading only the
        # masked runtime events reported zero failures on r62b even though the
        # durable Host turn rows contained 27 failed/timeout/invalid calls.
        if event_type in {"host.agent_turn.completed", "host.tool_batch.completed"}:
            payload = getattr(event, "payload", None)
            payload = payload if isinstance(payload, Mapping) else {}
            nested = (
                payload.get("recent_results")
                or payload.get("tool_actions")
                or payload.get("results")
                or ()
            )
            for result in nested if isinstance(nested, (list, tuple)) else ():
                if not isinstance(result, Mapping):
                    continue
                call_id = str(result.get("call_id") or "")
                if call_id and call_id in seen_host_calls:
                    continue
                if call_id:
                    seen_host_calls.add(call_id)
                status = str(result.get("status") or "").strip().lower()
                metadata = (
                    result.get("metadata")
                    if isinstance(result.get("metadata"), Mapping)
                    else {}
                )
                is_suppressed = (
                    status in SUPPRESSED_STATUSES
                    or str(metadata.get("executor_status") or "").strip()
                    in SUPPRESSED_STATUSES
                )
                if is_suppressed:
                    suppressed += 1
                raw_failure_class = str(
                    result.get("error")
                    or result.get("error_message")
                    or metadata.get("failure_class")
                    or status
                ).strip()
                failure_class = (
                    status
                    if status in FAILED_STATUSES
                    else raw_failure_class
                )
                envelope_category = str(
                    metadata.get("failure_category")
                    or metadata.get("failure_class")
                    or ""
                ).strip()
                rows.append(
                    (
                        str(result.get("tool_id") or "").strip() or "unknown_tool",
                        status,
                        failure_class or "unclassified",
                        envelope_category,
                        is_suppressed,
                    )
                )
            continue
        if not event_type.startswith(_EVENT_PREFIX):
            continue
        body = _body(event)
        metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
        # The payload status is authoritative; the event-type suffix is the
        # producer's own copy of it, used only if a payload is missing the field.
        status = _status(event) or event_type[len(_EVENT_PREFIX) :].strip().lower()
        if status in _NON_TERMINAL_STATUSES:
            continue
        # A refusal is written as ``metadata.executor_status`` (the event name is
        # the lifecycle state), so both places have to be read.
        is_suppressed = (
            status in SUPPRESSED_STATUSES
            or str(metadata.get("executor_status") or "").strip() in SUPPRESSED_STATUSES
            or metadata.get("repeat_failure_suppressed") is True
        )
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
    capability_gap_without_search = 0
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
        if failure_class in _CAPABILITY_GAP_CLASSES:
            # Did the run reach for a *capability* after this failure?  Reading the
            # whole event order (not just this tool's next call) is the point: the
            # repair for "wrong or missing tool" is a search, not a retry.
            searched = any(
                row[0] in _DISCOVERY_TOOL_IDS
                for row in rows[index + 1 :]
                if row[0] in _DISCOVERY_TOOL_IDS
            )
            if not searched and outcome == "no_retry":
                capability_gap_without_search += 1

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
        # C10: a capability gap the run walked away from.  The feedback text names
        # tool_search; this is the number that says whether the naming worked.
        "capability_gap_without_search_count": capability_gap_without_search,
        "tool_failure_readable": (
            f"failures={failures} repaired={outcomes['repaired']} "
            f"repeated={outcomes['repeated']} blocked={outcomes['blocked']} "
            f"no_retry={outcomes['no_retry']}"
            if failures
            else "no tool failures recorded"
        ),
    }
