"""The real loop, measured: iterations after feedback, and whether they landed.

Decision 5 (2026-09-17, review 10 §10): reflexion is not "one more fixed retry".
The platform hands the model a structured failure, the model decides again, the
platform actually executes that decision, and the loop repeats **while it is
making progress** -- with a hard cap that exists only to stop a runaway.

Two readings make that claim checkable:

* ``loop_iteration_count`` -- turns that followed a recorded failure signal for
  the same task (a feedback -> next turn cycle);
* ``adopted_after_feedback_count`` -- of those, the ones whose action *changed*
  (different tools, or a different next action), i.e. the model did something
  with the feedback instead of repeating itself.

Both are derived from ``agent_runtime.tool_loop_turn_recorded`` events: the
turn's own ``tool_calls``, ``failure_attribution`` and ``next_action``.  No
second statistic, no text matching.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

_TURN_EVENT = "agent_runtime.tool_loop_turn_recorded"


def _payload(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None)
    return payload if isinstance(payload, Mapping) else {}


def _tool_ids(payload: Mapping[str, Any]) -> tuple[str, ...]:
    ids: list[str] = []
    for call in payload.get("tool_calls") or ():
        if isinstance(call, Mapping):
            tool_id = str(call.get("tool_id") or "").strip()
            if tool_id:
                ids.append(tool_id)
    return tuple(dict.fromkeys(ids))


def failed_turn(payload: Mapping[str, Any]) -> str:
    """The turn's failure signature ("" when the turn did not fail).

    The signature is what "no progress" is measured against: a turn that fails
    the *same way* again has not profited from the feedback.
    """

    attribution = payload.get("failure_attribution")
    if isinstance(attribution, Mapping) and attribution:
        blockers = sorted(str(item) for item in (attribution.get("blockers") or ()))
        category = str(attribution.get("category") or "")
        return f"{category}:{','.join(blockers)}" if (category or blockers) else "attributed"
    status = str(payload.get("status") or "").strip().lower()
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), Mapping) else {}
    if status in {"deferred", "failed"} or str(metadata.get("failure_category") or "").strip():
        return f"status:{status or metadata.get('failure_category')}"
    return ""


def summarize_loop_progress(events: Iterable[Any]) -> dict[str, Any]:
    """Iterations after feedback, and how many of them changed the action."""

    turns: dict[str, list[Mapping[str, Any]]] = {}
    for event in events or ():
        if str(getattr(event, "event_type", "") or "") != _TURN_EVENT:
            continue
        payload = _payload(event)
        task_id = str(payload.get("task_id") or "")
        if not task_id:
            continue
        turns.setdefault(task_id, []).append(payload)

    iterations = 0
    adopted = 0
    no_progress = 0
    failed_turns = 0
    tasks_with_feedback = 0
    for task_id, task_turns in turns.items():
        def _index(payload: Mapping[str, Any]) -> tuple[int, int]:
            return (
                int(payload.get("turn_index") or 0),
                str(payload.get("turn_id") or ""),
            )

        ordered = sorted(task_turns, key=_index)
        previous_signature = ""
        previous_tools: tuple[str, ...] = ()
        previous_next_action = ""
        task_feedback = False
        for payload in ordered:
            signature = failed_turn(payload)
            if previous_signature:
                iterations += 1
                task_feedback = True
                tools = _tool_ids(payload)
                next_action = str(payload.get("next_action") or "")
                changed = (
                    (bool(tools) and bool(previous_tools) and tools != previous_tools)
                    or (bool(next_action) and next_action != previous_next_action)
                )
                if changed:
                    adopted += 1
                elif signature == previous_signature:
                    no_progress += 1
            if signature:
                failed_turns += 1
            previous_signature = signature
            previous_tools = _tool_ids(payload)
            previous_next_action = str(payload.get("next_action") or "")
        if task_feedback:
            tasks_with_feedback += 1
    return {
        "loop_iteration_count": iterations,
        "adopted_after_feedback_count": adopted,
        "adopted_after_feedback_ratio": round(adopted / iterations, 4) if iterations else 0.0,
        "no_progress_after_feedback_count": no_progress,
        "failed_turn_count": failed_turns,
        "tasks_with_feedback_count": tasks_with_feedback,
    }
