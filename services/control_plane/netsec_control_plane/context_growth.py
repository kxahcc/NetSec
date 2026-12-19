"""Does the prompt grow with the run, or does folding keep it bounded? (C20)

Compression is only worth anything if it changes the shape of the curve: a run whose
per-call prompt grows roughly linearly with its turn index is the "conversation summary
sitting in the chain" failure (measured once at 101k characters on a single claim), and a
run whose calls stay in a band is the folding working.

This reads what the provider already reports per call (``prompt_tokens`` on the
``model_call_completed`` events) and answers with the first, last and median call plus the
ratio between first and last.  It is a *reading*: nothing here is a gate, and a run whose
prompt legitimately grows (a long transcript being read once) is not an error.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from statistics import median
from typing import Any

MODEL_CALL_EVENTS = frozenset(
    {"agent_runtime.model_call_completed", "agent_runtime.model_call_failed"}
)


def _usage_of(event: Any) -> Mapping[str, Any]:
    payload = event.get("payload") if isinstance(event, Mapping) else getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return {}
    if isinstance(payload.get("payload"), Mapping):
        payload = payload["payload"]
    usage = payload.get("usage")
    return usage if isinstance(usage, Mapping) else {}


def _is_reporting_hook(event: Any) -> bool:
    """Return whether a model call belongs to report generation, not the run.

    Report regeneration happens after the mission and is itself recorded as
    model calls.  Counting those calls made a historical run's prompt median,
    cache ratio and context curve change every time its report was rewritten.
    """

    payload = event.get("payload") if isinstance(event, Mapping) else getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return False
    return (
        str(payload.get("route") or "").strip().lower() == "control_plane_hook"
        or str(payload.get("worker_kind") or "").strip().lower() == "report_writer"
        or str(payload.get("agent_role") or "").strip().lower() == "report_writer"
    )


def _event_type_of(event: Any) -> str:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or "")
    return str(getattr(event, "event_type", "") or "")


def summarize_context_growth(events: Iterable[Any]) -> dict[str, Any]:
    """First / last / median prompt size across the run's model calls."""

    prompts: list[int] = []
    for event in events or ():
        if _event_type_of(event) not in MODEL_CALL_EVENTS:
            continue
        if _is_reporting_hook(event):
            continue
        usage = _usage_of(event)
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        total = int(usage.get("total_tokens") or 0)
        size = prompt_tokens or total
        if size > 0:
            prompts.append(size)
    if not prompts:
        return {
            "context_model_call_count": 0,
            "context_prompt_tokens_first": 0,
            "context_prompt_tokens_last": 0,
            "context_prompt_tokens_median": 0,
            "context_prompt_tokens_max": 0,
            "context_last_over_first": 0.0,
            "context_growth_readable": "no model calls recorded",
        }
    first = prompts[0]
    last = prompts[-1]
    return {
        "context_model_call_count": len(prompts),
        "context_prompt_tokens_first": first,
        "context_prompt_tokens_last": last,
        "context_prompt_tokens_median": int(median(prompts)),
        "context_prompt_tokens_max": max(prompts),
        # "last over first" is the shape reading: ~1 means folding held the line, a large
        # number means the prompt grew with the run.
        "context_last_over_first": round(last / first, 3) if first else 0.0,
        "context_growth_readable": (
            f"calls={len(prompts)} first={first} median={int(median(prompts))} "
            f"last={last} max={max(prompts)}"
        ),
    }
