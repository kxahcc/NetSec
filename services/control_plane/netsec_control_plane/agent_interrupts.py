"""In-process agent-task interrupt signals.

The control plane and the embedded worker share one process.  When an agent
message arrives for a task that is currently mid-model-call, the message
endpoint sets a per-task event here; the worker's streaming loop polls it and
aborts the current turn at a safe boundary so the inbox can be processed on the
next claim.  The flag is consumed by the poller (or cleared on claim), so a
stale signal can never interrupt an unrelated later run.
"""

from __future__ import annotations

import threading

_lock = threading.Lock()
_flags: dict[tuple[str, str], tuple[threading.Event, str]] = {}


def signal_agent_task_interrupt(
    engagement_id: str,
    task_id: str,
    *,
    reason: str = "agent_message",
) -> None:
    """Request the worker to abort the current model call for this task."""

    with _lock:
        existing = _flags.get((engagement_id, task_id))
        if existing is not None:
            _flags[(engagement_id, task_id)] = (existing[0], reason)
            existing[0].set()
            return
        event = threading.Event()
        _flags[(engagement_id, task_id)] = (event, reason)
    event.set()


def agent_task_interrupt_requested(engagement_id: str, task_id: str) -> tuple[bool, str]:
    """Return and consume one interrupt request, if any: (requested, reason)."""

    with _lock:
        entry = _flags.get((engagement_id, task_id))
        if entry is None or not entry[0].is_set():
            return False, ""
        entry[0].clear()
        return True, entry[1]


def agent_task_interrupt_pending(engagement_id: str, task_id: str) -> tuple[bool, str]:
    """Read an interrupt without consuming it.

    The model-stream poller consumes the one-shot signal.  A signal that lands
    after the provider response but before tool dispatch still has to stop the
    target-facing call, so the tool preflight needs a non-consuming read.
    """

    with _lock:
        entry = _flags.get((engagement_id, task_id))
        if entry is None or not entry[0].is_set():
            return False, ""
        return True, entry[1]


def clear_agent_task_interrupt(engagement_id: str, task_id: str) -> None:
    """Best-effort clear used when a claim starts or a task terminates."""

    with _lock:
        entry = _flags.get((engagement_id, task_id))
        if entry is not None:
            entry[0].clear()
