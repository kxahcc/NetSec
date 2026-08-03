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
_flags: dict[tuple[str, str], threading.Event] = {}


def signal_agent_task_interrupt(engagement_id: str, task_id: str) -> None:
    """Request the worker to abort the current model call for this task."""

    with _lock:
        event = _flags.setdefault((engagement_id, task_id), threading.Event())
    event.set()


def agent_task_interrupt_requested(engagement_id: str, task_id: str) -> bool:
    """Return and consume one interrupt request, if any."""

    with _lock:
        event = _flags.get((engagement_id, task_id))
        if event is None or not event.is_set():
            return False
        event.clear()
        return True


def clear_agent_task_interrupt(engagement_id: str, task_id: str) -> None:
    """Best-effort clear used when a claim starts or a task terminates."""

    with _lock:
        event = _flags.get((engagement_id, task_id))
        if event is not None:
            event.clear()
