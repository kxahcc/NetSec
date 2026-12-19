"""Run-scoped continuity key for interactive tool sessions."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def session_scope_id(task: Any) -> str:
    """Return the shared session key for a Run and its delegated children."""

    metadata = getattr(task, "metadata", None)
    if isinstance(metadata, Mapping):
        explicit = str(metadata.get("session_scope_id") or "").strip()
        if explicit:
            return explicit[:240]
    task_id = str(getattr(task, "task_id", "") or "").strip()
    return (task_id or "default")[:240]
