"""Finalize decision gate for the workspace state machine (C-2c).

This module is intentionally pure and is NOT a second execution engine. The
live finalize hard-gate is wired directly into the legacy terminal path (V2-D
B1/B2) via ``workspace_completion_advisory`` / ``check_completion``; this
module exposes the same invariant as a reusable pure predicate for tests and
future graph primitives only. It never mutates runtime state or advances a
parallel runner.
"""

from __future__ import annotations

from typing import Any, Mapping

from .workspace_state import WorkspaceState
from .workspace_state_engine import check_completion


def evaluate_finalize(
    state: WorkspaceState,
    definitions: Mapping[str, Any],
    *,
    ledger: Any = None,
) -> tuple[bool, tuple[dict[str, Any], ...]]:
    """Return ``(allowed, blockers)`` for a finalize decision."""
    return check_completion(state, definitions, ledger=ledger)
