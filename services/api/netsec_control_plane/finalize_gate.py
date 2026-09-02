"""Finalize decision gate for the workspace state machine (C-2c).

This module is intentionally pure and is NOT a second execution engine. The
live finalize hard-gate is wired directly into the legacy terminal path (V2-D
B1/B2) via ``workspace_completion_advisory`` / ``check_completion``; this
module exposes the same invariant as a reusable pure predicate for tests and
future graph primitives only. It never mutates runtime state or advances a
parallel runner.
"""

from __future__ import annotations

import copy
from typing import Any, Mapping

from .workspace_state import WorkspaceState
from .workspace_state_engine import check_completion


def evaluate_finalize(
    state: WorkspaceState,
    definitions: Mapping[str, Any],
) -> tuple[bool, tuple[dict[str, Any], ...]]:
    """Return ``(allowed, blockers)`` for a finalize decision."""
    return check_completion(state, definitions)


def apply_finalize_decision(
    state: WorkspaceState,
    turn: Mapping[str, Any],
    definitions: Mapping[str, Any],
) -> tuple[WorkspaceState, tuple[dict[str, Any], ...], bool]:
    """Apply a ``finalize`` decision to a copy of ``state``.

    Returns ``(new_state, blockers, allowed)``.  When disallowed, the original
    state is returned so the caller can feed the blockers back to the model.
    """
    if str(turn.get("decision") or "").strip().lower() != "finalize":
        return state, (), False
    allowed, blockers = evaluate_finalize(state, definitions)
    if not allowed:
        return state, blockers, False
    new_state = copy.deepcopy(state)
    new_state.phase = "finalize"
    return new_state, blockers, True
