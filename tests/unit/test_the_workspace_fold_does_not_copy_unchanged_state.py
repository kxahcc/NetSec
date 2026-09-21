"""The legacy ref fold hands an unchanged state straight back instead of deep-copying it.

``apply_legacy_event_refs`` deep-copied the whole workspace for *every* event, and the state
grows with the event count, so a full replay was quadratic.  Measured 2026-09-21: py-spy
caught this line holding the GIL while nine graph-advance handlers queued behind it, and a
single report read took 77-120s.

Two pins, each of which fails without its fix:

1. an event that names no ref returns the same object (no copy);
2. an event that names a ref still applies, and every key the fold reads is in the cheap
   check's list -- otherwise the gate would silently skip work.
"""

from __future__ import annotations

import pytest

from netsec_control_plane.workspace_state import (
    _LEGACY_REF_METADATA_KEYS,
    _LEGACY_REF_PAYLOAD_KEYS,
    _carries_legacy_refs,
    WorkspaceState,
    apply_legacy_event_refs,
)


def test_an_event_without_refs_returns_the_same_state() -> None:
    state = WorkspaceState(engagement_id="eng-x")
    result = apply_legacy_event_refs(
        state, {"event_type": "agent_runtime.model_call_completed", "payload": {"summary": "x"}}
    )
    assert result is state, "an event that names no ref must not copy the workspace"


def test_an_event_that_names_a_ref_still_applies() -> None:
    state = WorkspaceState(engagement_id="eng-x")
    result = apply_legacy_event_refs(
        state, {"event_type": "agent_runtime.tool_loop_turn_recorded", "payload": {"work_order_refs": ["ch_1"]}}
    )
    assert result is not state, "an event that names a ref must be applied to a copy"
    assert "ch_1" in result.channels


@pytest.mark.parametrize("key", list(_LEGACY_REF_PAYLOAD_KEYS))
def test_every_key_the_fold_reads_reaches_the_cheap_check(key: str) -> None:
    assert _carries_legacy_refs({key: ["ref_1"]}) is True, f"{key} would be skipped"


@pytest.mark.parametrize("key", list(_LEGACY_REF_METADATA_KEYS))
def test_metadata_keys_reach_the_cheap_check(key: str) -> None:
    assert _carries_legacy_refs({"metadata": {key: ["ref_1"]}}) is True, f"metadata.{key} would be skipped"
    assert _carries_legacy_refs({"metadata": {key: []}}) is False
