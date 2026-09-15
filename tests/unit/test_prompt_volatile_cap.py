"""Volatile per-claim block cap (design review 04 §4.2).

The block is rebuilt on every claim, so its volume is a permanent cache tax;
the cap must bound it **without** touching the keys the node contract needs.
"""

from __future__ import annotations

from netsec_control_plane.runner_helpers import (
    _DYNAMIC_KEY_MAX_CHARS,
    trim_oversized_dynamic_block,
)


def test_contract_keys_are_never_trimmed() -> None:
    dynamic = {
        "node": "n" * 20_000,
        "expected_outputs": ["x" * 20_000],
        "task_prompt": "t" * 20_000,
    }
    trimmed, omitted = trim_oversized_dynamic_block(dynamic)
    assert trimmed == dynamic
    assert omitted == {}


def test_oversized_list_is_summarised_with_a_marker() -> None:
    dynamic = {"channel_journal": [{"id": index, "note": "x" * 500} for index in range(40)]}
    trimmed, omitted = trim_oversized_dynamic_block(dynamic)
    rows = trimmed["channel_journal"]
    assert len(rows) == 9, "kept 8 rows plus the marker"
    assert rows[-1]["_omitted_items"] == 32
    assert "_how_to_read" in rows[-1]
    assert omitted["channel_journal"] > 0


def test_oversized_string_is_truncated_with_a_note() -> None:
    dynamic = {"task_hint": "y" * (_DYNAMIC_KEY_MAX_CHARS + 5_000)}
    trimmed, omitted = trim_oversized_dynamic_block(dynamic)
    assert "[truncated" in trimmed["task_hint"]
    assert omitted["task_hint"] > 4_000


def test_small_values_are_untouched() -> None:
    dynamic = {"node": "n", "channel_journal": [{"id": 1}]}
    trimmed, omitted = trim_oversized_dynamic_block(dynamic)
    assert trimmed == dynamic
    assert omitted == {}
