"""Volatile per-claim block cap (design review 04 §4.2).

The block is rebuilt on every claim, so its volume is a permanent cache tax;
the cap must bound it **without** touching the keys the node contract needs.
"""

from __future__ import annotations

from netsec_control_plane.runner_helpers import (
    _DYNAMIC_KEY_MAX_CHARS,
    _VOLATILE_NON_CONTRACT_BUDGET_CHARS,
    _dynamic_block_size,
    _initial_messages,
    trim_oversized_dynamic_block,
)


def _guidance_text(messages: list[dict[str, object]]) -> str:
    return "\n".join(str(message.get("content") or "") for message in messages)


def test_stage1_stage_guidance_reaches_the_prompt() -> None:
    """r12s (2026-09-16): applicability judging was only ever asked in the Host
    stage, so a Stage-1 run reported "nobody judged any unit" (0/46) forever.
    Stage 1 now carries the same guidance as ``stage_guidance``; the reader must
    render it, otherwise the ask exists but the model never sees it.
    """

    gaps = {
        "untried_classes": [{"class": "sqli", "units": 3}],
        "unreviewed_unit_count": 3,
        "unreviewed_units": [{"endpoint": "http://h/item", "location": "query", "name": "id"}],
        "request": "请为每个输入单元给出 applicability_records。",
    }
    messages = _initial_messages(
        envelope={"system_prompt": "You are a worker.", "task_prompt": "", "response_contract": {}},
        task={
            "worker_kind": "web_surface",
            "task_id": "task.web.surface.eng-x",
            "metadata": {"stage_guidance": {"feedback": "", "workbench": {"coverage_gaps": gaps}}},
        },
    )

    text = _guidance_text(messages)
    assert "applicability_records" in text
    assert "覆盖缺口" in text

    # The Host-stage key keeps working: same reader, same rendering.
    host_messages = _initial_messages(
        envelope={"system_prompt": "You are a worker.", "task_prompt": "", "response_contract": {}},
        task={
            "worker_kind": "host_pentest",
            "task_id": "host_stage.run.run_agent",
            "metadata": {"host_stage_guidance": {"feedback": "", "workbench": {"coverage_gaps": gaps}}},
        },
    )
    assert "applicability_records" in _guidance_text(host_messages)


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


def test_many_medium_keys_cannot_outgrow_the_total_budget() -> None:
    """The per-key cap is not a budget (30 keys x 3.5k = ~105k of uncacheable prompt)."""

    dynamic = {
        f"lane_{index}": [{"id": f"{index}-{row}", "note": "x" * 700} for row in range(5)]
        for index in range(30)
    }
    assert _dynamic_block_size(dynamic) > _VOLATILE_NON_CONTRACT_BUDGET_CHARS

    trimmed, omitted = trim_oversized_dynamic_block(dynamic)

    assert _dynamic_block_size(trimmed) <= _VOLATILE_NON_CONTRACT_BUDGET_CHARS
    assert omitted, "the trim must be reported so it is auditable"
    # Shape preserved: a stubbed list still ends with the pointer marker.
    stubbed = [value for value in trimmed.values() if isinstance(value, list)]
    assert any(
        isinstance(row, dict) and "_how_to_read" in row for value in stubbed for row in value
    )


def test_contract_keys_do_not_pay_for_the_budget_and_are_flagged(capsys) -> None:
    """Truncating the contract to win a cache hit trades a miss for a failed claim."""

    dynamic = {
        "output_contract": {"keys": ["x" * 12_000]},
        "task_prompt": "p" * 12_000,
        "lane_a": ["y" * 2_000 for _ in range(20)],
        "lane_b": ["z" * 2_000 for _ in range(20)],
    }
    trimmed, omitted = trim_oversized_dynamic_block(dynamic, task_label="task-1")

    # Contract keys survive untouched even though they alone blow the budget.
    assert trimmed["output_contract"] == dynamic["output_contract"]
    assert trimmed["task_prompt"] == dynamic["task_prompt"]
    # The non-contract part is bounded to what is left of the budget.
    assert "lane_a" in omitted and "lane_b" in omitted
    non_contract = {"lane_a": trimmed["lane_a"], "lane_b": trimmed["lane_b"]}
    assert _dynamic_block_size(non_contract) <= _VOLATILE_NON_CONTRACT_BUDGET_CHARS
    assert "contract keys alone exceed the volatile budget" in capsys.readouterr().out
