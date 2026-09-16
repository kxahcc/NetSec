"""F14: a contract retry must show the model its own last response and the gap.

r19/r21 re-claimed the task with "missing X" recorded in *task metadata* only,
so the next prompt never carried it and the model re-emitted the same wrong
shape until the bounded retry budget ran out.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.agent_worker_runner import (  # noqa: E402
    _contract_previous_response_excerpt,
    _contract_retry_plan,
    _note_unread_citations,
)


class _Config:
    max_total_turns_per_task = 48


def _rejected() -> dict:
    return {
        "status": "completed",
        "summary": "Host Evidence Judge reviewed 13 proof refs",
        "next_action": "continue",
        "failure_attribution": {
            "category": "structured_output_invalid",
            "blockers": ["host_judge_emitted_no_judgement"],
        },
    }


def test_the_retry_plan_echoes_the_rejected_response_and_the_gap() -> None:
    plan = _contract_retry_plan(
        _rejected(),
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )
    assert plan is not None
    assert plan["attempt"] == 1
    assert "previous_response_excerpt" in plan and "keys=" in plan["previous_response_excerpt"]
    assert "host_judge_emitted_no_judgement" in plan["correction"]
    assert "node_output_contract.accepted_shapes" in plan["correction"]


def test_the_excerpt_is_bounded_and_names_the_keys_first() -> None:
    excerpt = _contract_previous_response_excerpt(
        {**{f"k{i}": "v" for i in range(40)}, "summary": "x" * 5000}
    )
    assert excerpt.startswith("keys=")
    assert len(excerpt) <= 600


def test_the_next_prompt_renders_the_correction() -> None:
    from netsec_control_plane.runner_helpers import _contract_correction_block

    task = {
        "metadata": {
            "contract_missing": "host_judge_emitted_no_judgement",
            "contract_failure_count": 2,
            "contract_retry_correction": "emit one judgement per channel",
            "contract_retry_previous_response": "keys=['status', 'summary']",
        }
    }
    block = _contract_correction_block(task)
    assert block is not None
    assert block["attempt"] == 2
    assert block["missing"] == ["host_judge_emitted_no_judgement"]
    assert block["previous_response_excerpt"].startswith("keys=")
    assert block["instruction"] == "emit one judgement per channel"
    # No correction recorded -> no block (the prompt stays unchanged).
    assert _contract_correction_block({"metadata": {}}) is None


# --- F10: an unread citation is re-asked with an actionable instruction -------


def test_an_unread_citation_becomes_an_actionable_retry() -> None:
    normalized = _note_unread_citations({"status": "completed", "summary": "judged"}, ("ev_tool_1",))
    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )
    assert plan is not None
    assert "ev_tool_1" in plan["correction"]
    assert "resource_read" in plan["correction"]
    # Opening evidence needs a tool call, so the retry must not be repair-only.
    assert plan["repair_only"] is False


def test_unread_notes_do_not_overwrite_a_specific_failure() -> None:
    normalized = {
        "status": "failed",
        "failure_attribution": {"category": "artifact_write_failed", "blockers": ["disk_full"]},
    }
    assert _note_unread_citations(normalized, ("ev_tool_1",))["failure_attribution"] == {
        "category": "artifact_write_failed",
        "blockers": ["disk_full"],
    }


def test_unread_notes_are_kept_apart_from_shape_blockers() -> None:
    normalized = {
        "status": "completed",
        "failure_attribution": {"category": "structured_output_invalid", "blockers": ["no judgements"]},
    }
    attribution = _note_unread_citations(normalized, ("ev_tool_1",))["failure_attribution"]
    assert attribution["blockers"] == ["no judgements", "evidence_not_read:ev_tool_1"]
