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
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    _contract_previous_response_excerpt,
    _contract_retry_plan,
    _claim_source_tools,
    _declares_claims,
    _declares_source_usage,
    _note_source_attribution_missing,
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


def test_channel_coverage_retry_names_exact_channel_ids() -> None:
    normalized = {
        "status": "deferred",
        "summary": "L3 coverage incomplete",
        "failure_attribution": {
            "category": "structured_output_invalid",
            "blockers": ["l3_channel_coverage_incomplete"],
            "unverdict_channels": [
                "obligation:web:login:interface",
                "obligation:web:login:weak-auth",
            ],
        },
    }
    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )

    assert plan is not None
    assert "obligation:web:login:interface" in plan["correction"]
    assert "obligation:web:login:weak-auth" in plan["correction"]
    assert "evidence_judgements[].channel_id" in plan["correction"]
    assert "do not use finding_id" in plan["correction"]
    assert plan["repair_only"] is False


def test_channel_minimum_effort_retry_names_the_missing_row_fields() -> None:
    normalized = {
        "status": "deferred",
        "failure_attribution": {
            "category": "structured_output_invalid",
            "blockers": ["channel_verdict_minimum_effort_not_met"],
            "channel_verdict_problems": [
                "refuted_without_alternatives: obligation:web:path:/docs",
                "unresolved_without_repair: obligation:web:path:/phpinfo.php",
            ],
        },
    }
    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )

    assert plan is not None
    assert "obligation:web:path:/docs" in plan["correction"]
    assert "attempted_alternatives" in plan["correction"]
    assert "repair_actions" in plan["correction"]


def test_command_primitive_retry_names_the_required_top_level_keys() -> None:
    plan = _contract_retry_plan(
        {
            "status": "deferred",
            "failure_attribution": {
                "category": "structured_output_invalid",
                "blockers": ["command_primitive_refs_missing"],
            },
        },
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )

    assert plan is not None
    assert "top-level command_primitive_refs" in plan["correction"]
    assert "channel_verdicts" in plan["correction"]
    assert "attempted_alternatives" in plan["correction"]
    assert "repair_actions" in plan["correction"]
    assert "l3_channel_coverage" in plan["correction"]


def test_channel_minimum_effort_retry_names_every_exact_handoff_channel() -> None:
    normalized = {
        "status": "deferred",
        "failure_attribution": {
            "category": "structured_output_invalid",
            "blockers": ["channel_verdict_minimum_effort_not_met"],
            "channel_verdict_problems": [
                "channel_obligation:web:input:sqli_uncovered: use the exact channel_id"
            ],
            "required_channel_verdicts": [
                {
                    "channel_id": "obligation:web:input:sqli",
                    "finding_id": "candidate:sqli",
                    "category": "sqli",
                },
                {
                    "channel_id": "obligation:web:input:xss",
                    "finding_id": "candidate:xss",
                    "category": "xss",
                },
            ],
        },
    }

    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )

    assert plan is not None
    assert "obligation:web:input:sqli [sqli]" in plan["correction"]
    assert "obligation:web:input:xss [xss]" in plan["correction"]


def test_priority_retry_allows_the_required_tool_and_names_its_shape() -> None:
    plan = _contract_retry_plan(
        {
            "status": "deferred",
            "failure_attribution": {
                "category": "structured_output_invalid",
                "blockers": ["stage1_prioritisation_missing"],
            },
        },
        {},
        envelope={"response_language": "en-US", "worker_kind": "web_surface"},
        turn_index=1,
        config=_Config(),
    )

    assert plan is not None
    assert plan["repair_only"] is False
    assert '"items"' in plan["correction"]
    assert "stage1_prioritisation" in plan["correction"]


def test_priority_correction_is_not_hidden_by_source_attribution() -> None:
    normalized, messages = _judge_turn_using("knowledge_search")
    normalized["failure_attribution"] = {
        "category": "structured_output_invalid",
        "blockers": ["stage1_prioritisation_missing"],
    }
    normalized = _note_source_attribution_missing(normalized, ("knowledge_search",))
    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"response_language": "en-US", "worker_kind": "web_surface"},
        turn_index=1,
        config=_Config(),
    )

    assert plan is not None
    assert "source_usage" in plan["correction"]
    assert "stage1_prioritisation" in plan["correction"]


def test_priority_repair_instruction_requires_the_tool_before_final() -> None:
    from netsec_legacy_v2_runtime.runner_helpers import _contract_repair_tool_instruction

    instruction = _contract_repair_tool_instruction(
        {"contract_missing": "stage1_prioritisation_missing"}
    )

    assert "requires a tool action" in instruction
    assert "stage1_prioritisation" in instruction
    assert "Do not finalize" in instruction


def test_channel_coverage_progress_includes_the_missing_channel_set() -> None:
    normalized = {
        "status": "deferred",
        "failure_attribution": {
            "category": "structured_output_invalid",
            "blockers": ["l3_channel_coverage_incomplete"],
            "unverdict_channels": ["obligation:web:login:weak-auth"],
        },
    }
    plan = _contract_retry_plan(
        normalized,
        {
            "contract_failure_count": 1,
            "contract_failure_signature": "l3_channel_coverage_incomplete",
        },
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )

    assert plan is not None
    assert "uncovered:obligation:web:login:weak-auth" in plan["contract_failure_signature"]


def test_the_excerpt_is_bounded_and_names_the_keys_first() -> None:
    excerpt = _contract_previous_response_excerpt(
        {**{f"k{i}": "v" for i in range(40)}, "summary": "x" * 5000}
    )
    assert excerpt.startswith("keys=")
    assert len(excerpt) <= 600


def test_the_next_prompt_renders_the_correction() -> None:
    from netsec_legacy_v2_runtime.runner_helpers import _contract_correction_block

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
    """A specific category still wins -- only the corrective action is added.

    This assertion used to require the blocker list untouched as well, which made
    any model-named category a way to erase a correction the platform had already
    measured.
    """

    normalized = {
        "status": "failed",
        "failure_attribution": {"category": "artifact_write_failed", "blockers": ["disk_full"]},
    }
    attribution = _note_unread_citations(normalized, ("ev_tool_1",))["failure_attribution"]
    assert attribution["category"] == "artifact_write_failed"
    assert attribution["blockers"] == ["disk_full", "evidence_not_read:ev_tool_1"]


def test_an_unread_citation_under_a_model_named_category_is_still_re_asked() -> None:
    """Field reading: the run agent closed ``web_access_validation`` with every
    judgement downgraded to needs_evidence/artifact_not_read, and the correction
    was dropped because the model itself had written ``unresolved_with_repair``.
    Nothing re-asked, so the classes could not be proven at any later node."""

    normalized = _note_unread_citations(
        {
            "status": "completed",
            "summary": "concluded the node",
            "next_action": "continue_routing_or_judge_evidence",
            "failure_attribution": {
                "category": "unresolved_with_repair",
                "detail": "a probe artifact was never decoded",
                "blockers": [],
            },
        },
        ("ev_tool_29",),
    )
    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"response_language": "zh-CN"},
        turn_index=1,
        config=_Config(),
    )
    assert plan is not None
    assert "ev_tool_29" in plan["correction"]
    assert "resource_read" in plan["correction"]
    assert normalized["failure_attribution"]["category"] == "unresolved_with_repair"


def test_a_specific_failure_without_unread_citations_is_not_retried() -> None:
    """The bounded lane still refuses to re-ask a failure the model cannot act on."""

    plan = _contract_retry_plan(
        {
            "status": "failed",
            "failure_attribution": {"category": "artifact_write_failed", "blockers": ["disk_full"]},
        },
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )
    assert plan is None


def test_unread_notes_are_kept_apart_from_shape_blockers() -> None:
    normalized = {
        "status": "completed",
        "failure_attribution": {"category": "structured_output_invalid", "blockers": ["no judgements"]},
    }
    attribution = _note_unread_citations(normalized, ("ev_tool_1",))["failure_attribution"]
    assert attribution["blockers"] == ["no judgements", "evidence_not_read:ev_tool_1"]


def _judge_turn_using(*tools: str, declared: bool = False) -> tuple[dict, list]:
    """A normalised judge turn plus the transcript that produced it (F53)."""

    messages = [
        {
            "role": "assistant",
            "tool_calls": [
                {"function": {"name": name, "arguments": "{}"}} for name in tools
            ],
        },
        {"role": "tool", "content": "{}"},
    ]
    metadata = (
        {"source_usage": [{"claim_id": "chan-1", "sources": ["knowledge"]}]} if declared else {}
    )
    return {
        "status": "completed",
        "summary": "judged",
        "evidence_judgements": [{"channel_id": "chan-1", "status": "accepted"}],
        "metadata": metadata,
    }, messages


def test_a_lookup_without_a_declaration_is_re_asked_by_name() -> None:
    """F53: r11 made 46 source-tool calls and declared source_usage zero times."""

    normalized, messages = _judge_turn_using("knowledge_search")
    assert _claim_source_tools(messages) == ("knowledge_search",)
    assert _declares_claims(normalized) is True
    assert _declares_source_usage(normalized) is False

    noted = _note_source_attribution_missing(normalized, _claim_source_tools(messages))
    assert noted["failure_attribution"]["blockers"] == [
        "source_attribution_missing:knowledge_search"
    ]
    plan = _contract_retry_plan(
        noted,
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )
    assert plan is not None
    assert "knowledge_search" in plan["correction"]
    assert "source_usage" in plan["correction"]
    # A declaration gap does not need new tool calls.
    assert plan["repair_only"] is True


def test_a_declared_source_or_a_non_source_turn_is_left_alone() -> None:
    declared, declared_messages = _judge_turn_using("knowledge_search", declared=True)
    assert _declares_source_usage(declared) is True

    # "I looked and it did not inform the conclusion" is a declaration too.
    justified = {
        "metadata": {"source_usage": [{"claim_id": "chan-1", "no_source_reason": "match was unrelated"}]}
    }
    assert _declares_source_usage(justified) is True

    # An entry the validator drops is not a declaration.
    dropped = {"metadata": {"source_usage": [{"note": "nothing usable here"}]}}
    assert _declares_source_usage(dropped) is False

    # A turn that used no source tool is never re-asked, and neither is a turn
    # that used one but stated no claims (it may still be looking).
    no_source, no_source_messages = _judge_turn_using("curl_http_probe")
    assert _claim_source_tools(no_source_messages) == ()
    looking = {"status": "running", "metadata": {}}
    assert _declares_claims(looking) is False
