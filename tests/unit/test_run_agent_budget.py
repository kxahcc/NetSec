"""Every persistent run-agent needs a run-level budget.

The provider per-claim budget resets on every claim, so a run-agent that is
re-claimed repeatedly was effectively unbounded.  The run-level accounting and
ceiling existed but were wired to ``host_stage_run_agent`` only; a recorded
Stage 1 (ASM) acceptance run therefore burned 5,279,473 tokens / 595 tool calls
over 2h46m.  These tests pin the broader contract.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.runner_helpers import (  # noqa: E402
    DEFAULT_PER_CLAIM_TOOL_CALLS,
    MAX_HOST_STAGE_NODE_MODEL_CALLS,
    MAX_HOST_STAGE_NODE_UNCACHED_TOKENS,
    RUN_AGENT_BUDGET_MULTIPLIER,
    _run_agent_budget_blocker,
    accumulate_run_agent_usage,
    is_persistent_run_agent,
)

PROVIDER = {"per_run_token_budget": 1000, "max_tool_calls": 10}


def test_both_run_agent_kinds_are_recognised() -> None:
    assert is_persistent_run_agent({"metadata": {"target_agent_task": True}})
    assert is_persistent_run_agent({"metadata": {"host_stage_run_agent": True}})
    assert is_persistent_run_agent({"metadata": {"asm_depth_run_agent": True}})
    assert not is_persistent_run_agent({"metadata": {}})
    assert not is_persistent_run_agent({"metadata": {"worker_kind": "web_surface"}})
    assert not is_persistent_run_agent(None)


def test_native_target_usage_is_written_only_to_target_keys() -> None:
    task = {
        "metadata": {
            "target_agent_task": True,
            "target_phase": "validate",
            "run_cumulative_llm_tokens": 100,
        }
    }

    merged = accumulate_run_agent_usage(
        task,
        {},
        usage_tokens=100,
        tool_call_count=1,
        model_call_count=1,
        uncached_tokens=2_000,
    )

    assert merged["target_phase_model_call_count"]["validate"] == 1
    assert merged["target_phase_uncached_tokens"]["validate"] == 2_000
    assert "host_stage_node_model_call_count" not in merged
    assert "host_stage_node_uncached_tokens" not in merged


def test_native_target_phase_budget_has_a_target_named_blocker() -> None:
    task = {
        "metadata": {
            "target_agent_task": True,
            "target_phase": "validate",
            "target_phase_model_call_count": {
                "validate": MAX_HOST_STAGE_NODE_MODEL_CALLS
            },
        }
    }

    assert (
        _run_agent_budget_blocker(task, PROVIDER)
        == "target_phase_model_call_budget_exhausted"
    )


def test_stage1_run_agent_is_bounded_by_tokens_and_tool_calls() -> None:
    asm = {"metadata": {"asm_depth_run_agent": True}}
    assert _run_agent_budget_blocker({**asm, "metadata": {"asm_depth_run_agent": True, "run_cumulative_llm_tokens": 100}}, PROVIDER) == ""
    assert (
        _run_agent_budget_blocker(
            {"metadata": {"asm_depth_run_agent": True, "run_cumulative_llm_tokens": 1000 * RUN_AGENT_BUDGET_MULTIPLIER}},
            PROVIDER,
        )
        == "run_token_budget_exhausted"
    )
    assert (
        _run_agent_budget_blocker(
            {"metadata": {"asm_depth_run_agent": True, "run_cumulative_tool_calls": 10 * RUN_AGENT_BUDGET_MULTIPLIER}},
            PROVIDER,
        )
        == "run_tool_call_budget_exhausted"
    )


def test_a_run_agent_without_a_provider_tool_cap_still_gets_one() -> None:
    """"max_tool_calls=0" must not mean "unbounded" for a persistent run."""

    blocker = _run_agent_budget_blocker(
        {"metadata": {"asm_depth_run_agent": True, "run_cumulative_tool_calls": DEFAULT_PER_CLAIM_TOOL_CALLS * RUN_AGENT_BUDGET_MULTIPLIER}},
        {"per_run_token_budget": 0, "max_tool_calls": 0},
    )
    assert blocker == "run_tool_call_budget_exhausted"


def test_non_run_agent_tasks_are_not_affected() -> None:
    blocker = _run_agent_budget_blocker(
        {"metadata": {"run_cumulative_llm_tokens": 10**9, "run_cumulative_tool_calls": 10**6}},
        PROVIDER,
    )
    assert blocker == ""


def test_tokens_and_tool_calls_are_accumulated_together() -> None:
    """Both counters must move through one path, or half the ceiling is inert."""

    task = {"metadata": {"asm_depth_run_agent": True, "run_cumulative_llm_tokens": 500, "run_cumulative_tool_calls": 7}}
    merged = accumulate_run_agent_usage(task, {}, usage_tokens=250, tool_call_count=3)
    assert merged["run_cumulative_llm_tokens"] == 750
    assert merged["run_cumulative_tool_calls"] == 10
    # The accumulated values are exactly what the ceiling reads: under the
    # 3x-per-claim ceiling here, over it once the chain keeps going.
    provider = {"per_run_token_budget": 1000, "max_tool_calls": 10}
    assert _run_agent_budget_blocker({"metadata": {"asm_depth_run_agent": True, **merged}}, provider) == ""
    carried = accumulate_run_agent_usage(
        {"metadata": {"asm_depth_run_agent": True, **merged}}, {}, usage_tokens=0, tool_call_count=25
    )
    assert _run_agent_budget_blocker({"metadata": {"asm_depth_run_agent": True, **carried}}, provider) == "run_tool_call_budget_exhausted"


def test_segment_boundary_preserves_run_usage_metadata() -> None:
    """A no-usage worker report must not erase durable run accounting."""

    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "host_evidence_judge",
            "run_cumulative_llm_tokens": 1_377_513,
            "run_cumulative_tool_calls": 8,
            "host_stage_node_model_call_count": {"host_evidence_judge": 3},
            "host_stage_node_uncached_tokens": {"host_evidence_judge": 22_467},
            "tool_schema_hash": "schema-hash",
        }
    }
    merged = accumulate_run_agent_usage(
        task,
        {"auto_continue_reason": "max_turns_reached_force_final"},
        usage_tokens=0,
        tool_call_count=0,
        model_call_count=0,
        uncached_tokens=0,
    )

    assert merged["run_cumulative_llm_tokens"] == 1_377_513
    assert merged["run_cumulative_tool_calls"] == 8
    assert merged["host_stage_node_model_call_count"]["host_evidence_judge"] == 3
    assert merged["host_stage_node_uncached_tokens"]["host_evidence_judge"] == 22_467
    assert merged["tool_schema_hash"] == "schema-hash"


def test_plain_tasks_do_not_get_run_level_counters() -> None:
    merged = accumulate_run_agent_usage({"metadata": {}}, {}, usage_tokens=250, tool_call_count=3)
    assert "run_cumulative_llm_tokens" not in merged
    assert "run_cumulative_tool_calls" not in merged


def test_host_node_model_calls_and_uncached_tokens_accumulate_by_node() -> None:
    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "l2_hypothesis_generation",
            "run_cumulative_llm_tokens": 100,
            "host_stage_node_model_call_count": {"l2_hypothesis_generation": 1},
            "host_stage_node_uncached_tokens": {"l2_hypothesis_generation": 1_000},
        }
    }
    merged = accumulate_run_agent_usage(
        task,
        {},
        usage_tokens=100,
        tool_call_count=1,
        model_call_count=1,
        uncached_tokens=2_000,
    )
    assert merged["host_stage_node_model_call_count"]["l2_hypothesis_generation"] == 2
    assert merged["host_stage_node_uncached_tokens"]["l2_hypothesis_generation"] == 3_000


def test_bounded_contract_retries_do_not_consume_the_node_call_ceiling() -> None:
    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "l2_hypothesis_generation",
            "host_stage_node_model_call_count": {"l2_hypothesis_generation": 5},
        }
    }
    merged = accumulate_run_agent_usage(
        task,
        {
            "failure_category": "structured_output_invalid",
            "contract_retry_summary": "work_order_missing",
        },
        usage_tokens=100,
        tool_call_count=0,
        model_call_count=1,
        uncached_tokens=100,
    )

    assert merged["host_stage_node_model_call_count"]["l2_hypothesis_generation"] == 5
    assert merged["host_stage_node_uncached_tokens"]["l2_hypothesis_generation"] == 100


def test_host_node_budget_blocks_before_the_next_model_call() -> None:
    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "l2_hypothesis_generation",
            "host_stage_node_model_call_count": {
                "l2_hypothesis_generation": MAX_HOST_STAGE_NODE_MODEL_CALLS
            },
        }
    }
    assert (
        _run_agent_budget_blocker(task, PROVIDER)
        == "host_stage_node_model_call_budget_exhausted"
    )
    task["metadata"]["host_stage_node_model_call_count"] = {"l2_hypothesis_generation": 1}
    task["metadata"]["host_stage_node_uncached_tokens"] = {
        "l2_hypothesis_generation": MAX_HOST_STAGE_NODE_UNCACHED_TOKENS
    }
    assert (
        _run_agent_budget_blocker(task, PROVIDER)
        == "host_stage_node_uncached_token_budget_exhausted"
    )


def test_command_primitive_gets_room_for_a_stateful_proof_chain() -> None:
    """Six productive calls forced r24 into contract-only before proof."""

    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "command_primitive_verification",
            "host_stage_node_model_call_count": {
                "command_primitive_verification": 6
            },
        }
    }
    assert _run_agent_budget_blocker(task, PROVIDER) == ""

    task["metadata"]["host_stage_node_model_call_count"] = {
        "command_primitive_verification": 12
    }
    assert (
        _run_agent_budget_blocker(task, PROVIDER)
        == "host_stage_node_model_call_budget_exhausted"
    )


def test_node_budget_final_segment_is_allowed_once() -> None:
    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "l3_safe_validation",
            "tool_budget_exhausted_force_final": True,
            "host_stage_node_model_call_count": {
                "l3_safe_validation": MAX_HOST_STAGE_NODE_MODEL_CALLS
            },
            "host_stage_node_uncached_tokens": {
                "l3_safe_validation": MAX_HOST_STAGE_NODE_UNCACHED_TOKENS
            },
        }
    }

    assert _run_agent_budget_blocker(task, PROVIDER) == ""


def test_explicit_node_recovery_bypasses_only_node_budgets() -> None:
    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "host_evidence_judge",
            "node_budget_recovery": True,
            "node_budget_recovery_baseline_call_count": MAX_HOST_STAGE_NODE_MODEL_CALLS,
            "host_stage_node_model_call_count": {
                "host_evidence_judge": MAX_HOST_STAGE_NODE_MODEL_CALLS
            },
            "host_stage_node_uncached_tokens": {
                "host_evidence_judge": MAX_HOST_STAGE_NODE_UNCACHED_TOKENS
            },
        }
    }
    assert _run_agent_budget_blocker(task, PROVIDER) == ""

    task["metadata"]["run_cumulative_llm_tokens"] = (
        1000 * RUN_AGENT_BUDGET_MULTIPLIER
    )
    assert (
        _run_agent_budget_blocker(task, PROVIDER)
        == "run_token_budget_exhausted"
    )


def test_explicit_node_recovery_is_bounded_to_three_extra_calls() -> None:
    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "host_evidence_judge",
            "node_budget_recovery": True,
            "node_budget_recovery_baseline_call_count": 10,
            "host_stage_node_model_call_count": {"host_evidence_judge": 12},
        }
    }
    assert _run_agent_budget_blocker(task, PROVIDER) == ""
    task["metadata"]["host_stage_node_model_call_count"] = {
        "host_evidence_judge": 13
    }
    assert (
        _run_agent_budget_blocker(task, PROVIDER)
        == "host_stage_node_model_call_budget_exhausted"
    )
    task["metadata"]["node_budget_recovery"] = "judge_proof_candidate_context"
    assert (
        _run_agent_budget_blocker(task, PROVIDER)
        == "host_stage_node_model_call_budget_exhausted"
    )


def test_explicit_recovery_contract_failure_stays_ready() -> None:
    from netsec_control_plane.agent_worker_runner import (
        _should_ready_explicit_recovery_contract_retry,
    )

    normalized = {
        "status": "deferred",
        "failure_attribution": {"category": "structured_output_invalid"},
    }
    metadata = {
        "node_budget_recovery": True,
        "host_stage_node": "host_evidence_judge",
    }

    assert _should_ready_explicit_recovery_contract_retry(
        normalized, metadata, "deferred"
    )
    assert not _should_ready_explicit_recovery_contract_retry(
        normalized, {**metadata, "node_budget_recovery": False}, "deferred"
    )
    assert not _should_ready_explicit_recovery_contract_retry(
        normalized, metadata, "completed"
    )
    assert not _should_ready_explicit_recovery_contract_retry(
        normalized,
        {**metadata, "node_budget_recovery": "judge_proof_candidate_context"},
        "deferred",
    )
