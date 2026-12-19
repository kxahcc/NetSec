from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.host_runtime_health import (  # noqa: E402
    summarize_host_runtime_health,
)


def test_host_runtime_health_summarizes_decisions_and_repairs() -> None:
    context_metrics = [
        {
            "kind": "model_contract_repair",
            "turn_index": 3,
            "attempt": 1,
            "total_failures": 1,
            "failure_signature": "submit_claims_without_claims",
            "error": "empty claim",
        }
    ]
    events = (
        SimpleNamespace(
            event_type="host.agent_turn.completed",
            payload={
                "last_decision": {"decision": "execute_tools", "decided_by": "model"},
                "context_metrics": context_metrics,
                "loaded_skill_names": ["wstg-inpv-05"],
                "source_tools_used": ["skill"],
                "source_usage": [
                    {
                        "claim_id": "session",
                        "scope": "session",
                        "sources": ["skill"],
                        "source_refs": ["skill:wstg-inpv-05"],
                        "decided_by": "model",
                    }
                ],
            },
        ),
        SimpleNamespace(
            event_type="host.agent_turn.completed",
            payload={
                "last_decision": {"decision": "submit_claims", "decided_by": "model"},
                "context_metrics": context_metrics,
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.model_call_completed",
            payload={
                "task_id": "host_target.eng.run_agent",
                "agent_role": "host_pentest",
                "duration_ms": 1200,
                "usage": {
                    "prompt_tokens": 1000,
                    "cached_prompt_tokens": 800,
                    "uncached_prompt_tokens": 200,
                    "completion_tokens": 100,
                },
                "metadata": {
                    "role": "host_pentest",
                    "prompt_prefix": {
                        "full_prompt_chars": 1000,
                        "actual_provider_tool_schema_chars": 200,
                        "actual_provider_tool_count": 13,
                        "provider_tool_choice": "auto",
                    }
                }
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.model_call_completed",
            payload={
                "task_id": "host_target.eng.run_agent",
                "agent_role": "host_pentest",
                "duration_ms": 300,
                "usage": {
                    "prompt_tokens": 500,
                    "cached_prompt_tokens": 100,
                    "uncached_prompt_tokens": 400,
                    "completion_tokens": 50,
                },
                "metadata": {"role": "evidence_judge"},
            },
        ),
    )

    reading = summarize_host_runtime_health(events)

    assert reading["host_decision_mix"] == {
        "execute_tools": 1,
        "submit_claims": 1,
    }
    assert reading["host_decision_author_mix"] == {"model": 2}
    assert reading["host_contract_failure_by_signature"] == {
        "submit_claims_without_claims": 1
    }
    assert reading["host_contract_repair_attempt_count"] == 1
    assert reading["host_prompt_chars_max"] == 1000
    assert reading["host_tool_schema_chars_max"] == 200
    assert reading["host_provider_tool_count_max"] == 13
    assert reading["host_tool_choice_counts"] == {"auto": 1}
    assert reading["host_loaded_skills"] == ["wstg-inpv-05"]
    assert reading["host_source_tools_used"] == ["skill"]
    assert reading["host_source_usage_row_count"] == 1
    assert reading["host_source_citation_count"] == 1
    assert reading["host_skill_citation_count"] == 1
    assert reading["host_capability_attribution_gap"] == ""
    assert reading["host_agent_model_usage"] == {
        "calls": 1,
        "prompt_tokens": 1000,
        "cached_prompt_tokens": 800,
        "uncached_prompt_tokens": 200,
        "completion_tokens": 100,
        "duration_ms": 1200,
        "cache_hit_ratio": 0.8,
    }
    assert reading["evidence_judge_model_usage"] == {
        "calls": 1,
        "prompt_tokens": 500,
        "cached_prompt_tokens": 100,
        "uncached_prompt_tokens": 400,
        "completion_tokens": 50,
        "duration_ms": 300,
        "cache_hit_ratio": 0.2,
    }


def test_host_runtime_health_reads_legacy_metadata_skill_attribution() -> None:
    event = SimpleNamespace(
        event_type="host.agent_turn.completed",
        payload={
            "last_decision": {"decision": "execute_tools", "decided_by": "model"},
            "context_metrics": [],
            "metadata": {
                "seeded_skill_names": ["wstg-injection"],
                "source_usage": [
                    {
                        "claim_id": "session",
                        "scope": "session",
                        "sources": ["skill"],
                        "source_refs": ["skill:wstg-injection"],
                        "decided_by": "model",
                    }
                ],
            },
        },
    )

    reading = summarize_host_runtime_health((event,))

    assert reading["host_loaded_skills"] == ["wstg-injection"]
    assert reading["host_loaded_skill_count"] == 1
    assert reading["host_source_tools_used"] == ["skill"]
    assert reading["host_source_usage_row_count"] == 1
    assert reading["host_source_citation_count"] == 1
    assert reading["host_skill_citation_count"] == 1
