from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.app import _engagement_run_analytics_payload  # noqa: E402
from netsec_v2_contracts import AgentEvent  # noqa: E402


def test_extract_usage_normalizes_deepseek_cache_fields() -> None:
    from agent.llm.base import LLMResult, extract_usage, usage_from_result

    raw = {
        "message": {"role": "assistant", "content": "ok"},
        "usage": {
            "prompt_tokens": 25983,
            "completion_tokens": 1573,
            "total_tokens": 27556,
            "prompt_cache_hit_tokens": 12544,
            "prompt_cache_miss_tokens": 13439,
        },
    }
    usage = extract_usage(raw)
    assert usage["prompt_cache_hit_tokens"] == 12544
    assert usage["cached_prompt_tokens"] == 12544
    assert usage["uncached_prompt_tokens"] == 13439

    # Streaming paths assemble usage without canonical keys; usage_from_result
    # must recover them from the raw payload.
    result = LLMResult(
        raw=raw,
        message={"role": "assistant", "content": "ok"},
        tool_calls=(),
        usage={
            "prompt_tokens": 25983,
            "completion_tokens": 1573,
            "total_tokens": 27556,
            "prompt_cache_hit_tokens": 12544,
            "prompt_cache_miss_tokens": 13439,
        },
    )
    merged = usage_from_result(result)
    assert merged["cached_prompt_tokens"] == 12544
    assert merged["uncached_prompt_tokens"] == 13439


def _event(event_type: str, payload: dict) -> AgentEvent:
    return AgentEvent(
        event_id=f"ev-{event_type}",
        engagement_id="eng",
        event_type=event_type,
        actor="test",
        payload=payload,
        created_at=datetime.now(timezone.utc),
    )


def test_run_analytics_aggregates_llm_usage_from_model_call_events() -> None:
    events = (
        _event(
            "agent_runtime.model_call_completed",
            {
                "task_id": "t1",
                "provider": "deepseek_official",
                "model": "deepseek-v4-flash",
                "worker_kind": "web_surface",
                "duration_ms": 1000,
                "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
            },
        ),
        _event(
            "agent_runtime.model_call_completed",
            {
                "task_id": "t1",
                "provider": "deepseek_official",
                "model": "deepseek-v4-flash",
                "worker_kind": "web_surface",
                "duration_ms": 2000,
                "usage": {"prompt_tokens": 200, "completion_tokens": 30, "total_tokens": 230},
            },
        ),
        _event(
            "agent_runtime.model_call_failed",
            {
                "task_id": "t2",
                "provider": "deepseek_official",
                "model": "deepseek-v4-flash",
                "worker_kind": "technology_waf",
                "duration_ms": 500,
                "usage": {},
            },
        ),
        _event(
            "agent_runtime.worker_reported",
            {
                "task_id": "t1",
                "status": "completed",
                "metrics": {"tool_call_count": 2, "total_tokens": 99},
            },
        ),
    )

    payload = _engagement_run_analytics_payload(events)
    llm = payload["llm_usage"]
    assert llm["model_call_count"] == 3
    assert llm["completed_calls"] == 2
    assert llm["failed_calls"] == 1
    assert llm["total_tokens"] == 350
    assert llm["prompt_tokens"] == 300
    assert llm["completion_tokens"] == 50
    assert llm["duration_ms"] == 3500
    provider_rows = {row["route"]: row for row in llm["by_provider"]}
    assert provider_rows["deepseek_official/deepseek-v4-flash"]["total_tokens"] == 350
    kind_rows = {row["worker_kind"]: row for row in llm["by_worker_kind"]}
    assert kind_rows["web_surface"]["total_tokens"] == 350
    assert payload["totals"]["task_count"] == 1
    assert payload["totals"]["tool_call_count"] == 2
