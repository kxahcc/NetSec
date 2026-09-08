from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.app import _engagement_run_analytics_payload  # noqa: E402
from netsec_control_plane.app_helpers import _llm_usage_from_ledger  # noqa: E402
from netsec_control_plane.store import ModelUsageRecord  # noqa: E402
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


def test_run_analytics_prefers_durable_usage_ledger_over_trimmed_events() -> None:
    """The usage ledger is authoritative for completed calls, so analytics
    stay correct even when ``list_recent_events`` has dropped the old model
    call events (or the engagement history was partially cleaned up)."""

    now = datetime.now(timezone.utc)
    ledger = (
        ModelUsageRecord(
            event_id="ev-ledger-1",
            engagement_id="eng",
            provider="deepseek_official",
            model="deepseek-v4-flash",
            worker_kind="web_surface",
            prompt_tokens=1000,
            completion_tokens=100,
            cached_prompt_tokens=800,
            uncached_prompt_tokens=200,
            duration_ms=1500,
            created_at=now,
        ),
        ModelUsageRecord(
            event_id="ev-ledger-2",
            engagement_id="eng",
            provider="deepseek_official",
            model="deepseek-v4-flash",
            worker_kind="host_pentest",
            prompt_tokens=2000,
            completion_tokens=200,
            cached_prompt_tokens=1800,
            uncached_prompt_tokens=200,
            duration_ms=2500,
            created_at=now,
        ),
    )
    # Only one of the two completed calls survives in the event window; the
    # second call is still recoverable from the ledger.
    events = (
        AgentEvent(
            event_id="ev-ledger-1",
            engagement_id="eng",
            event_type="agent_runtime.model_call_completed",
            actor="test",
            payload={
                "task_id": "t1",
                "provider": "deepseek_official",
                "model": "deepseek-v4-flash",
                "worker_kind": "web_surface",
                "duration_ms": 1500,
                "usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 100,
                    "cached_prompt_tokens": 800,
                    "uncached_prompt_tokens": 200,
                },
            },
            created_at=now,
        ),
    )

    payload = _engagement_run_analytics_payload(events, usage_ledger=ledger)
    llm = payload["llm_usage"]
    assert llm["model_call_count"] == 2
    assert llm["completed_calls"] == 2
    assert llm["prompt_tokens"] == 3000
    assert llm["completion_tokens"] == 300
    assert llm["cached_prompt_tokens"] == 2600
    assert llm["uncached_prompt_tokens"] == 400
    assert llm["duration_ms"] == 4000
    assert llm["cache_hit_rate"] == round(2600 / 3000, 4)
    kind_rows = {row["worker_kind"]: row for row in payload["by_worker_kind"]}
    assert kind_rows["web_surface"]["cached_prompt_tokens"] == 800
    assert kind_rows["host_pentest"]["cached_prompt_tokens"] == 1800
    assert kind_rows["host_pentest"]["total_tokens"] == 2200


def test_run_analytics_falls_back_to_events_when_ledger_is_empty() -> None:
    """Legacy runs recorded before the ledger existed still aggregate from the
    event stream, so upgrading the control plane does not lose historical stats."""

    events = (
        _event(
            "agent_runtime.model_call_completed",
            {
                "task_id": "t1",
                "provider": "deepseek_official",
                "model": "deepseek-v4-flash",
                "worker_kind": "web_surface",
                "duration_ms": 700,
                "usage": {
                    "prompt_tokens": 300,
                    "completion_tokens": 30,
                    "cached_prompt_tokens": 240,
                    "uncached_prompt_tokens": 60,
                },
            },
        ),
    )
    payload = _engagement_run_analytics_payload(events, usage_ledger=())
    llm = payload["llm_usage"]
    assert llm["model_call_count"] == 1
    assert llm["completed_calls"] == 1
    assert llm["prompt_tokens"] == 300
    assert llm["cached_prompt_tokens"] == 240


def test_llm_usage_from_ledger_sums_tokens_and_cost() -> None:
    now = datetime.now(timezone.utc)
    ledger = (
        ModelUsageRecord(
            event_id="ev-1",
            engagement_id="eng",
            provider="deepseek_official",
            model="deepseek-v4-flash",
            worker_kind="host_pentest",
            prompt_tokens=1000,
            completion_tokens=100,
            cached_prompt_tokens=800,
            uncached_prompt_tokens=200,
            duration_ms=1000,
            created_at=now,
        ),
        ModelUsageRecord(
            event_id="ev-2",
            engagement_id="eng",
            provider="deepseek_official",
            model="deepseek-v4-flash",
            worker_kind="web_surface",
            prompt_tokens=500,
            completion_tokens=50,
            cached_prompt_tokens=100,
            uncached_prompt_tokens=400,
            duration_ms=500,
            created_at=now,
        ),
    )
    total, uncached, _cost = _llm_usage_from_ledger(ledger)
    assert total == 1000 + 100 + 500 + 50
    # uncached = prompt_cache_miss + completion
    assert uncached == 200 + 100 + 400 + 50
