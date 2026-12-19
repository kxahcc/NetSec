from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app_helpers import _engagement_run_analytics_payload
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

    cached_only = extract_usage(
        {
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 10,
                "cached_prompt_tokens": 60,
            }
        }
    )
    assert cached_only["cached_prompt_tokens"] == 60
    assert cached_only["uncached_prompt_tokens"] == 40


def _event(
    event_type: str,
    payload: dict,
    *,
    event_id: str | None = None,
    created_at: datetime | None = None,
    run_id: str | None = None,
) -> AgentEvent:
    return AgentEvent(
        event_id=event_id or f"ev-{event_type}",
        engagement_id="eng",
        event_type=event_type,
        actor="test",
        run_id=run_id,
        payload=payload,
        created_at=created_at or datetime.now(timezone.utc),
    )


def test_run_analytics_counts_host_batches_once_per_tool_call() -> None:
    now = datetime.now(timezone.utc)
    payload = _engagement_run_analytics_payload(
        (
            _event(
                "host.tool_batch.completed",
                {
                    "worker_kind": "host_pentest",
                    "recent_results": [
                        {"call_id": "call-1", "tool_id": "curl_http_probe"},
                        {"call_id": "call-2", "tool_id": "resource_read"},
                    ],
                },
                created_at=now,
            ),
            _event(
                "host.tool_batch.completed",
                {
                    "worker_kind": "host_pentest",
                    "recent_results": [
                        {"call_id": "call-2", "tool_id": "resource_read"},
                        {"call_id": "call-3", "tool_id": "curl_http_probe"},
                    ],
                },
                created_at=now,
            ),
        )
    )

    host = next(
        row
        for row in payload["by_worker_kind"]
        if row["worker_kind"] == "host_pentest"
    )
    assert host["tool_call_count"] == 3


def test_host_analytics_uses_persistent_turns_and_tool_durations() -> None:
    now = datetime.now(timezone.utc)
    events = (
        _event(
            "agent_runtime.model_call_completed",
            {"execution_id": "exec-host", "turn_index": 1, "usage": {}},
            event_id="model-1",
            created_at=now,
            run_id="host-run",
        ),
        _event(
            "agent_runtime.model_call_completed",
            {"execution_id": "exec-host", "turn_index": 2, "usage": {}},
            event_id="model-2",
            created_at=now,
            run_id="host-run",
        ),
        _event(
            "host.agent_turn.completed",
            {"host_run_id": "host-run", "turn_index": 1},
            event_id="turn-1",
            created_at=now,
            run_id="host-run",
        ),
        _event(
            "host.agent_turn.completed",
            {"host_run_id": "host-run", "turn_index": 2},
            event_id="turn-2",
            created_at=now,
            run_id="host-run",
        ),
        _event(
            "host.tool_batch.completed",
            {
                "host_run_id": "host-run",
                "turn_index": 1,
                "recent_results": [
                    {
                        "call_id": "call-1",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "duration_ms": 10,
                    }
                ],
            },
            event_id="batch-1",
            created_at=now,
            run_id="host-run",
        ),
        _event(
            "host.tool_batch.completed",
            {
                "host_run_id": "host-run",
                "turn_index": 2,
                "recent_results": [
                    {
                        "call_id": "call-2",
                        "tool_id": "kali_bash_exec",
                        "status": "timeout",
                        "duration_ms": 20,
                    }
                ],
            },
            event_id="batch-2",
            created_at=now,
            run_id="host-run",
        ),
        _event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "execution_id": "exec-host",
                "turn_index": 2,
                "status": "failed",
                "task_id": "host_stage.eng.host-run.run_agent",
                "worker_kind": "host_pentest",
                "host_run_id": "host-run",
            },
            event_id="loop-final",
            created_at=now,
            run_id="host-run",
        ),
    )

    payload = _engagement_run_analytics_payload(events)
    host = payload["by_host_node"][0]

    assert host["turn_count"] == 2
    assert host["model_call_count"] == 2
    assert host["tool_call_count"] == 2
    assert host["tool_duration_ms"] == 30
    assert host["executions"][0]["turn_count"] == 2


def test_run_analytics_normalizes_provider_cached_only_usage() -> None:
    now = datetime.now(timezone.utc)
    ledger = (
        ModelUsageRecord(
            event_id="ev-ledger-cached-only",
            engagement_id="eng",
            provider="zhipu",
            model="glm-5.3-flash",
            worker_kind="host_pentest",
            prompt_tokens=100,
            completion_tokens=10,
            cached_prompt_tokens=60,
            uncached_prompt_tokens=0,
            duration_ms=1000,
            created_at=now,
        ),
    )

    payload = _engagement_run_analytics_payload((), usage_ledger=ledger)
    llm = payload["llm_usage"]
    assert llm["cached_prompt_tokens"] == 60
    assert llm["uncached_prompt_tokens"] == 40
    assert llm["cache_hit_rate"] == 0.6
    kind = next(row for row in payload["by_worker_kind"] if row["worker_kind"] == "host_pentest")
    assert kind["uncached_prompt_tokens"] == 40
    assert kind["cache_hit_rate"] == 0.6


def test_run_analytics_reports_cost_and_components_by_host_node() -> None:
    base = datetime(2026, 10, 25, 19, 0, tzinfo=timezone.utc)
    events = (
        _event(
            "agent_runtime.model_call_queued",
            {"task_id": "run-agent", "execution_id": "exec-bootstrap", "turn_index": 1},
            event_id="ev-bootstrap-queued",
            created_at=base,
        ),
        _event(
            "agent_runtime.model_call_completed",
            {
                "task_id": "run-agent",
                "execution_id": "exec-bootstrap",
                "turn_index": 1,
                "provider": "zhipu",
                "model": "glm-5.3-flash",
                "worker_kind": "host_pentest",
                "duration_ms": 1000,
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 10,
                    "cached_prompt_tokens": 60,
                },
            },
            event_id="ev-bootstrap-model",
            created_at=base.replace(second=1),
        ),
        _event(
            "agent_runtime.tool_call_started",
            {
                "task_id": "run-agent",
                "execution_id": "exec-bootstrap",
                "turn_index": 1,
                "tool_id": "curl_http_probe",
                "status": "started",
            },
            event_id="ev-bootstrap-tool-start",
            created_at=base.replace(second=2),
        ),
        _event(
            "agent_runtime.tool_call_completed",
            {
                "task_id": "run-agent",
                "execution_id": "exec-bootstrap",
                "turn_index": 1,
                "tool_id": "curl_http_probe",
                "status": "completed",
                "duration_ms": 300,
            },
            event_id="ev-bootstrap-tool-complete",
            created_at=base.replace(second=3),
        ),
        _event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "task_id": "run-agent",
                "execution_id": "exec-bootstrap",
                "turn_index": 1,
                "status": "completed",
                "metadata": {"target_phase": "host_context_bootstrap"},
            },
            event_id="ev-bootstrap-turn",
            created_at=base.replace(second=4),
        ),
        _event(
            "agent_runtime.model_call_completed",
            {
                "task_id": "run-agent",
                "execution_id": "exec-l2",
                "turn_index": 1,
                "provider": "zhipu",
                "model": "glm-5.3-flash",
                "worker_kind": "host_pentest",
                "duration_ms": 2000,
                "usage": {
                    "prompt_tokens": 200,
                    "completion_tokens": 20,
                    "cached_prompt_tokens": 50,
                },
            },
            event_id="ev-l2-model",
            created_at=base.replace(second=10),
        ),
        _event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "task_id": "run-agent",
                "execution_id": "exec-l2",
                "turn_index": 1,
                "status": "deferred",
                "metadata": {"target_phase": "l2_hypothesis_generation"},
            },
            event_id="ev-l2-turn",
            created_at=base.replace(second=12),
        ),
        _event(
            "agent_runtime.model_call_completed",
            {
                "task_id": "evidence-judge-task",
                "execution_id": "exec-evidence-judge",
                "turn_index": 1,
                "provider": "zhipu",
                "model": "glm-5.3-flash",
                "worker_kind": "evidence_judge",
                "duration_ms": 500,
                "usage": {"prompt_tokens": 50, "completion_tokens": 5},
            },
            event_id="ev-evidence-judge-model",
            created_at=base.replace(second=20),
        ),
    )

    payload = _engagement_run_analytics_payload(events)
    llm = payload["llm_usage"]
    assert llm["cached_prompt_tokens"] == 110
    assert llm["uncached_prompt_tokens"] == 190
    assert llm["cache_hit_rate"] == round(110 / 300, 4)

    nodes = {row["node_id"]: row for row in payload["by_host_node"]}
    assert "unknown" not in nodes
    bootstrap = nodes["host_context_bootstrap"]
    assert bootstrap["execution_count"] == 1
    assert bootstrap["model_call_count"] == 1
    assert bootstrap["total_tokens"] == 110
    assert bootstrap["cached_prompt_tokens"] == 60
    assert bootstrap["uncached_prompt_tokens"] == 40
    assert bootstrap["cache_hit_rate"] == 0.6
    assert bootstrap["model_duration_ms"] == 1000
    assert bootstrap["tool_call_count"] == 1
    assert bootstrap["tool_duration_ms"] == 300
    assert bootstrap["tool_wall_ms"] == 300
    assert bootstrap["end_to_end_ms"] == 4000
    assert bootstrap["framework_or_wait_ms"] == 2700
    assert bootstrap["retry_turn_count"] == 0
    assert bootstrap["tools"] == [{"tool_id": "curl_http_probe", "call_count": 1}]
    assert len(bootstrap["executions"]) == 1
    execution = bootstrap["executions"][0]
    assert execution["execution_id"] == "exec-bootstrap"
    assert execution["terminal_status"] == "completed"
    assert execution["cache_hit_rate"] == 0.6
    assert execution["framework_or_wait_ms"] == 2700
    assert execution["end_to_end_ms"] == 4000

    l2 = nodes["l2_hypothesis_generation"]
    assert l2["model_call_count"] == 1
    assert l2["cached_prompt_tokens"] == 50
    assert l2["uncached_prompt_tokens"] == 150
    assert l2["retry_turn_count"] == 1
    assert l2["terminal_status"] == "deferred"

    tool_rows = {row["tool_id"]: row for row in payload["tool_costs"]}
    assert tool_rows["curl_http_probe"]["call_count"] == 1


def test_target_session_analytics_count_batched_host_tools_once() -> None:
    base = datetime(2026, 11, 3, tzinfo=timezone.utc)
    events = (
        _event(
            "agent_runtime.model_call_completed",
            {
                "task_id": "host_stage.eng.run.run_agent",
                "execution_id": "exec-target",
                "turn_index": 1,
                "provider": "deepseek_official",
                "model": "deepseek-flash",
                "worker_kind": "host_pentest",
                "duration_ms": 1000,
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 10,
                    "cached_prompt_tokens": 60,
                    "uncached_prompt_tokens": 40,
                },
            },
            event_id="ev-target-model",
            created_at=base,
            run_id="run-target",
        ),
        _event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "task_id": "host_stage.eng.run.run_agent",
                "host_run_id": "run-target",
                "execution_id": "exec-target",
                "turn_index": 1,
                "status": "completed",
                "metadata": {"target_phase": "host_context_bootstrap"},
            },
            event_id="ev-target-turn",
            created_at=base.replace(second=2),
            run_id="run-target",
        ),
        _event(
            "host.tool_batch.completed",
            {
                "host_run_id": "run-target",
                "turn_index": 1,
                "recent_results": [
                    {
                        "call_id": "call-curl",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                    },
                    {
                        "call_id": "call-read",
                        "tool_id": "resource_read",
                        "status": "success",
                    },
                    {
                        "call_id": "call-hypothesis-state",
                        "tool_id": "hypothesis_updates",
                        "status": "failed",
                        "duration_ms": 900,
                    },
                ],
            },
            event_id="ev-target-tools",
            created_at=base.replace(second=3),
            run_id="run-target",
        ),
        _event(
            "host.tool_batch.completed",
            {
                "host_run_id": "run-target",
                "turn_index": 2,
                "recent_results": [
                    {
                        "call_id": "call-curl",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                    }
                ],
            },
            event_id="ev-target-tools-repeat-window",
            created_at=base.replace(second=4),
            run_id="run-target",
        ),
    )

    payload = _engagement_run_analytics_payload(events)
    nodes = {row["node_id"]: row for row in payload["by_host_node"]}
    target = nodes["host_target_session"]
    tools = {row["tool_id"]: row for row in payload["tool_costs"]}

    assert target["model_call_count"] == 1
    assert target["tool_call_count"] == 2
    assert target["tools"] == [
        {"tool_id": "curl_http_probe", "call_count": 1},
        {"tool_id": "resource_read", "call_count": 1},
    ]
    assert tools["curl_http_probe"]["call_count"] == 1
    assert tools["resource_read"]["call_count"] == 1
    assert "hypothesis_updates" not in tools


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
