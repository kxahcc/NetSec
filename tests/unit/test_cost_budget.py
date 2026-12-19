from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app_helpers import _llm_cost_usd_from_events
from netsec_legacy_v2_runtime.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig


def _event(provider, model, prompt, completion, cache_hit=0):
    return SimpleNamespace(
        event_type="agent_runtime.model_call_completed",
        payload={
            "provider": provider,
            "model": model,
            "usage": {
                "prompt_tokens": prompt,
                "completion_tokens": completion,
                "prompt_cache_hit_tokens": cache_hit,
            },
        },
    )


def test_cost_helper_sums_model_calls() -> None:
    events = (
        _event("deepseek_official", "deepseek-v4-flash", 1000, 200, 500),
        SimpleNamespace(event_type="agent_runtime.tool_call_completed", payload={}),
        _event("deepseek_official", "deepseek-v4-flash", 800, 100, 800),
    )
    cost = _llm_cost_usd_from_events(events)
    assert cost >= 0.0
    # One non-model event must not crash the sum.
    assert isinstance(cost, float)


def test_daemon_config_has_budget_defaults() -> None:
    cfg = AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test")
    assert cfg.max_uncached_tokens_per_engagement == 1_000_000
    assert cfg.max_cost_per_engagement_usd == 0.0


def test_a_budget_pause_never_enables_a_disabled_pool() -> None:
    """r7/r12s (2026-09-16): the budget pause wrote ``enabled=True``, so lowering
    the global gate to $0.05 "paused" every engagement whose historical spend
    exceeded it -- and switched the pools of long-finished runs back on, undoing
    the operator's stop.  A pause adds the pause; it never flips `enabled`.
    """

    class _Client:
        def __init__(self) -> None:
            self.puts: list[tuple[str, dict]] = []

        def get_json(self, path: str) -> dict:
            return {"policy": {"enabled": False, "paused": False}}

        def put_json(self, path: str, payload: dict) -> dict:
            self.puts.append((path, payload))
            return {"policy": payload}

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))
    client = _Client()

    daemon._pause_engagement_on_budget_exhaustion(
        client, "eng-disabled", "engagement cost budget exhausted"
    )

    assert len(client.puts) == 1
    _, payload = client.puts[0]
    assert payload["enabled"] is False, "a disabled pool must stay disabled"
    assert payload["paused"] is True


def test_uncached_token_gate_stops_without_submitting() -> None:
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane.test",
            max_uncached_tokens_per_engagement=1_000_000,
        )
    )

    class _Client:
        def get_json(self, path):
            assert path.endswith("/agent-runtime/worker-pool")
            return {"policy": {"enabled": True, "paused": False}}

    summaries = daemon._run_engagement_workers(
        _Client(),
        engagement_id="eng-budget",
        uncached_llm_tokens=1_000_000,
    )
    assert summaries == ([], ())
    assert "uncached token budget exhausted" in daemon.snapshot()["last_error"]


def test_cost_gate_stops_when_usd_budget_exhausted() -> None:
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane.test",
            max_cost_per_engagement_usd=0.01,
        )
    )

    class _Client:
        def get_json(self, path):
            assert path.endswith("/agent-runtime/worker-pool")
            return {"policy": {"enabled": True, "paused": False}}

    summaries = daemon._run_engagement_workers(
        _Client(),
        engagement_id="eng-cost",
        estimated_cost_usd=0.02,
    )
    assert summaries == ([], ())
    assert "cost budget exhausted" in daemon.snapshot()["last_error"]
