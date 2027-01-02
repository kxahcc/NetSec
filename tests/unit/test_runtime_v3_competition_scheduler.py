from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from netsec_runtime_v3_cli.competition_scheduler import (  # noqa: E402
    CampaignSchedulerSpec,
    CampaignTaskSummary,
    ModelCampaignScheduler,
    SchedulerBudgetPlan,
    build_model_campaign_scheduler,
    plan_scheduler_budget,
    resolve_scheduler_provider,
)


class FakeProvider:
    def __init__(self, responses) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[list[dict[str, object]], dict[str, object]]] = []

    def chat(self, messages, **kwargs):
        self.calls.append((messages, dict(kwargs)))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def _response(payload: dict[str, object], *, prompt: int = 120, completion: int = 30):
    return SimpleNamespace(
        message={"content": json.dumps(payload)},
        usage={
            "prompt_tokens": prompt,
            "completion_tokens": completion,
        },
    )


def _summary(entry_id: str, *, score: float = 0.0) -> CampaignTaskSummary:
    return CampaignTaskSummary(
        entry_id=entry_id,
        attempts=1,
        active_seconds=12.5,
        progress_score=score,
        last_status="paused",
        last_terminal_reason="awaiting_user",
        effective_limits={"max_cost_usd": 0.12},
        evidence_bound=2,
        artifacts_created=1,
        verified_progress_gain=max(0.0, score),
        productive_posterior=0.75,
        normalized_cost_since_grant=0.25,
        priority_index=max(0.0, score) * 2.0,
        progress_signal_available=True,
    )


def _scheduler(
    provider: FakeProvider,
    *,
    max_decisions: int = 4,
) -> ModelCampaignScheduler:
    return ModelCampaignScheduler(
        provider=provider,
        cost_estimator=lambda _p, _m, _prompt, _completion, _cached: 0.001,
        budget=SchedulerBudgetPlan(
            max_decisions=max_decisions,
            max_output_tokens=256,
            max_total_tokens=50_000,
            max_uncached_tokens=50_000,
            max_cost_usd=1.0,
        ),
        campaign_id="campaign-test",
        provider_identity="openai_compatible",
        model_identity="scheduler-model",
        max_parallel=2,
    )


def test_model_scheduler_orders_wave_with_platform_clamps_and_sanitized_input() -> None:
    provider = FakeProvider(
        [
            _response(
                {
                    "order": ["second", "invented", "second"],
                    "slice_seconds": 999,
                    "continuation_weights": {
                        "second": 1.9,
                        "first": 0.2,
                        "invented": 1.0,
                    },
                    "reason": "second has stronger verified progress",
                }
            )
        ]
    )
    scheduler = _scheduler(provider)

    decision = scheduler.decide(
        [_summary("first", score=1.0), _summary("second", score=5.0)],
        default_slice_seconds=300.0,
        min_slice_seconds=30.0,
        remaining_wall_seconds=600.0,
    )

    assert decision.source == "model"
    assert decision.order == ("second", "first")
    assert decision.slice_seconds == 300.0
    assert "invented" in decision.rejected_order_entries
    assert "second" in decision.rejected_order_entries
    assert decision.continuation_weights == {"second": 1.5, "first": 0.5}
    assert "clamped" in decision.warning
    assert scheduler.usage()["model_calls"] == 1
    assert scheduler.usage()["total_tokens"] == 150
    assert scheduler.usage()["estimated_cost_usd"] == 0.001
    assert scheduler.usage()["usage_reported_calls"] == 1
    assert scheduler.usage()["usage_estimated_calls"] == 0
    assert scheduler.usage()["usage_unavailable_calls"] == 0
    assert scheduler.usage()["cost_estimate_calls"] == 1
    assert scheduler.usage()["cost_unavailable_calls"] == 0
    messages = provider.calls[0][0]
    assert messages[0]["role"] == "system"
    payload = json.loads(str(messages[1]["content"]))
    assert payload["eligible_task_ids"] == ["first", "second"]
    assert "answer" not in payload["tasks"][0]
    assert "objective" not in payload["tasks"][0]
    assert payload["tasks"][0]["verified_progress_gain"] == 1.0
    assert payload["tasks"][0]["productive_posterior"] == 0.75
    assert payload["tasks"][0]["normalized_cost_since_grant"] == 0.25
    assert payload["tasks"][0]["priority_index"] == 2.0
    assert "secret" not in json.dumps(payload).casefold()


def test_restored_scheduler_usage_enforces_budget_across_resume() -> None:
    provider = FakeProvider([])
    scheduler = _scheduler(provider, max_decisions=2)
    scheduler.restore_usage(
        {
            "scheduler_waves": 1,
            "model_calls": 2,
            "model_decisions": 2,
            "fallback_decisions": 0,
            "total_tokens": 300,
            "uncached_tokens": 300,
            "estimated_cost_usd": 0.002,
        }
    )

    decision = scheduler.decide(
        [_summary("first", score=1.0)],
        default_slice_seconds=300.0,
        min_slice_seconds=30.0,
        remaining_wall_seconds=600.0,
    )

    assert decision.source == "fallback"
    assert provider.calls == []
    usage = scheduler.usage()
    assert usage["scheduler_waves"] == 2
    assert usage["model_calls"] == 2
    assert usage["fallback_decisions"] == 1
    assert usage["total_tokens"] == 300
    assert usage["estimated_cost_usd"] == 0.002


def test_model_scheduler_invalid_output_falls_back_without_breaking_campaign() -> None:
    provider = FakeProvider(
        [
            SimpleNamespace(
                message={"content": "not-json"},
                usage={"prompt_tokens": 90, "completion_tokens": 10},
            )
        ]
    )
    scheduler = _scheduler(provider)

    decision = scheduler.decide(
        [_summary("first"), _summary("second")],
        default_slice_seconds=300.0,
        min_slice_seconds=30.0,
        remaining_wall_seconds=600.0,
    )

    assert decision.source == "fallback"
    assert decision.order == ("first", "second")
    assert decision.slice_seconds == 300.0
    assert "response rejected" in decision.warning
    assert scheduler.usage()["fallback_decisions"] == 1
    assert scheduler.usage()["total_tokens"] == 100


def test_model_scheduler_records_unmetered_attempt_without_inventing_cost() -> None:
    provider = FakeProvider([RuntimeError("provider response unavailable")])
    scheduler = _scheduler(provider)

    decision = scheduler.decide(
        [_summary("first"), _summary("second")],
        default_slice_seconds=300.0,
        min_slice_seconds=30.0,
        remaining_wall_seconds=600.0,
    )

    assert decision.source == "fallback"
    usage = scheduler.usage()
    assert usage["model_calls"] == 1
    assert usage["usage_reported_calls"] == 0
    assert usage["usage_estimated_calls"] == 0
    assert usage["usage_unavailable_calls"] == 1
    assert usage["estimated_cost_usd"] == 0.0
    assert usage["cost_estimate_calls"] == 0
    assert usage["cost_unavailable_calls"] == 1


def test_model_scheduler_extracts_json_from_prose_and_fence() -> None:
    provider = FakeProvider(
        [
            SimpleNamespace(
                message={
                    "content": (
                        "The strongest verified progress is on second.\n"
                        "```json\n"
                        '{"order":["second"],"slice_seconds":120,'
                        '"reason":"verified progress"}\n'
                        "```\n"
                    )
                },
                usage={"prompt_tokens": 120, "completion_tokens": 40},
            )
        ]
    )
    scheduler = _scheduler(provider)

    decision = scheduler.decide(
        [_summary("first"), _summary("second")],
        default_slice_seconds=300.0,
        min_slice_seconds=30.0,
        remaining_wall_seconds=600.0,
    )

    assert decision.source == "model"
    assert decision.order == ("second", "first")
    assert decision.slice_seconds == 120.0
    assert decision.reason == "verified progress"


def test_model_scheduler_accepts_prioritized_prefix_and_appends_tail() -> None:
    provider = FakeProvider(
        [
            _response(
                {
                    "order": ["third"],
                    "slice_seconds": 120,
                    "reason": "prioritize the strongest task",
                }
            )
        ]
    )
    scheduler = _scheduler(provider)

    decision = scheduler.decide(
        [_summary("first"), _summary("second"), _summary("third")],
        default_slice_seconds=300.0,
        min_slice_seconds=30.0,
        remaining_wall_seconds=600.0,
    )

    assert decision.source == "model"
    assert decision.order == ("third", "first", "second")


def test_model_scheduler_stops_calling_after_decision_budget() -> None:
    provider = FakeProvider(
        [
            _response({"order": ["second", "first"], "slice_seconds": 60}),
        ]
    )
    scheduler = _scheduler(provider, max_decisions=1)
    summaries = [_summary("first"), _summary("second")]

    first = scheduler.decide(
        summaries,
        default_slice_seconds=300.0,
        min_slice_seconds=30.0,
        remaining_wall_seconds=600.0,
    )
    second = scheduler.decide(
        summaries,
        default_slice_seconds=300.0,
        min_slice_seconds=30.0,
        remaining_wall_seconds=500.0,
    )

    assert first.source == "model"
    assert second.source == "fallback"
    assert "budget exhausted" in second.warning
    assert len(provider.calls) == 1
    assert scheduler.usage()["model_calls"] == 1
    assert scheduler.usage()["fallback_decisions"] == 1


def test_scheduler_budget_plan_uses_conservative_finite_caps_and_pricing() -> None:
    spec = CampaignSchedulerSpec(max_decisions=2, max_output_tokens=128)
    config = {
        "type": "openai_compatible",
        "base_url": "https://model.test/v1",
        "model": "custom-scheduler",
        "pricing": {
            "input_usd_per_million": 2.0,
            "output_usd_per_million": 8.0,
        },
    }

    plan = plan_scheduler_budget(
        spec,
        config,
        task_count=4,
        require_cost_pricing=True,
    )

    assert plan.max_total_tokens == 3584
    assert plan.max_uncached_tokens == 3584
    assert plan.max_cost_usd == 0.008704

    unknown = dict(config)
    unknown.pop("pricing")
    with pytest.raises(ValueError, match="max_cost_usd requires provider.pricing"):
        plan_scheduler_budget(
            spec,
            unknown,
            task_count=4,
            require_cost_pricing=True,
        )


def test_build_model_scheduler_wires_provider_and_finite_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_TEST_SCHEDULER_KEY", raising=False)
    spec = CampaignSchedulerSpec(
        max_decisions=2,
        max_output_tokens=256,
        timeout_seconds=12,
    )
    config = {
        "type": "openai_compatible",
        "base_url": "https://model.test/v1",
        "model": "scheduler-model",
        "api_key_env": "NETSEC_TEST_SCHEDULER_KEY",
        "pricing": {
            "input_usd_per_million": 1.0,
            "output_usd_per_million": 2.0,
        },
    }

    scheduler = build_model_campaign_scheduler(
        spec=spec,
        config=config,
        secrets={"NETSEC_TEST_SCHEDULER_KEY": "not-a-real-key"},
        campaign_id="campaign-test",
        task_count=2,
        max_parallel=2,
        require_cost_pricing=True,
    )

    assert isinstance(scheduler, ModelCampaignScheduler)
    assert scheduler.provider.base_url == "https://model.test/v1"
    assert scheduler.provider.timeout_seconds == 12.0
    assert scheduler.provider.api_key == "not-a-real-key"
    assert "NETSEC_TEST_SCHEDULER_KEY" not in os.environ
    assert scheduler.budget.max_decisions == 2
    assert scheduler.budget.max_cost_usd is not None
    assert scheduler.budget.max_cost_usd > 0


def test_scheduler_provider_resolution_prefers_explicit_task() -> None:
    open_task = SimpleNamespace(
        entry_id="open",
        challenge=SimpleNamespace(
            config=SimpleNamespace(
                provider={
                    "type": "openai_compatible",
                    "base_url": "https://first.test/v1",
                    "model": "first-model",
                }
            ),
            secret_values={"FIRST_KEY": "first-secret"},
        ),
    )
    chosen_task = SimpleNamespace(
        entry_id="chosen",
        challenge=SimpleNamespace(
            config=SimpleNamespace(
                provider={
                    "type": "openai_compatible",
                    "base_url": "https://chosen.test/v1",
                    "model": "chosen-model",
                }
            ),
            secret_values={"CHOSEN_KEY": "chosen-secret"},
        ),
    )

    config, secrets = resolve_scheduler_provider(
        CampaignSchedulerSpec(
            provider_from_task="chosen",
            model="override-model",
        ),
        [open_task, chosen_task],
    )
    assert config["base_url"] == "https://chosen.test/v1"
    assert config["model"] == "override-model"
    assert secrets == {"CHOSEN_KEY": "chosen-secret"}

    with pytest.raises(ValueError, match="unknown campaign task"):
        resolve_scheduler_provider(
            CampaignSchedulerSpec(provider_from_task="missing"),
            [open_task, chosen_task],
        )
