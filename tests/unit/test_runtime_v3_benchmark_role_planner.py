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

from netsec_runtime_v3_cli.benchmark_planner import (  # noqa: E402
    BenchmarkPlannerBudget,
    BenchmarkRolePlannerSpec,
    BenchmarkRoutingCandidate,
    BenchmarkRoutingOption,
    ModelBenchmarkRolePlanner,
    build_model_benchmark_role_planner,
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


def _response(
    payload: dict[str, object],
    *,
    prompt: int = 120,
    completion: int = 30,
):
    return SimpleNamespace(
        message={"content": json.dumps(payload)},
        usage={
            "prompt_tokens": prompt,
            "completion_tokens": completion,
        },
    )


def _candidate(entry_id: str, description: str) -> BenchmarkRoutingCandidate:
    return BenchmarkRoutingCandidate(
        entry_id=entry_id,
        challenge_id=entry_id,
        title=entry_id,
        description=description,
        fields={"difficulty": "hard", "total_score": 400},
    )


def _options() -> tuple[BenchmarkRoutingOption, ...]:
    return (
        BenchmarkRoutingOption(
            route_id="crypto",
            description="Cryptography, RSA, cipher and number theory challenges.",
            preset_id="benchmark",
            role="cryptography_analyst",
            task_type="cryptography",
            domains=("cryptography", "crypto"),
        ),
        BenchmarkRoutingOption(
            route_id="web",
            description="Web application, HTTP and API exploitation challenges.",
            preset_id="benchmark",
            role="web_security_analyst",
            task_type="web",
            domains=("web", "http"),
        ),
    )


def _planner(provider: FakeProvider) -> ModelBenchmarkRolePlanner:
    return ModelBenchmarkRolePlanner(
        provider=provider,
        cost_estimator=lambda _p, _m, _prompt, _completion, _cached: 0.002,
        budget=BenchmarkPlannerBudget(
            max_output_tokens=512,
            max_total_tokens=10_000,
            max_uncached_tokens=10_000,
            max_cost_usd=0.5,
        ),
        suite_id="suite-test",
        provider_identity="openai_compatible",
        model_identity="deepseek-flash",
    )


def test_model_role_planner_accepts_only_valid_declared_assignments() -> None:
    provider = FakeProvider(
        [
            _response(
                {
                    "assignments": [
                        {
                            "entry_id": "g-06",
                            "route_id": "crypto",
                            "reason": "RSA recovery",
                        },
                        {
                            "entry_id": "g-31",
                            "route_id": "web",
                            "reason": "HTTP template injection",
                        },
                        {
                            "entry_id": "g-99",
                            "route_id": "admin",
                            "reason": "undeclared route",
                        },
                        {
                            "entry_id": "g-06",
                            "route_id": "web",
                            "reason": "duplicate assignment",
                        },
                        {
                            "entry_id": "unknown-entry",
                            "route_id": "crypto",
                            "reason": "invented entry",
                        },
                    ],
                    "reason": "matched specialist domains",
                }
            )
        ]
    )
    planner = _planner(provider)

    plan = planner.plan(
        candidates=[
            _candidate("g-06", "RSA parameters leak decimal digits of p and q."),
            _candidate("g-31", "A web translator renders velocity templates."),
            _candidate("g-99", "Opaque misc task without an explicit domain."),
        ],
        options=_options(),
    )

    assert plan.source == "model"
    assert plan.assignments == {"g-06": "crypto", "g-31": "web"}
    assert plan.assignment_reasons == {
        "g-06": "model assigned declared route crypto",
        "g-31": "model assigned declared route web",
    }
    assert plan.reason == "model returned eligible declared-route assignments"
    persisted = json.dumps(plan.model_dump(mode="json"), sort_keys=True)
    assert "RSA recovery" not in persisted
    assert "HTTP template injection" not in persisted
    assert "matched specialist domains" not in persisted
    assert any("g-99:admin" in item for item in plan.rejected_assignments)
    assert any("g-06:web" in item for item in plan.rejected_assignments)
    assert any("unknown-entry:crypto" in item for item in plan.rejected_assignments)
    assert plan.usage["model_calls"] == 1
    assert plan.usage["total_tokens"] == 150
    assert plan.usage["estimated_cost_usd"] == 0.002
    messages = provider.calls[0][0]
    assert "cannot" in str(messages[0]["content"]).casefold()
    payload = json.loads(str(messages[1]["content"]))
    assert [item["route_id"] for item in payload["routes"]] == ["crypto", "web"]
    assert payload["challenges"][0]["description"].startswith("RSA parameters")
    assert "secret" not in json.dumps(payload).casefold()


def test_model_role_planner_rejects_invalid_output_and_falls_back() -> None:
    provider = FakeProvider(
        [
            SimpleNamespace(
                message={"content": "not-json"},
                usage={"prompt_tokens": 90, "completion_tokens": 10},
            )
        ]
    )
    planner = _planner(provider)

    plan = planner.plan(
        candidates=[_candidate("g-06", "RSA task"), _candidate("g-31", "Web task")],
        options=_options(),
    )

    assert plan.source == "fallback"
    assert plan.assignments == {}
    assert "response rejected" in plan.warnings[0]
    assert plan.usage["total_tokens"] == 100
    assert plan.usage["model_calls"] == 1


def test_model_role_planner_extracts_json_from_prose_and_fence() -> None:
    provider = FakeProvider(
        [
            SimpleNamespace(
                message={
                    "content": (
                        "I will assign the RSA challenge to the crypto route.\n"
                        "```json\n"
                        '{"assignments":[{"entry_id":"g-06",'
                        '"route_id":"crypto","reason":"RSA parameters"}]}\n'
                        "```\n"
                    )
                },
                usage={"prompt_tokens": 120, "completion_tokens": 40},
            )
        ]
    )
    planner = _planner(provider)

    plan = planner.plan(
        candidates=[_candidate("g-06", "RSA parameters leak p and q.")],
        options=_options(),
    )

    assert plan.source == "model"
    assert plan.assignments == {"g-06": "crypto"}


def test_model_role_planner_truncates_untrusted_descriptions() -> None:
    provider = FakeProvider(
        [
            _response(
                {
                    "assignments": [
                        {"entry_id": "g-06", "route_id": "crypto", "reason": "RSA"}
                    ]
                }
            )
        ]
    )
    planner = ModelBenchmarkRolePlanner(
        provider=provider,
        cost_estimator=lambda _p, _m, _prompt, _completion, _cached: 0.002,
        budget=BenchmarkPlannerBudget(
            max_output_tokens=512,
            max_total_tokens=10_000,
            max_uncached_tokens=10_000,
            max_cost_usd=0.5,
        ),
        suite_id="suite-test",
        provider_identity="openai_compatible",
        model_identity="deepseek-flash",
        max_description_chars=24,
    )

    planner.plan(
        candidates=[_candidate("g-06", "A" * 500)],
        options=_options(),
    )

    payload = json.loads(str(provider.calls[0][0][1]["content"]))
    assert payload["challenges"][0]["description"] == "A" * 24


def test_build_model_role_planner_wires_provider_and_requires_pricing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_TEST_PLANNER_KEY", raising=False)
    spec = BenchmarkRolePlannerSpec(
        max_output_tokens=512,
        max_total_tokens=10_000,
        max_uncached_tokens=10_000,
        max_cost_usd=0.05,
        timeout_seconds=12,
    )
    config = {
        "type": "openai_compatible",
        "base_url": "https://model.test/v1",
        "model": "planner-model",
        "api_key_env": "NETSEC_TEST_PLANNER_KEY",
        "pricing": {
            "input_usd_per_million": 1.0,
            "output_usd_per_million": 2.0,
        },
    }

    planner = build_model_benchmark_role_planner(
        spec=spec,
        config=config,
        secrets={"NETSEC_TEST_PLANNER_KEY": "not-a-real-key"},
        suite_id="suite-test",
        aggregate_limits={"max_cost_usd": 1.0},
    )

    assert isinstance(planner, ModelBenchmarkRolePlanner)
    assert planner.provider.base_url == "https://model.test/v1"
    assert planner.provider.timeout_seconds == 12.0
    assert planner.provider.api_key == "not-a-real-key"
    assert "NETSEC_TEST_PLANNER_KEY" not in os.environ
    assert planner.model_identity == "planner-model"
    assert planner.budget.max_cost_usd == 0.05

    unpriced = dict(config)
    unpriced.pop("pricing")
    with pytest.raises(ValueError, match="max_cost_usd requires provider.pricing"):
        build_model_benchmark_role_planner(
            spec=spec,
            config=unpriced,
            secrets={},
            suite_id="suite-test",
            aggregate_limits={"max_cost_usd": 1.0},
        )

