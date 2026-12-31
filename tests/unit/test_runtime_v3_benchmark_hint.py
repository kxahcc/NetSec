from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_runtime_v3_cli.benchmark_hint import (  # noqa: E402
    BENCHMARK_HINT_CAPABILITY_ID,
    BenchmarkHintToolAdapter,
)
from netsec_runtime_v3_cli.headless_config import (  # noqa: E402
    BenchmarkHintSpec,
    ExternalTargetHttpRequest,
)
from netsec_runtime_v3_cli.headless import HeadlessRunner, load_challenge  # noqa: E402
from netsec_runtime_v3_cli.headless_providers import ProviderBundle  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentAction,
    RunEventType,
    TaskSpec,
    VerificationResult,
)


class BaseTools:
    def execute(self, run_id, step, action, task):
        del run_id, step, action, task
        raise AssertionError("non-hint tool must be delegated")

    def capabilities_for_task(self, task):
        del task
        return ()


class Events:
    def events(self, run_id):
        del run_id
        return ()


class QueueModel:
    last_usage: dict = {}

    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(self, context, capabilities):
        del context, capabilities
        return self.actions.pop(0)


class AcceptedVerifier:
    last_usage: dict = {}

    def verify(self, task, action, observations):
        del task, action, observations
        return VerificationResult(status="accepted")


def _spec() -> BenchmarkHintSpec:
    return BenchmarkHintSpec(
        request=ExternalTargetHttpRequest(
            url="${ENV:BENCHMARK_BASE_URL}/hint",
            method="POST",
            headers={"BENCHMARK_TOKEN": "${ENV:BENCHMARK_TOKEN}"},
            body={"challenge": "{{challenge_id}}"},
            accepted_http_statuses=(200,),
            timeout_seconds=5,
        ),
        response_text_path="hint",
        max_hints=2,
        max_attempts=1,
        backoff_seconds=0,
    )


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-hint",
        objective="Solve the challenge.",
        metadata={"benchmark_challenge_id": "challenge-7"},
    )


def test_benchmark_hint_capability_resolves_secrets_and_limits_calls() -> None:
    requests: list[dict] = []

    def transport(method, url, *, headers, body, timeout):
        del timeout
        requests.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers or {}),
                "body": body,
            }
        )
        return {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"hint": "Check the shared nonce."}).encode(),
            "url": url,
        }

    adapter = BenchmarkHintToolAdapter(
        BaseTools(),
        spec=_spec(),
        secrets={
            "BENCHMARK_BASE_URL": "https://benchmark.example",
            "BENCHMARK_TOKEN": "secret-token",
        },
        transport=transport,
        event_store=Events(),
        run_id="run-hint",
        task=_task(),
    )
    action = AgentAction(
        kind=ActionKind.TOOL,
        tool_id=BENCHMARK_HINT_CAPABILITY_ID,
    )

    first = adapter.execute("run-hint", 0, action, _task())
    second = adapter.execute("run-hint", 1, action, _task())
    blocked = adapter.execute("run-hint", 2, action, _task())

    assert first.status == "ok"
    assert first.summary == "Check the shared nonce."
    assert first.payload["hints_used"] == 1
    assert first.payload["hints_remaining"] == 1
    assert second.payload["hints_used"] == 2
    assert blocked.status == "blocked"
    assert blocked.error_code == ActionErrorCode.POLICY_BLOCKED
    assert len(requests) == 2
    assert requests[0]["url"] == "https://benchmark.example/hint"
    assert requests[0]["headers"]["BENCHMARK_TOKEN"] == "secret-token"
    assert json.loads(requests[0]["body"]) == {"challenge": "challenge-7"}
    capabilities = adapter.capabilities_for_task(_task())
    assert any(
        item.capability_id == BENCHMARK_HINT_CAPABILITY_ID
        for item in capabilities
    )


def test_benchmark_hint_rejects_arguments() -> None:
    adapter = BenchmarkHintToolAdapter(
        BaseTools(),
        spec=_spec(),
        event_store=Events(),
        run_id="run-hint-args",
        task=_task(),
    )
    observation = adapter.execute(
        "run-hint-args",
        0,
        AgentAction(
            kind=ActionKind.TOOL,
            tool_id=BENCHMARK_HINT_CAPABILITY_ID,
            arguments={"unexpected": True},
        ),
        _task(),
    )
    assert observation.status == "error"
    assert observation.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_benchmark_hint_null_response_is_an_honest_empty_hint() -> None:
    def transport(method, url, *, headers, body, timeout):
        del method, headers, body, timeout
        return {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": b'{"unique_code":"challenge-7","hint":null}',
            "url": url,
        }

    adapter = BenchmarkHintToolAdapter(
        BaseTools(),
        spec=_spec(),
        secrets={
            "BENCHMARK_BASE_URL": "https://benchmark.example",
            "BENCHMARK_TOKEN": "secret-token",
        },
        transport=transport,
        event_store=Events(),
        run_id="run-empty-hint",
        task=_task(),
    )
    observation = adapter.execute(
        "run-empty-hint",
        0,
        AgentAction(
            kind=ActionKind.TOOL,
            tool_id=BENCHMARK_HINT_CAPABILITY_ID,
        ),
        _task(),
    )
    assert observation.status == "ok"
    assert observation.payload["hint_available"] is False
    assert "returned no hint" in observation.summary


def test_benchmark_hint_409_is_non_retryable_policy_block() -> None:
    calls = 0

    def transport(method, url, *, headers, body, timeout):
        nonlocal calls
        del method, headers, body, timeout
        calls += 1
        return {
            "status": 409,
            "headers": {"Content-Type": "application/json"},
            "body": b'{"code":"invalid_state","message":"already completed"}',
            "url": url,
        }

    adapter = BenchmarkHintToolAdapter(
        BaseTools(),
        spec=_spec(),
        secrets={
            "BENCHMARK_BASE_URL": "https://benchmark.example",
            "BENCHMARK_TOKEN": "secret-token",
        },
        transport=transport,
        event_store=Events(),
        run_id="run-hint-409",
        task=_task(),
    )
    observation = adapter.execute(
        "run-hint-409",
        0,
        AgentAction(
            kind=ActionKind.TOOL,
            tool_id=BENCHMARK_HINT_CAPABILITY_ID,
        ),
        _task(),
    )
    assert calls == 1
    assert observation.status == "blocked"
    assert observation.retryable is False
    assert observation.error_code == ActionErrorCode.POLICY_BLOCKED
    assert observation.payload["http_status"] == 409


def test_headless_runner_exposes_benchmark_hint_end_to_end(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setenv("BENCHMARK_BASE_URL", "https://benchmark.example")
    monkeypatch.setenv("BENCHMARK_TOKEN", "secret-token")
    payload = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "run-hint-headless",
        "task": {
            "adapter_id": "hint-fixture",
            "task_type": "general",
            "objective": "Use one platform hint and finish.",
            "metadata": {
                "benchmark_challenge_id": "challenge-7",
                "require_user_reports": False,
            },
            "outcome_contract": {
                "outcome_id": "hint-fixture-outcome",
                "kind": "open_ended",
                "evaluator_required": False,
            },
            "termination": {"mode": "verifier", "partial_allowed": True},
            "capability_packs": [],
        },
        "provider": {"type": "scripted", "actions": []},
        "hint": _spec().model_dump(mode="json"),
        "limits": {"max_steps": 3, "wall_time_seconds": 30},
        "paths": {
            "database": "state/runtime.sqlite3",
            "artifacts": "artifacts",
            "workspace": "workspace",
        },
        "publication": {"enabled": False},
    }
    path = tmp_path / "hint-challenge.yaml"
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    challenge = load_challenge(path)
    requests: list[dict] = []

    def transport(method, url, *, headers, body, timeout):
        del timeout
        requests.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers or {}),
                "body": body,
            }
        )
        return {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": b'{"hint":"Inspect the session token."}',
            "url": url,
        }

    result = HeadlessRunner().run(
        challenge,
        provider_builder=lambda config, **kwargs: ProviderBundle(
            model=QueueModel(
                [
                    AgentAction(
                        kind=ActionKind.TOOL,
                        tool_id=BENCHMARK_HINT_CAPABILITY_ID,
                    ),
                    AgentAction(
                        kind=ActionKind.FINISH,
                        finish_reason="used the platform hint",
                    ),
                ]
            ),
            tools=BaseTools(),
            verifier=AcceptedVerifier(),
        ),
        hint_transport=transport,
    )

    assert result.status.value == "succeeded"
    assert len(requests) == 1
    assert requests[0]["method"] == "POST"
    assert json.loads(requests[0]["body"]) == {"challenge": "challenge-7"}
    store = RuntimeV3SQLiteStore(Path(result.database_path))
    try:
        events = store.events(result.run_id)
    finally:
        store.close()
    hint_events = [
        event
        for event in events
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and event.payload.get("observation", {}).get("kind") == "benchmark_hint"
    ]
    assert hint_events
    assert hint_events[-1].payload["observation"]["status"] == "ok"
    assert "session token" in hint_events[-1].payload["observation"]["summary"]
