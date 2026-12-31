from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from netsec_runtime_v3_cli.benchmark_hint import (  # noqa: E402
    BENCHMARK_HINT_CAPABILITY_ID,
    BenchmarkHintToolAdapter,
)
from netsec_runtime_v3_cli.headless_config import (  # noqa: E402
    BenchmarkHintSpec,
    ExternalTargetHttpRequest,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentAction,
    TaskSpec,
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
