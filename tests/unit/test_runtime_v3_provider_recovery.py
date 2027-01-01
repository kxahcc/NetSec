from __future__ import annotations

import io
import json
import http.client
import sys
import urllib.error
from email.message import Message
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.providers.provider_errors import classify_provider_exception  # noqa: E402
from netsec_runtime_v3_cli.provider_recovery import (  # noqa: E402
    ProviderCircuitBreaker,
    ProviderRecoveryPolicy,
)
from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_runtime_v3_cli.headless_resume import (  # noqa: E402
    complete_headless_resume,
    prepare_headless_resume,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunEventType,
    RunStatus,
    TaskSpec,
)


def _http_error(status: int, *, retry_after: str = "") -> urllib.error.HTTPError:
    headers = Message()
    if retry_after:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError(
        "https://provider.test/chat/completions",
        status,
        "provider error",
        headers,
        io.BytesIO(b"provider body"),
    )


def test_provider_error_classification_is_structured_and_safe() -> None:
    rate_limited = classify_provider_exception(
        _http_error(429, retry_after="12"),
        provider_identity="deepseek_official",
        model_identity="deepseek-flash",
    )
    assert rate_limited.retryable is True
    assert rate_limited.status_code == 429
    assert rate_limited.failure_kind == "rate_limit"
    assert rate_limited.retry_after_seconds == 12.0
    assert rate_limited.provider_identity == "deepseek_official"
    assert "provider body" not in str(rate_limited)

    auth = classify_provider_exception(
        _http_error(401),
        provider_identity="deepseek_official",
    )
    assert auth.retryable is False
    assert auth.failure_kind == "authentication"
    assert auth.status_code == 401

    billing = classify_provider_exception(_http_error(402))
    assert billing.retryable is False
    assert billing.failure_kind == "billing"

    server = classify_provider_exception(_http_error(503))
    assert server.retryable is True
    assert server.failure_kind == "server"

    invalid_json = classify_provider_exception(
        json.JSONDecodeError("bad provider JSON", "", 0),
        provider_identity="deepseek_official",
    )
    assert invalid_json.retryable is True
    assert invalid_json.failure_kind == "invalid_response"

    incomplete_http = classify_provider_exception(
        http.client.BadStatusLine("bad upstream status line"),
        provider_identity="deepseek_official",
    )
    assert incomplete_http.retryable is True
    assert incomplete_http.failure_kind == "transport"


def test_shared_circuit_opens_backs_off_and_recovers_through_one_probe() -> None:
    now = [100.0]
    breaker = ProviderCircuitBreaker(
        ProviderRecoveryPolicy(
            failure_threshold=2,
            initial_backoff_seconds=10.0,
            max_backoff_seconds=40.0,
            backoff_multiplier=2.0,
        ),
        clock=lambda: now[0],
    )
    key = ProviderCircuitBreaker.binding("deepseek_official", "deepseek-flash")

    opened, delay, event = breaker.record_failure(
        "task-a",
        key,
        retryable=True,
        now=now[0],
    )
    assert opened is False
    assert event.kind == "failure"
    assert delay == 10.0
    assert breaker.claim_launch("task-b", key)[0] is True

    opened, delay, event = breaker.record_failure(
        "task-b",
        key,
        retryable=True,
        retry_after_seconds=15.0,
        now=now[0],
    )
    assert opened is True
    assert event.kind == "opened"
    assert delay == 15.0
    assert breaker.claim_launch("task-a", key)[0] is False

    now[0] = 115.0
    assert breaker.claim_launch("task-a", key) == (True, "half_open_probe")
    assert breaker.claim_launch("task-b", key) == (False, "half_open_busy")
    opened, delay, _ = breaker.record_failure(
        "task-a",
        key,
        retryable=True,
        now=now[0],
    )
    assert opened is True
    assert delay == 20.0
    assert breaker.claim_launch("task-b", key)[0] is False

    now[0] = 135.0
    assert breaker.claim_launch("task-a", key) == (True, "half_open_probe")
    closed = breaker.record_success("task-a", key, now=now[0])
    assert closed is not None and closed.kind == "closed"
    assert breaker.claim_launch("task-b", key) == (True, "closed")
    assert breaker.snapshot(now=now[0])[key]["status"] == "closed"


def test_non_retryable_provider_failure_is_a_terminal_circuit_open() -> None:
    breaker = ProviderCircuitBreaker()
    key = ProviderCircuitBreaker.binding("deepseek_official", "deepseek-flash")
    opened, delay, event = breaker.record_failure(
        "task-a",
        key,
        retryable=False,
    )
    assert opened is True
    assert delay == 0.0
    assert event.fatal is True
    assert breaker.is_fatal(key) is True
    assert breaker.claim_launch("task-b", key) == (False, "fatal")
    assert breaker.record_success("task-b", key) is None
    assert breaker.is_fatal(key) is True


def test_continuous_provider_outage_becomes_fatal_without_campaign_wall_time() -> None:
    now = [100.0]
    breaker = ProviderCircuitBreaker(
        ProviderRecoveryPolicy(
            failure_threshold=1,
            initial_backoff_seconds=5.0,
            max_backoff_seconds=10.0,
            max_outage_seconds=10.0,
        ),
        clock=lambda: now[0],
    )
    key = ProviderCircuitBreaker.binding("fixture-provider", "fixture-model")
    opened, _delay, event = breaker.record_failure(
        "task-a",
        key,
        retryable=True,
        now=now[0],
    )
    assert opened is True
    assert event.fatal is False

    now[0] = 110.0
    assert breaker.claim_launch("task-b", key) == (False, "fatal")
    assert breaker.is_fatal(key) is True
    snapshot = breaker.snapshot(now=now[0])[key]
    assert snapshot["status"] == "fatal"
    assert snapshot["outage_remaining_seconds"] == 0.0


def test_terminal_provider_failure_with_retryable_details_resumes_same_run(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    try:
        task = TaskSpec(
            task_id="task-provider-resume",
            objective="Resume the same Run after a transient provider outage.",
        )
        store.create_run("run-provider-resume", task)
        store.append_event(
            "run-provider-resume",
            RunEventType.RUN_FINISHED,
            {
                "status": "failed",
                "reason": "provider_failed",
                "provider_failure": {
                    "retryable": True,
                    "status_code": 503,
                    "failure_kind": "server",
                    "provider_identity": "deepseek_official",
                    "model_identity": "deepseek-flash",
                },
            },
            idempotency_key="provider-failed-terminal",
        )
        prepared = prepare_headless_resume(
            store,
            task,
            run_id="run-provider-resume",
        )
        resumed_task, _ = complete_headless_resume(
            store,
            run_id="run-provider-resume",
            task=task,
            prepared=prepared,
            materialized_task=task,
            requested_budget_manifest=None,
            configured_max_steps=10,
        )
        row = store.run_row("run-provider-resume")
        assert resumed_task.task_id == task.task_id
        assert row["status"] == RunStatus.RUNNING
        resumed = [
            event
            for event in store.events("run-provider-resume")
            if event.event_type is RunEventType.RUN_RESUMED
        ]
        assert len(resumed) == 1
        assert resumed[0].payload["previous_terminal_reason"] == "provider_failed"
    finally:
        store.close()
