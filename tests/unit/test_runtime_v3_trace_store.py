from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
]

from agent.runtime import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    ModelProviderAdapter,
    ModelExchangeTraceStore,
    ProviderNativeModelCall,
    RuntimeV3SQLiteStore,
    TraceExchangeErrorState,
    TraceStoreError,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentAction,
    ModelVisibleContext,
    RunStatus,
    RunEventType,
    TaskSpec,
    TerminationReason,
    TraceCaptureStatus,
    TraceExchangeStatus,
    TraceInvocationContext,
    VerificationResult,
)
from agent.kernel.errors import TraceCaptureError  # noqa: E402


def _database(tmp_path: Path) -> tuple[Path, str]:
    database = tmp_path / "runtime-v3.sqlite3"
    run_id = "run-trace"
    store = RuntimeV3SQLiteStore(database)
    store.create_run(
        run_id,
        TaskSpec(
            task_id="task-trace",
            objective="Capture a model exchange.",
            task_type="general",
            agent_instance_id="root-agent",
        ),
    )
    store.append_event(
        run_id,
        RunEventType.RUN_STARTED,
        {"status": "running"},
        idempotency_key="start",
    )
    store.close()
    return database, run_id


def _context(run_id: str, *, attempt: int = 1) -> TraceInvocationContext:
    return TraceInvocationContext(
        trace_id=f"run:{run_id}",
        run_id=run_id,
        project_id="project-trace",
        work_session_id="session-trace",
        agent_instance_id="root-agent",
        step=4,
        attempt=attempt,
        role="main_agent",
    )


def _request() -> tuple[list[dict[str, object]], dict[str, object]]:
    messages: list[dict[str, object]] = [
        {"role": "system", "content": "Stable security-agent prefix."},
        {"role": "user", "content": "Inspect the authorized target."},
    ]
    options: dict[str, object] = {
        "temperature": 0.1,
        "max_tokens": 512,
        "tool_choice": "auto",
        "tools": [
            {
                "type": "function",
                "function": {"name": "fixture_read", "parameters": {}},
            }
        ],
    }
    return messages, options


def test_trace_store_reconstructs_request_response_and_reuses_segments(
    tmp_path: Path,
) -> None:
    database, run_id = _database(tmp_path)
    artifacts = ArtifactStore(tmp_path / "trace-artifacts")
    store = ModelExchangeTraceStore(database, artifacts=artifacts)
    messages, options = _request()

    first = store.start_exchange(
        _context(run_id),
        messages=messages,
        request_options=options,
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    second = store.start_exchange(
        _context(run_id, attempt=2),
        messages=messages,
        request_options=options,
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )

    assert first.status is TraceExchangeStatus.PENDING
    assert first.capture_status is TraceCaptureStatus.COMPLETE
    assert len(first.segments) == 4
    assert first.request_sha256 == second.request_sha256
    assert [segment.artifact.artifact_id for segment in first.segments] == [
        segment.artifact.artifact_id for segment in second.segments
    ]
    response = {
        "content": "",
        "tool_calls": [
            {
                "id": "call-1",
                "type": "function",
                "function": {"name": "fixture_read", "arguments": "{}"},
            }
        ],
        "usage": {
            "prompt_tokens": 100,
            "prompt_cache_hit_tokens": 90,
            "completion_tokens": 12,
        },
    }
    completed = store.complete_exchange(
        first.exchange_id,
        response=response,
        usage={
            "prompt_tokens": 100,
            "cached_prompt_tokens": 90,
            "completion_tokens": 12,
            "estimated_cost_usd": 0.001,
        },
        provider_request_id="request-1",
    )

    assert completed.status is TraceExchangeStatus.COMPLETED
    assert completed.provider_request_id == "request-1"
    assert completed.prompt_tokens == 100
    assert completed.cached_prompt_tokens == 90
    assert completed.completion_tokens == 12
    assert completed.estimated_cost_usd == 0.001

    request_view = store.load_request(first.exchange_id)
    assert list(request_view.messages) == messages
    assert request_view.request_options["temperature"] == 0.1
    assert request_view.request_options["max_tokens"] == 512
    assert request_view.request_options["tools"] == options["tools"]
    assert request_view.complete is True

    response_view = store.load_response(first.exchange_id)
    assert response_view.payload == response
    assert response_view.complete is True
    assert response_view.missing_segment is False

    listed = store.list_exchanges(
        run_id=run_id,
        status=TraceExchangeStatus.COMPLETED,
    )
    assert [item.exchange_id for item in listed] == [first.exchange_id]
    store.close()

    before = hashlib.sha256(database.read_bytes()).hexdigest()
    reader = ModelExchangeTraceStore(
        database,
        artifacts=artifacts,
        read_only=True,
    )
    assert reader.schema_available is True
    assert reader.get_exchange(first.exchange_id) == completed
    assert reader.load_request(first.exchange_id) == request_view
    assert reader.load_response(first.exchange_id) == response_view
    reader.close()
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before


def test_trace_store_marks_omissions_failures_and_artifact_write_fail_closed(
    tmp_path: Path,
    monkeypatch,
) -> None:
    database, run_id = _database(tmp_path)
    artifacts = ArtifactStore(tmp_path / "trace-artifacts")
    store = ModelExchangeTraceStore(
        database,
        artifacts=artifacts,
        max_segment_bytes=64,
    )
    messages, options = _request()
    messages[1]["content"] = "sensitive-input-" * 20

    incomplete = store.start_exchange(
        _context(run_id, attempt=1),
        messages=messages,
        request_options={"max_tokens": 16},
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    request_view = store.load_request(incomplete.exchange_id)

    assert incomplete.capture_status is TraceCaptureStatus.INCOMPLETE
    assert request_view.complete is False
    assert request_view.truncated is True
    assert request_view.missing_positions
    assert "sensitive-input" not in (tmp_path / "trace-artifacts").joinpath(
        incomplete.segments[1].artifact.sha256
    ).read_text(encoding="utf-8", errors="ignore")

    failed = store.fail_exchange(
        incomplete.exchange_id,
        error_code="transport_error",
        error_summary="password=do-not-leak network failed",
        retryable=True,
    )
    assert failed.status is TraceExchangeStatus.FAILED
    assert "do-not-leak" not in failed.error_summary
    with pytest.raises(TraceExchangeErrorState):
        store.complete_exchange(
            incomplete.exchange_id,
            response={"content": "late"},
        )

    before = len(store.list_exchanges(run_id=run_id))

    def fail_write(*_args, **_kwargs):
        raise OSError("artifact disk unavailable")

    monkeypatch.setattr(artifacts, "write", fail_write)
    with pytest.raises(
        TraceStoreError,
        match="trace segment persistence failed: OSError",
    ):
        store.start_exchange(
            _context(run_id, attempt=3),
            messages=[{"role": "user", "content": "new request"}],
            request_options={"max_tokens": 8},
            provider_identity="fixture-provider",
            model_identity="fixture-model",
        )
    assert len(store.list_exchanges(run_id=run_id)) == before
    store.close()


def test_trace_store_read_only_legacy_database_has_no_synthetic_schema(
    tmp_path: Path,
) -> None:
    database, _run_id = _database(tmp_path)
    artifacts = ArtifactStore(tmp_path / "trace-artifacts")

    reader = ModelExchangeTraceStore(
        database,
        artifacts=artifacts,
        read_only=True,
    )

    assert reader.schema_available is False
    assert reader.list_exchanges() == ()
    with pytest.raises(KeyError):
        reader.load_request("missing")
    reader.close()

    missing = tmp_path / "missing.sqlite3"
    with pytest.raises(FileNotFoundError):
        ModelExchangeTraceStore(
            missing,
            artifacts=artifacts,
            read_only=True,
        )
    assert not missing.exists()


def test_standalone_campaign_trace_store_needs_no_run_foreign_key(
    tmp_path: Path,
) -> None:
    store = ModelExchangeTraceStore(
        tmp_path / "campaign.trace.sqlite3",
        artifacts=ArtifactStore(tmp_path / "trace-artifacts"),
        reference_runs=False,
    )
    exchange = store.start_exchange(
        TraceInvocationContext(
            trace_id="campaign:fixture",
            run_id="campaign:fixture",
            work_session_id="fixture-campaign",
            agent_instance_id="campaign-director",
            operation_id="campaign.director.decide",
            role="campaign_director",
            metadata={
                "campaign_id": "fixture",
                "target_generation": 3,
            },
        ),
        messages=({"role": "system", "content": "bounded director"},),
        request_options={"response_format": {"type": "json_object"}},
        provider_identity="fixture-provider",
        model_identity="fixture-model",
        metadata={"campaign_id": "fixture"},
    )
    store.complete_exchange(
        exchange.exchange_id,
        response={"message": {"content": '{"order":[]}' }},
        usage={"prompt_tokens": 10, "completion_tokens": 2},
    )

    assert [item.exchange_id for item in store.list_exchanges(
        run_id="campaign:fixture",
        role="campaign_director",
    )] == [exchange.exchange_id]
    assert metadata_for(store, exchange.exchange_id)["campaign_id"] == "fixture"
    store.close()


def metadata_for(store: ModelExchangeTraceStore, exchange_id: str) -> dict:
    exchange = store.get_exchange(exchange_id)
    assert exchange is not None
    return exchange.metadata


def test_provider_native_capture_records_exact_request_response_and_usage(
    tmp_path: Path,
) -> None:
    database, run_id = _database(tmp_path)
    trace_artifacts = ArtifactStore(tmp_path / "trace-artifacts")
    trace_store = ModelExchangeTraceStore(
        database,
        artifacts=trace_artifacts,
    )
    finish_call = {
        "id": "call-finish",
        "type": "function",
        "function": {
            "name": "finish",
            "arguments": json.dumps({"message": "done"}),
        },
    }

    class FakeProvider:
        def __init__(self) -> None:
            self.calls: list[tuple[list[dict[str, object]], dict[str, object]]] = []

        def chat(self, messages, **kwargs):
            self.calls.append((list(messages), dict(kwargs)))
            return SimpleNamespace(
                id="provider-request-1",
                message={
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [finish_call],
                },
                tool_calls=(finish_call,),
                usage={
                    "prompt_tokens": 120,
                    "prompt_cache_hit_tokens": 100,
                    "completion_tokens": 8,
                },
                raw={
                    "id": "provider-request-1",
                    "object": "chat.completion",
                    "model": "fixture-model",
                    "usage": {
                        "prompt_tokens": 120,
                        "prompt_cache_hit_tokens": 100,
                        "completion_tokens": 8,
                    },
                },
            )

    provider = FakeProvider()
    adapter = ModelProviderAdapter(
        call=ProviderNativeModelCall(
            provider,
            provider_identity="fixture-provider",
            model_identity="fixture-model",
            cost_estimator=lambda *_args: 0.001,
            trace_recorder=trace_store,
        ),
        max_attempts=1,
    )
    context = ModelVisibleContext(
        run_id=run_id,
        step=3,
        objective="Finish the offline trace fixture.",
        allowed_actions=(ActionKind.FINISH,),
    )
    action = adapter.decide_traced(
        context,
        (),
        trace_context=_context(run_id).model_copy(
            update={
                "metadata": {
                    "lease_id": "lease-fixture",
                    "target_generation": 2,
                }
            }
        ),
    )

    assert action == AgentAction(kind=ActionKind.FINISH, finish_reason="done")
    exchanges = trace_store.list_exchanges(run_id=run_id, role="main_agent")
    assert len(exchanges) == 1
    exchange = exchanges[0]
    assert exchange.status is TraceExchangeStatus.COMPLETED
    assert exchange.provider_request_id == "provider-request-1"
    assert exchange.prompt_tokens == 120
    assert exchange.cached_prompt_tokens == 100
    assert exchange.completion_tokens == 8
    assert exchange.estimated_cost_usd == 0.001
    assert exchange.metadata["lease_id"] == "lease-fixture"
    assert exchange.metadata["target_generation"] == 2
    request_view = trace_store.load_request(exchange.exchange_id)
    assert request_view.messages == tuple(provider.calls[0][0])
    assert request_view.request_options == {
        **provider.calls[0][1],
    }
    assert request_view.complete is True
    response_view = trace_store.load_response(exchange.exchange_id)
    assert response_view.complete is True
    assert response_view.payload["request_id"] == "provider-request-1"
    assert response_view.payload["message"]["content"] == ""
    assert response_view.payload["usage"]["prompt_tokens"] == 120


def test_model_exchange_capture_fails_closed_before_and_after_provider_call(
    tmp_path: Path,
    monkeypatch,
) -> None:
    database, run_id = _database(tmp_path)
    trace_store = ModelExchangeTraceStore(
        database,
        artifacts=ArtifactStore(tmp_path / "trace-artifacts"),
    )
    finish_call = {
        "id": "call-finish",
        "type": "function",
        "function": {
            "name": "finish",
            "arguments": json.dumps({"message": "done"}),
        },
    }

    class FakeProvider:
        def __init__(self) -> None:
            self.calls = 0

        def chat(self, messages, **kwargs):
            del messages, kwargs
            self.calls += 1
            return SimpleNamespace(
                message={
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [finish_call],
                },
                tool_calls=(finish_call,),
                usage={"prompt_tokens": 10, "completion_tokens": 2},
            )

    provider = FakeProvider()
    adapter = ModelProviderAdapter(
        call=ProviderNativeModelCall(
            provider,
            provider_identity="fixture-provider",
            model_identity="fixture-model",
            trace_recorder=trace_store,
        ),
        max_attempts=1,
    )
    context = ModelVisibleContext(
        run_id=run_id,
        step=8,
        objective="Fail trace capture closed.",
        allowed_actions=(ActionKind.FINISH,),
    )

    with monkeypatch.context() as patch:
        patch.setattr(
            trace_store,
            "start_exchange",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(
                TraceStoreError("disk unavailable")
            ),
        )
        with pytest.raises(TraceCaptureError):
            adapter.decide_traced(
                context,
                (),
                trace_context=_context(run_id, attempt=8),
            )
    assert provider.calls == 0

    with monkeypatch.context() as patch:
        patch.setattr(
            trace_store,
            "complete_exchange",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(
                TraceStoreError("response store unavailable")
            ),
        )
        with pytest.raises(TraceCaptureError):
            adapter.decide_traced(
                context,
                (),
                trace_context=_context(run_id, attempt=9),
            )
    assert provider.calls == 1
    assert len(trace_store.list_exchanges(run_id=run_id)) == 1


class _NoTools:
    def execute(self, *_args, **_kwargs):
        raise AssertionError("tool execution is not expected")


class _AcceptedVerifier:
    def verify(self, task, action, observations):
        del task, action, observations
        return VerificationResult(status="accepted")


def _finish_provider(*, fail: bool = False):
    finish_call = {
        "id": "call-finish",
        "type": "function",
        "function": {
            "name": "finish",
            "arguments": json.dumps({"message": "done"}),
        },
    }

    class Provider:
        def __init__(self) -> None:
            self.calls = 0

        def chat(self, messages, **kwargs):
            del messages, kwargs
            self.calls += 1
            if fail:
                raise RuntimeError("provider unavailable")
            return SimpleNamespace(
                id="kernel-request-1",
                message={
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [finish_call],
                },
                tool_calls=(finish_call,),
                usage={"prompt_tokens": 20, "completion_tokens": 3},
            )

    return Provider()


def test_kernel_context_records_provider_native_exchange_for_root_and_child_ids(
    tmp_path: Path,
) -> None:
    database = tmp_path / "runtime-v3.sqlite3"
    run_id = "run-kernel-trace"
    task = TaskSpec(
        task_id="task-kernel-trace",
        objective="Capture the root Kernel model exchange.",
        task_type="general",
        agent_instance_id="root-kernel-agent",
        metadata={
            "project_id": "project-kernel-trace",
            "work_session_id": "session-kernel-trace",
        },
    )
    event_store = RuntimeV3SQLiteStore(database)
    event_store.create_run(run_id, task)
    trace_store = ModelExchangeTraceStore(
        database,
        artifacts=ArtifactStore(tmp_path / "trace-artifacts"),
    )
    provider = _finish_provider()
    model = ModelProviderAdapter(
        call=ProviderNativeModelCall(
            provider,
            provider_identity="fixture-provider",
            model_identity="fixture-model",
            trace_recorder=trace_store,
        ),
        max_attempts=1,
    )
    result = AgentKernel(
        model=model,
        tools=_NoTools(),
        capabilities=(),
        verifier=_AcceptedVerifier(),
        event_store=event_store,
        max_steps=2,
    ).run(task, run_id=run_id)

    assert result.status is RunStatus.SUCCEEDED
    exchanges = trace_store.list_exchanges(run_id=run_id)
    assert len(exchanges) == 1
    exchange = exchanges[0]
    assert exchange.trace_id == f"run:{run_id}"
    assert exchange.project_id == "project-kernel-trace"
    assert exchange.work_session_id == "session-kernel-trace"
    assert exchange.agent_instance_id == "root-kernel-agent"
    assert exchange.role == "main_agent"
    assert exchange.step == 0
    assert exchange.status is TraceExchangeStatus.COMPLETED
    assert trace_store.load_request(exchange.exchange_id).complete is True
    assert trace_store.load_response(exchange.exchange_id).complete is True
    event_store.close()


def test_kernel_trace_capture_failure_refuses_paid_provider_call(
    tmp_path: Path,
    monkeypatch,
) -> None:
    database = tmp_path / "runtime-v3.sqlite3"
    run_id = "run-kernel-trace-failed"
    task = TaskSpec(
        task_id="task-kernel-trace-failed",
        objective="Do not call the provider without durable trace capture.",
        task_type="general",
    )
    event_store = RuntimeV3SQLiteStore(database)
    event_store.create_run(run_id, task)
    trace_store = ModelExchangeTraceStore(
        database,
        artifacts=ArtifactStore(tmp_path / "trace-artifacts"),
    )
    monkeypatch.setattr(
        trace_store,
        "start_exchange",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            TraceStoreError("trace disk unavailable")
        ),
    )
    provider = _finish_provider()
    model = ModelProviderAdapter(
        call=ProviderNativeModelCall(
            provider,
            provider_identity="fixture-provider",
            model_identity="fixture-model",
            trace_recorder=trace_store,
        ),
        max_attempts=1,
    )

    result = AgentKernel(
        model=model,
        tools=_NoTools(),
        capabilities=(),
        verifier=_AcceptedVerifier(),
        event_store=event_store,
        max_steps=2,
    ).run(task, run_id=run_id)

    assert result.status is RunStatus.FAILED
    assert result.reason is TerminationReason.PLATFORM_FAILED
    assert provider.calls == 0
    assert result.observations[0].kind == "trace_capture_error"
    assert (
        result.observations[0].error_code
        is ActionErrorCode.TRACE_CAPTURE_FAILED
    )
    event_store.close()
