from __future__ import annotations

import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from langgraph.checkpoint.memory import MemorySaver


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.execution_kernel import (  # noqa: E402
    ProviderReportWriter,
    compile_execution_kernel,
    default_csrf_state_change_arguments,
)
from netsec_agent_framework.memory import (  # noqa: E402
    MEMORY_FACT_LIMIT,
    merge_memory_facts,
    normalize_memory_fact,
)
from netsec_agent_framework.mission import (  # noqa: E402
    WORK_ORDER_LIMIT,
    merge_work_orders,
    normalize_mission_scope,
)
from netsec_agent_framework.tool_gateway import (  # noqa: E402
    CancellableToolGateway,
    ExecutionCancelledError,
    ExecutionCancellation,
    ToolGatewayResult,
    ToolRuntimeCallableGateway,
    normalize_tool_runtime_result,
)
from netsec_agent_framework import (  # noqa: E402
    ExecutionCoreAlreadyActiveError,
    LangGraphExecutionCore,
    LangGraphExecutionCoreRegistry,
)


class FakeGateway:
    def __init__(
        self,
        *,
        result: ToolGatewayResult | None = None,
        cancel_during_call: ExecutionCancellation | None = None,
    ) -> None:
        self.result = result or ToolGatewayResult(
            tool_id="http_state_change_workflow",
            status="success",
            payload={
                "change": {"status": 200, "body": "Password Changed"},
                "rollback": {"status": 200, "body": "Password Changed"},
                "readback": {"status": 200, "body": "password_new"},
            },
            artifact_refs={
                "change": "artifacts/change.stdout",
                "rollback": "artifacts/rollback.stdout",
                "readback": "artifacts/readback.stdout",
            },
            evidence_refs=("evidence:csrf-state-change",),
            request_arguments={
                "change": {"assert_contains": ["Password Changed"]},
                "rollback": {"assert_contains": ["Password Changed"]},
                "readback": {"assert_contains": ["password_new"]},
            },
            envelope={"envelope_id": "toolenv_fake"},
            evidence_records=(
                {
                    "evidence_id": "evidence:csrf-state-change",
                    "artifact_uri": "artifacts/workflow.stdout.json",
                },
            ),
        )
        self.cancel_during_call = cancel_during_call
        self.calls: list[dict[str, Any]] = []

    def execute(self, tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
        self.calls.append({"tool_id": tool_id, "arguments": arguments})
        if self.cancel_during_call is not None:
            self.cancel_during_call.cancel("cancelled_during_tool")
        return self.result


class FakeReportWriter:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def write_report(self, finding: dict[str, Any]) -> str:
        self.calls.append({"finding": finding})
        return (
            "CSRF confirmed: the tokenless password change was accepted, read back, "
            "and rolled back in the same tool workflow."
        )


class FakeChatProvider:
    def __init__(
        self,
        *,
        content: str = "Confirmed CSRF finding with rollback evidence.",
        cancellation: ExecutionCancellation | None = None,
    ) -> None:
        self.content = content
        self.cancellation = cancellation
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> Any:
        self.calls.append(
            {
                "messages": messages,
                "tools": tools,
                "temperature": temperature,
                "tool_choice": tool_choice,
            }
        )
        if self.cancellation is not None:
            self.cancellation.cancel("cancelled_during_model")
        return SimpleNamespace(
            message={"role": "assistant", "content": self.content},
            usage={"prompt_tokens": 100, "completion_tokens": 20},
        )


def test_execution_kernel_confirms_csrf_with_workflow_evidence() -> None:
    gateway = FakeGateway()
    writer = FakeReportWriter()
    checkpointer = MemorySaver()
    graph = compile_execution_kernel(
        gateway=CancellableToolGateway(
            gateway=gateway,
            cancellation=ExecutionCancellation(),
        ),
        report_writer=writer,
        cancellation=ExecutionCancellation(),
        checkpointer=checkpointer,
    )
    config = {"configurable": {"thread_id": "csrf-kernel-spike"}}

    result = graph.invoke(
        {
            "target": "http://127.0.0.1:9100",
            "state_change_assertions": {
                "change": ("Password Changed",),
                "rollback": ("Password Changed",),
                "readback": ("password_new",),
            },
        },
        config=config,
    )

    assert result["finding"]["status"] == "confirmed"
    assert result["finding"]["class"] == "csrf"
    assert result["finding"]["evidence_refs"] == ["evidence:csrf-state-change"]
    assert result["finding"]["envelope_id"] == "toolenv_fake"
    assert result["finding"]["evidence_records"] == [
        {
            "evidence_id": "evidence:csrf-state-change",
            "artifact_uri": "artifacts/workflow.stdout.json",
        }
    ]
    assert set(result["finding"]["artifact_refs"]) == {"change", "rollback", "readback"}
    assert result["tool_calls"] == 1
    assert result["model_calls"] == 1
    assert result["writes"] == ["tool:http_state_change_workflow", "model:report"]
    assert "rolled back" in result["report"]
    assert len(gateway.calls) == 1
    assert gateway.calls[0]["tool_id"] == "http_state_change_workflow"
    assert set(gateway.calls[0]["arguments"]) == {
        "reason",
        "change",
        "rollback",
        "readback",
    }
    assert len(writer.calls) == 1
    assert checkpointer.get(config) is not None


def test_memory_facts_are_bounded_and_replaceable_by_id() -> None:
    facts = [
        {"fact_id": f"fact-{index}", "fact": f"durable fact {index}"}
        for index in range(MEMORY_FACT_LIMIT + 10)
    ]
    updated = {
        "fact_id": "fact-0",
        "fact": "updated durable fact",
        "source_refs": ["evidence:csrf-state-change", "evidence:csrf-state-change"],
    }

    merged = merge_memory_facts(facts, [updated])
    replaced = merge_memory_facts(
        [{"fact_id": "fact-0", "fact": "old fact"}],
        [updated],
    )

    assert len(merged) == MEMORY_FACT_LIMIT
    assert replaced == [
        {
            "fact_id": "fact-0",
            "fact": "updated durable fact",
            "source_refs": ["evidence:csrf-state-change"],
            "scope": "mission",
            "updated_at": "",
        }
    ]
    assert normalize_memory_fact({"fact_id": "", "fact": "missing id"}) is None
    assert normalize_memory_fact("not-a-mapping") is None


def test_execution_kernel_carries_durable_memory_facts_to_the_report() -> None:
    gateway = FakeGateway()
    writer = FakeReportWriter()
    graph = compile_execution_kernel(
        gateway=CancellableToolGateway(
            gateway=gateway,
            cancellation=ExecutionCancellation(),
        ),
        report_writer=writer,
        cancellation=ExecutionCancellation(),
    )
    memory_fact = {
        "fact_id": "csrf-rollback-policy",
        "fact": "State-changing CSRF validation must restore the prior value in the same workflow.",
        "source_refs": ["evidence:csrf-state-change"],
    }

    result = graph.invoke(
        {
            "target": "http://127.0.0.1:9100",
            "memory_facts": [memory_fact],
        }
    )

    assert result["finding"]["memory_facts"] == [normalize_memory_fact(memory_fact)]
    assert writer.calls[0]["finding"]["memory_facts"] == [normalize_memory_fact(memory_fact)]


def test_provider_report_writer_compacts_memory_facts() -> None:
    provider = FakeChatProvider()
    writer = ProviderReportWriter(provider)
    memory_fact = {
        "fact_id": "csrf-rollback-policy",
        "fact": "Rollback is mandatory in the same workflow.",
        "source_refs": ["evidence:csrf-state-change"],
    }

    writer.write_report(
        {
            "status": "confirmed",
            "memory_facts": [memory_fact],
        }
    )

    payload = json.loads(provider.calls[0]["messages"][1]["content"])["confirmed_finding"]
    assert "memory_facts" not in payload
    assert payload["memory_fact_summaries"] == [
        {
            "fact_id": "csrf-rollback-policy",
            "fact": "Rollback is mandatory in the same workflow.",
            "source_refs": ["evidence:csrf-state-change"],
        }
    ]


def test_mission_scope_and_work_orders_are_bounded_typed_state() -> None:
    scope = normalize_mission_scope(
        {
            "scope_snapshot_id": "scope-kernel",
            "mission_id": "mission-kernel",
            "allowed_roots": ["http://127.0.0.1:9100"],
            "denied_patterns": ["/admin"],
            "risk_mode": "open_mode",
            "proof_channels": ["http://proof.test/upload"],
            "objectives": "Validate authorized CSRF behavior.",
        }
    )
    work_orders = merge_work_orders(
        {
            "work_order_id": f"order-{index}",
            "target": "http://127.0.0.1:9100",
            "tool_id": "http_state_change_workflow",
            "hypothesis": "Tokenless state change is accepted.",
            "evidence_level": "l3_safe_validation",
            "required_evidence": ["change", "rollback", "readback"],
            "status": "ready",
        }
        for index in range(WORK_ORDER_LIMIT + 10)
    )

    assert scope["schema_version"] == "netsec.kernel_mission_scope/1"
    assert scope["allowed_roots"] == ["http://127.0.0.1:9100"]
    assert len(work_orders) == WORK_ORDER_LIMIT
    assert work_orders[0]["evidence_level"] == "l3_safe_validation"


def test_execution_kernel_blocks_target_outside_mission_scope() -> None:
    gateway = FakeGateway()
    writer = FakeReportWriter()
    graph = compile_execution_kernel(
        gateway=gateway,
        report_writer=writer,
        cancellation=ExecutionCancellation(),
    )

    result = graph.invoke(
        {
            "target": "http://192.0.2.10:9100",
            "mission_scope": {
                "scope_snapshot_id": "scope-kernel",
                "allowed_roots": ["http://127.0.0.1:9100"],
            },
        }
    )

    assert result["finding"]["status"] == "blocked"
    assert result["finding"]["blocker"] == "target_outside_mission_scope"
    assert result["writes"] == ["scope:target_blocked"]
    assert gateway.calls == []
    assert writer.calls == []


def test_execution_kernel_carries_mission_scope_and_work_order_lifecycle() -> None:
    gateway = FakeGateway()
    writer = FakeReportWriter()
    graph = compile_execution_kernel(
        gateway=gateway,
        report_writer=writer,
        cancellation=ExecutionCancellation(),
    )
    mission_scope = {
        "scope_snapshot_id": "scope-kernel",
        "mission_id": "mission-kernel",
        "allowed_roots": ["http://127.0.0.1:9100"],
        "risk_mode": "open_mode",
        "objectives": "Validate authorized CSRF behavior.",
    }
    work_order = {
        "work_order_id": "csrf-state-change",
        "target": "http://127.0.0.1:9100",
        "tool_id": "http_state_change_workflow",
        "hypothesis": "Tokenless state change is accepted.",
        "evidence_level": "l3_safe_validation",
        "required_evidence": ["change", "rollback", "readback"],
        "evidence_refs": ["evidence:csrf-state-change"],
        "status": "ready",
    }

    result = graph.invoke(
        {
            "target": "http://127.0.0.1:9100",
            "mission_scope": mission_scope,
            "work_orders": [work_order],
        }
    )

    assert result["mission_scope"] == normalize_mission_scope(mission_scope)
    assert result["work_orders"][0]["status"] == "closed"
    assert result["finding"]["work_orders"][0]["status"] == "closed"
    assert writer.calls[0]["finding"]["mission_scope"] == normalize_mission_scope(mission_scope)

    provider = FakeChatProvider()
    ProviderReportWriter(provider).write_report(result["finding"])
    payload = json.loads(provider.calls[0]["messages"][1]["content"])["confirmed_finding"]
    assert payload["mission_scope"]["scope_snapshot_id"] == "scope-kernel"
    assert payload["work_order_summaries"][0]["work_order_id"] == "csrf-state-change"
    assert "work_orders" not in payload


def test_execution_core_has_one_active_runner_and_explicit_cancellation() -> None:
    class BlockingGraph:
        def __init__(self) -> None:
            self.started = threading.Event()
            self.release = threading.Event()

        def invoke(self, state: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
            self.started.set()
            self.release.wait(timeout=5)
            return {"ok": True, "thread_id": config["configurable"]["thread_id"]}

    graph = BlockingGraph()
    core = LangGraphExecutionCore(graph, run_id="run-core-1")
    results: list[dict[str, Any]] = []
    worker = threading.Thread(
        target=lambda: results.append(
            core.run({"target": "http://127.0.0.1:9100"}, thread_id="thread-1")
        )
    )
    worker.start()
    assert graph.started.wait(timeout=5)
    assert core.active is True
    with pytest.raises(ExecutionCoreAlreadyActiveError):
        core.run({"target": "http://127.0.0.1:9100"}, thread_id="thread-2")
    core.cancel("operator_cancelled")
    graph.release.set()
    worker.join(timeout=5)

    assert results == [
        {"ok": True, "thread_id": "thread-1"}
    ]
    assert core.active is False
    assert core.status() == {
        "run_id": "run-core-1",
        "active": False,
        "cancelled": True,
        "cancellation_reason": "operator_cancelled",
        "invocation_count": 1,
        "last_thread_id": "thread-1",
        "last_error_type": "",
    }


def test_execution_core_rejects_cancelled_execution_before_graph_entry() -> None:
    class UnreachedGraph:
        def invoke(self, *_args: object, **_kwargs: object) -> dict[str, Any]:
            raise AssertionError("cancelled core must not enter the graph")

    core = LangGraphExecutionCore(UnreachedGraph(), run_id="run-core-cancelled")
    core.cancel("operator_cancelled_before_core")

    with pytest.raises(ExecutionCancelledError):
        core.run({"target": "http://127.0.0.1:9100"}, thread_id="thread-cancelled")
    assert core.status()["invocation_count"] == 0


def test_execution_core_exposes_langgraph_checkpoint() -> None:
    gateway = FakeGateway()
    writer = FakeReportWriter()
    graph = compile_execution_kernel(
        gateway=gateway,
        report_writer=writer,
        cancellation=ExecutionCancellation(),
        checkpointer=MemorySaver(),
    )
    core = LangGraphExecutionCore(graph, run_id="run-core-checkpoint")

    result = core.run({"target": "http://127.0.0.1:9100"}, thread_id="thread-checkpoint")

    assert result["finding"]["status"] == "confirmed"
    assert core.checkpoint(thread_id="thread-checkpoint") is not None


def test_execution_core_exposes_durable_checkpoint_id() -> None:
    class Checkpointer:
        def get(self, config: dict[str, Any]) -> dict[str, Any]:
            assert config["configurable"]["thread_id"] == "thread-checkpoint-id"
            return {"id": "checkpoint-owning-core"}

    class Graph:
        checkpointer = Checkpointer()

        def invoke(self, *_args: object, **_kwargs: object) -> dict[str, Any]:
            return {}

    core = LangGraphExecutionCore(Graph(), run_id="run-core-checkpoint-id")
    core.run({}, thread_id="thread-checkpoint-id")

    assert core.checkpoint_id() == "checkpoint-owning-core"


def test_execution_core_owns_streaming_graph_runs() -> None:
    class StreamingGraph:
        def stream(
            self,
            state: dict[str, Any],
            *,
            config: dict[str, Any],
            stream_mode: str,
        ):
            assert stream_mode == "updates"
            assert config["configurable"]["thread_id"] == "thread-stream"
            yield {"node_a": {"ok": True}}
            yield {"node_b": {"ok": True}}

    core = LangGraphExecutionCore(StreamingGraph(), run_id="run-core-stream")
    events = core.stream(
        {"target": "http://127.0.0.1:9100"},
        config={"configurable": {"thread_id": "thread-stream"}},
    )
    assert next(events) == {"node_a": {"ok": True}}
    assert core.active is True
    with pytest.raises(ExecutionCoreAlreadyActiveError):
        next(
            core.stream(
                {"target": "http://127.0.0.1:9100"},
                config={"configurable": {"thread_id": "thread-stream-2"}},
            )
        )
    assert next(events) == {"node_b": {"ok": True}}
    with pytest.raises(StopIteration):
        next(events)
    assert core.active is False
    assert core.status()["invocation_count"] == 1

    with pytest.raises(ValueError):
        next(core.stream({"target": "http://127.0.0.1:9100"}))
    assert core.status()["invocation_count"] == 1


def test_execution_core_registry_owns_one_run_across_requests() -> None:
    class Graph:
        def __init__(self, name: str) -> None:
            self.name = name

        def stream(
            self,
            state: dict[str, Any],
            *,
            config: dict[str, Any],
            stream_mode: str,
        ):
            yield {"node": self.name}

    registry = LangGraphExecutionCoreRegistry()
    first = registry.bind(Graph("first"), run_id="run-registry")
    events = first.stream(
        {"target": "http://127.0.0.1:9100"},
        config={"configurable": {"thread_id": "thread-registry"}},
    )
    assert next(events) == {"node": "first"}

    with pytest.raises(ExecutionCoreAlreadyActiveError):
        registry.bind(Graph("second"), run_id="run-registry")

    assert next(events, None) is None
    second = registry.bind(Graph("second"), run_id="run-registry")
    assert list(
        second.stream(
            {"target": "http://127.0.0.1:9100"},
            config={"configurable": {"thread_id": "thread-registry"}},
        )
    ) == [{"node": "second"}]
    assert registry.status("run-registry")["invocation_count"] == 2


def test_execution_core_stream_stops_between_nodes_after_cancel() -> None:
    class StreamingGraph:
        def stream(
            self,
            state: dict[str, Any],
            *,
            config: dict[str, Any],
            stream_mode: str,
        ):
            yield {"node_a": {"ok": True}}
            yield {"node_b": {"ok": True}}

    core = LangGraphExecutionCore(StreamingGraph(), run_id="run-core-cancel-stream")
    events = core.stream(
        {"target": "http://127.0.0.1:9100"},
        config={"configurable": {"thread_id": "thread-cancel-stream"}},
    )
    assert next(events) == {"node_a": {"ok": True}}
    core.cancel("operator_cancelled_between_nodes")

    with pytest.raises(ExecutionCancelledError):
        next(events)

    assert core.active is False
    assert core.status()["last_error_type"] == "ExecutionCancelledError"


def test_cancelled_execution_core_requires_explicit_resume_binding() -> None:
    class Graph:
        def stream(self, *_args: object, **_kwargs: object):
            return iter(())

    registry = LangGraphExecutionCoreRegistry()
    core = registry.bind(Graph(), run_id="run-cancel-bind")
    core.cancel("operator_cancelled")

    with pytest.raises(ExecutionCancelledError):
        registry.bind(Graph(), run_id="run-cancel-bind")

    resumed = registry.bind(Graph(), run_id="run-cancel-bind", resume=True)
    assert resumed.status()["cancelled"] is False


def test_execution_kernel_requires_artifacts_and_evidence_refs() -> None:
    gateway = FakeGateway(
        result=ToolGatewayResult(
            tool_id="http_state_change_workflow",
            status="success",
            payload={
                "change": {"status": 200, "body": "Password Changed"},
                "rollback": {"status": 200, "body": "Password Changed"},
                "readback": {"status": 200, "body": "password_new"},
            },
            artifact_refs={"change": "artifacts/change.stdout"},
            request_arguments={
                "change": {"assert_contains": ["Password Changed"]},
                "rollback": {"assert_contains": ["Password Changed"]},
                "readback": {"assert_contains": ["password_new"]},
            },
        )
    )
    writer = FakeReportWriter()
    graph = compile_execution_kernel(
        gateway=CancellableToolGateway(
            gateway=gateway,
            cancellation=ExecutionCancellation(),
        ),
        report_writer=writer,
        cancellation=ExecutionCancellation(),
    )

    result = graph.invoke({"target": "http://127.0.0.1:9100"})

    assert result["finding"]["status"] == "needs_evidence"
    assert set(result["finding"]["missing"]) == {"rollback", "readback", "target_bound_evidence_ref"}
    assert "report" not in result
    assert writer.calls == []


def test_default_csrf_arguments_use_the_get_state_change_form() -> None:
    arguments = default_csrf_state_change_arguments(
        "http://127.0.0.1:9100",
        headers={"Cookie": "PHPSESSID=session; security=low"},
        assertions={
            "change": ("Password Changed",),
            "rollback": ("Password Changed",),
            "readback": ("password_new",),
        },
    )

    assert arguments["change"]["method"] == "GET"
    assert arguments["rollback"]["method"] == "GET"
    assert arguments["readback"]["method"] == "GET"
    assert arguments["change"]["query_params"] == {
        "password_new": ["kernel-spike"],
        "password_conf": ["kernel-spike"],
        "Change": ["Change"],
    }
    assert arguments["rollback"]["query_params"]["password_new"] == ["password"]
    assert arguments["change"]["assert_contains"] == ["Password Changed"]
    assert arguments["readback"]["assert_contains"] == ["password_new"]


def test_execution_kernel_entry_cancellation_blocks_all_side_effects() -> None:
    gateway = FakeGateway()
    writer = FakeReportWriter()
    cancellation = ExecutionCancellation()
    cancellation.cancel("operator_cancelled")
    graph = compile_execution_kernel(
        gateway=CancellableToolGateway(gateway=gateway, cancellation=cancellation),
        report_writer=writer,
        cancellation=cancellation,
    )

    result = graph.invoke({"target": "http://127.0.0.1:9100"})

    assert result["writes"] == ["runtime:cancelled"]
    assert result["cancellation_reason"] == "operator_cancelled"
    assert "tool_result" not in result
    assert "finding" not in result
    assert "report" not in result
    assert gateway.calls == []
    assert writer.calls == []


def test_execution_kernel_mid_tool_cancellation_blocks_judge_model_and_report() -> None:
    cancellation = ExecutionCancellation()
    gateway = FakeGateway(cancel_during_call=cancellation)
    writer = FakeReportWriter()
    graph = compile_execution_kernel(
        gateway=CancellableToolGateway(gateway=gateway, cancellation=cancellation),
        report_writer=writer,
        cancellation=cancellation,
    )

    result = graph.invoke({"target": "http://127.0.0.1:9100"})

    assert result["writes"] == ["tool:http_state_change_workflow", "runtime:cancelled"]
    assert result["tool_calls"] == 1
    assert result["cancellation_reason"] == "cancelled_during_tool"
    assert "tool_result" not in result
    assert "finding" not in result
    assert "report" not in result
    assert len(gateway.calls) == 1
    assert writer.calls == []


def test_tool_runtime_result_normalizer_exposes_payload_and_artifacts() -> None:
    output = SimpleNamespace(
        tool_id="http_state_change_workflow",
        status="success",
        stdout=json.dumps(
            {
                "stage": "completed",
                "change": {"status": 200},
                "rollback": {"status": 200},
                "readback": {"status": 200},
                "evidence_refs": ["evidence:workflow"],
            }
        ),
        stderr="",
        artifact_paths=("artifacts/runs/kernel/stdout.json",),
        request_arguments={
            "change": {
                "url": "http://127.0.0.1:9100/vulnerabilities/csrf/",
                "assert_contains": ["Password Changed"],
            },
            "rollback": {"assert_contains": ["Password Changed"]},
            "readback": {"assert_contains": ["password_new"]},
        },
    )

    result = normalize_tool_runtime_result(
        SimpleNamespace(output=output),
        engagement_id="eng-kernel-evidence",
        run_id="execution-kernel-smoke",
        agent_role="host_pentest",
        worker_kind="host_pentest",
        asset_id="direct-127.0.0.1-9100",
    )

    assert result.tool_id == "http_state_change_workflow"
    assert result.status == "success"
    assert result.payload["stage"] == "completed"
    assert result.artifact_refs == {
        "workflow_stdout": "artifacts/runs/kernel/stdout.json"
    }
    assert result.evidence_refs
    assert result.evidence_refs[0].startswith("ev_tool_")
    assert result.request_arguments["readback"]["assert_contains"] == ["password_new"]
    assert result.envelope["envelope_id"].startswith("toolenv_")
    assert result.evidence_records
    assert result.evidence_records[0]["evidence_id"].startswith("ev_tool_")
    assert result.evidence_records[0]["target_binding"]["url"] == (
        "http://127.0.0.1:9100/vulnerabilities/csrf/"
    )


def test_tool_runtime_callable_gateway_uses_normalizer() -> None:
    output = SimpleNamespace(
        tool_id="http_state_change_workflow",
        status="failed",
        stdout="not-json",
        stderr="workflow_failed",
        artifact_paths=(),
    )
    gateway = ToolRuntimeCallableGateway(
        lambda tool_id, arguments: SimpleNamespace(output=output)
    )

    result = gateway.execute(tool_id="http_state_change_workflow", arguments={})

    assert result.status == "failed"
    assert result.payload == {}
    assert result.error == "workflow_failed"


def test_provider_report_writer_uses_model_output_and_records_usage() -> None:
    provider = FakeChatProvider()
    writer = ProviderReportWriter(provider)
    finding = {
        "status": "confirmed",
        "class": "csrf",
        "evidence_refs": ["ev_tool_existing"],
        "evidence_records": [
            {
                "evidence_id": "ev_tool_new",
                "target_binding": {"ip": "127.0.0.1", "port": 9100},
                "artifact_uri": "artifacts/workflow.stdout.json",
                "artifact_hash": "sha256:test",
            }
        ],
    }

    report = writer.write_report(finding)

    assert report == "Confirmed CSRF finding with rollback evidence."
    assert provider.calls[0]["tools"] is None
    assert provider.calls[0]["temperature"] == 0.1
    assert provider.calls[0]["messages"][0]["role"] == "system"
    user_content = provider.calls[0]["messages"][1]["content"]
    assert "ev_tool_existing" in user_content
    assert "ev_tool_new" in user_content
    assert "artifacts/workflow.stdout.json" in user_content
    assert "sha256:test" in user_content
    assert "target_binding" not in user_content
    assert len(writer.calls) == 1
    assert writer.calls[0]["status"] == "completed"
    assert writer.calls[0]["usage"] == {"prompt_tokens": 100, "completion_tokens": 20}
    assert len(writer.calls[0]["prompt_sha256"]) == 64
    assert writer.calls[0]["prompt_chars"] > 0
    assert writer.calls[0]["cached_prompt_tokens"] == 0
    assert writer.calls[0]["uncached_prompt_tokens"] == 100
    assert writer.calls[0]["cache_hit_ratio"] == 0.0

    first_hash = writer.calls[0]["prompt_sha256"]
    writer.write_report(finding)
    assert writer.calls[1]["prompt_sha256"] == first_hash


def test_execution_kernel_mid_model_cancellation_does_not_publish_report() -> None:
    cancellation = ExecutionCancellation()
    provider = FakeChatProvider(cancellation=cancellation)
    writer = ProviderReportWriter(provider, cancellation=cancellation)
    gateway = FakeGateway()
    graph = compile_execution_kernel(
        gateway=CancellableToolGateway(gateway=gateway, cancellation=cancellation),
        report_writer=writer,
        cancellation=cancellation,
    )

    result = graph.invoke({"target": "http://127.0.0.1:9100"})

    assert result["writes"] == [
        "tool:http_state_change_workflow",
        "model:report_cancelled",
        "runtime:cancelled",
    ]
    assert result["tool_calls"] == 1
    assert result["model_calls"] == 1
    assert result["cancellation_reason"] == "cancelled_during_model"
    assert "report" not in result
    assert len(writer.calls) == 1
    assert writer.calls[0]["status"] == "cancelled"
    assert writer.calls[0]["usage"] == {"prompt_tokens": 100, "completion_tokens": 20}
    assert writer.calls[0]["reason"] == "cancelled_during_model"
    assert len(writer.calls[0]["prompt_sha256"]) == 64
    assert writer.calls[0]["prompt_chars"] > 0
