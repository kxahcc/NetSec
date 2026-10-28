from __future__ import annotations

from typing import Any, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph


class KernelSpikeState(TypedDict, total=False):
    target: str
    cancelled: bool
    tool_calls: int
    model_calls: int
    writes: list[str]
    tool_result: dict[str, Any]
    finding: dict[str, Any]
    report: str


class CancellationSpikeToken:
    def __init__(self) -> None:
        self.cancelled = False

    def cancel(self) -> None:
        self.cancelled = True


class FakeToolGateway:
    def __init__(self, *, result: dict[str, Any] | None = None) -> None:
        self.result = result or {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "change": {"status": 200},
            "rollback": {"status": 200},
            "readback": {"status": 200, "marker": "Password Changed."},
            "artifact_refs": {
                "change": "artifacts/change.stdout",
                "rollback": "artifacts/rollback.stdout",
                "readback": "artifacts/readback.stdout",
            },
            "evidence_refs": ["evidence:csrf-state-change"],
        }
        self.calls: list[dict[str, Any]] = []

    def execute(self, tool_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.calls.append({"tool_id": tool_id, "arguments": arguments})
        return self.result


class FakeModel:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def write_report(self, finding: dict[str, Any]) -> str:
        self.calls.append({"finding": finding})
        return (
            "CSRF confirmed: the tokenless password change was accepted, read back, "
            "and rolled back in the same tool workflow."
        )


def _compile_kernel_spike(
    *,
    gateway: FakeToolGateway,
    model: FakeModel,
    cancellation_token: CancellationSpikeToken,
    checkpointer: Any | None = None,
) -> Any:
    def plan(state: KernelSpikeState) -> dict[str, Any]:
        if cancellation_token.cancelled:
            return {"cancelled": True}
        return {}

    def execute(state: KernelSpikeState) -> dict[str, Any]:
        if cancellation_token.cancelled:
            return {"cancelled": True}
        result = gateway.execute(
            "http_state_change_workflow",
            {
                "change": {
                    "method": "POST",
                    "url": "http://127.0.0.1:9100/vulnerabilities/csrf/",
                    "body": "password_new=kernel-spike&password_conf=kernel-spike&Change=Change",
                },
                "rollback": {
                    "method": "POST",
                    "url": "http://127.0.0.1:9100/vulnerabilities/csrf/",
                    "body": "password_new=password&password_conf=password&Change=Change",
                },
                "readback": {
                    "method": "GET",
                    "url": "http://127.0.0.1:9100/vulnerabilities/csrf/",
                },
            },
        )
        return {
            "tool_calls": state.get("tool_calls", 0) + 1,
            "tool_result": result,
            "writes": [*state.get("writes", []), "tool:http_state_change_workflow"],
        }

    def judge(state: KernelSpikeState) -> dict[str, Any]:
        if cancellation_token.cancelled:
            return {"cancelled": True}
        result = state.get("tool_result") or {}
        artifacts = result.get("artifact_refs") or {}
        stages = (result.get("change") or {}, result.get("rollback") or {}, result.get("readback") or {})
        required_artifacts = {"change", "rollback", "readback"}
        if (
            result.get("status") == "success"
            and all(stage.get("status") in {200, 201, 301, 302} for stage in stages)
            and required_artifacts.issubset(artifacts)
            and result.get("evidence_refs")
        ):
            return {
                "finding": {
                    "class": "csrf",
                    "status": "confirmed",
                    "evidence_refs": result["evidence_refs"],
                    "artifact_refs": artifacts,
                }
            }
        return {
            "finding": {
                "class": "csrf",
                "status": "needs_evidence",
                "missing": sorted(required_artifacts - artifacts.keys())
                or ["target_bound_success_bytes"],
            }
        }

    def report(state: KernelSpikeState) -> dict[str, Any]:
        if cancellation_token.cancelled:
            return {"cancelled": True}
        finding = state["finding"]
        if finding.get("status") != "confirmed":
            return {}
        written = model.write_report(finding)
        return {
            "model_calls": state.get("model_calls", 0) + 1,
            "report": written,
            "writes": [*state.get("writes", []), "model:report"],
        }

    def cancelled(state: KernelSpikeState) -> dict[str, Any]:
        return {
            "writes": [*state.get("writes", []), "runtime:cancelled"],
        }

    def route_after_plan(state: KernelSpikeState) -> str:
        return "cancelled" if state.get("cancelled") else "execute"

    def route_after_execute(state: KernelSpikeState) -> str:
        return "cancelled" if state.get("cancelled") else "judge"

    def route_after_judge(state: KernelSpikeState) -> str:
        if state.get("cancelled"):
            return "cancelled"
        return "report" if (state.get("finding") or {}).get("status") == "confirmed" else END

    graph = StateGraph(KernelSpikeState)
    graph.add_node("plan", plan)
    graph.add_node("execute", execute)
    graph.add_node("judge", judge)
    graph.add_node("report", report)
    graph.add_node("cancelled", cancelled)
    graph.add_edge(START, "plan")
    graph.add_conditional_edges(
        "plan",
        route_after_plan,
        {"execute": "execute", "cancelled": "cancelled"},
    )
    graph.add_conditional_edges(
        "execute",
        route_after_execute,
        {"judge": "judge", "cancelled": "cancelled"},
    )
    graph.add_conditional_edges(
        "judge",
        route_after_judge,
        {"report": "report", "cancelled": "cancelled", END: END},
    )
    graph.add_edge("report", END)
    graph.add_edge("cancelled", END)
    if checkpointer is None:
        return graph.compile()
    return graph.compile(checkpointer=checkpointer)


def test_execution_kernel_spike_confirms_csrf_with_raw_workflow_evidence() -> None:
    gateway = FakeToolGateway()
    model = FakeModel()
    checkpointer = MemorySaver()
    graph = _compile_kernel_spike(
        gateway=gateway,
        model=model,
        cancellation_token=CancellationSpikeToken(),
        checkpointer=checkpointer,
    )
    config = {"configurable": {"thread_id": "csrf-kernel-spike"}}

    result = graph.invoke({"target": "http://127.0.0.1:9100"}, config=config)

    assert result["finding"]["status"] == "confirmed"
    assert result["finding"]["class"] == "csrf"
    assert result["finding"]["evidence_refs"] == ["evidence:csrf-state-change"]
    assert set(result["finding"]["artifact_refs"]) == {"change", "rollback", "readback"}
    assert result["tool_calls"] == 1
    assert result["model_calls"] == 1
    assert result["writes"] == ["tool:http_state_change_workflow", "model:report"]
    assert "rolled back" in result["report"]
    assert len(gateway.calls) == 1
    assert gateway.calls[0]["tool_id"] == "http_state_change_workflow"
    assert set(gateway.calls[0]["arguments"]) == {"change", "rollback", "readback"}
    assert len(model.calls) == 1
    assert checkpointer.get(config) is not None


def test_execution_kernel_spike_requires_all_three_state_change_artifacts() -> None:
    gateway = FakeToolGateway(
        result={
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "change": {"status": 200},
            "rollback": {"status": 200},
            "readback": {"status": 200},
            "artifact_refs": {"change": "artifacts/change.stdout"},
            "evidence_refs": ["evidence:incomplete"],
        }
    )
    model = FakeModel()
    graph = _compile_kernel_spike(
        gateway=gateway,
        model=model,
        cancellation_token=CancellationSpikeToken(),
    )

    result = graph.invoke({"target": "http://127.0.0.1:9100"})

    assert result["finding"]["status"] == "needs_evidence"
    assert set(result["finding"]["missing"]) == {"rollback", "readback"}
    assert "report" not in result
    assert model.calls == []


def test_execution_kernel_spike_cancellation_blocks_tool_model_and_report_writes() -> None:
    gateway = FakeToolGateway()
    model = FakeModel()
    token = CancellationSpikeToken()
    token.cancel()
    graph = _compile_kernel_spike(
        gateway=gateway,
        model=model,
        cancellation_token=token,
    )

    result = graph.invoke({"target": "http://127.0.0.1:9100"})

    assert result["writes"] == ["runtime:cancelled"]
    assert "tool_result" not in result
    assert "finding" not in result
    assert "report" not in result
    assert gateway.calls == []
    assert model.calls == []
