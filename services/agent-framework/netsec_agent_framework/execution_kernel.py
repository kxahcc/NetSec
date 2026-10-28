from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Annotated, Any, Protocol, TypedDict

from agent.core.run_state import ToolObservation
from agent.core.models import ToolOutput
from agent.core.tool_result_envelope import build_tool_result_envelope


class ExecutionCancelledError(RuntimeError):
    """Raised when a kernel operation must stop because cancellation was requested."""


class ExecutionCancellation:
    """Thread-safe cancellation signal for one execution kernel run.

    LangGraph owns graph state and checkpoints, but an in-process model stream or
    tool call still needs an explicit signal that crosses the framework boundary.
    This object is that signal. A graph node checks it before side effects; a
    Tool Gateway checks it before and after the underlying adapter call.
    """

    def __init__(self) -> None:
        self._event = threading.Event()
        self._reason = ""

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        return self._reason

    def cancel(self, reason: str = "execution_cancelled") -> None:
        self._reason = reason
        self._event.set()

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise ExecutionCancelledError(self.reason or "execution_cancelled")


@dataclass(frozen=True)
class ToolGatewayResult:
    tool_id: str
    status: str
    payload: dict[str, Any] = field(default_factory=dict)
    artifact_refs: dict[str, str] = field(default_factory=dict)
    evidence_refs: tuple[str, ...] = ()
    request_arguments: dict[str, Any] = field(default_factory=dict)
    envelope: dict[str, Any] = field(default_factory=dict)
    evidence_records: tuple[dict[str, Any], ...] = ()
    error: str = ""

    @classmethod
    def from_mapping(cls, value: dict[str, Any]) -> ToolGatewayResult:
        artifact_refs = value.get("artifact_refs") or {}
        evidence_refs = value.get("evidence_refs") or ()
        return cls(
            tool_id=str(value.get("tool_id") or ""),
            status=str(value.get("status") or "failed"),
            payload=dict(value.get("payload") or {}),
            artifact_refs=dict(artifact_refs) if isinstance(artifact_refs, dict) else {},
            evidence_refs=tuple(str(item) for item in evidence_refs),
            request_arguments=dict(value.get("request_arguments") or {}),
            envelope=dict(value.get("envelope") or {}),
            evidence_records=tuple(dict(item) for item in value.get("evidence_records") or ()),
            error=str(value.get("error") or ""),
        )


class ToolGateway(Protocol):
    def execute(self, tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
        """Execute one approved tool through the unified gateway contract."""


class ReportWriter(Protocol):
    def write_report(self, finding: dict[str, Any]) -> str:
        """Write the model-authored report only for a confirmed finding."""


class ProviderReportWriter:
    """Adapt an OpenAI-compatible chat provider to the kernel report contract."""

    SYSTEM_PROMPT = (
        "You are the report writer for an authorized security test. Use only the "
        "supplied confirmed finding and evidence references. Write a concise report "
        "body in plain text; do not invent evidence, severity, or remediation."
    )

    def __init__(
        self,
        provider: Any,
        *,
        cancellation: ExecutionCancellation | None = None,
        temperature: float = 0.1,
    ) -> None:
        self.provider = provider
        self.cancellation = cancellation
        self.temperature = temperature
        self.calls: list[dict[str, Any]] = []

    def write_report(self, finding: dict[str, Any]) -> str:
        if self.cancellation is not None:
            self.cancellation.raise_if_cancelled()
        result = self.provider.chat(
            [
                {"role": "system", "content": self.SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": json.dumps(
                        {"confirmed_finding": finding},
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                },
            ],
            tools=None,
            temperature=self.temperature,
        )
        usage = dict(getattr(result, "usage", {}) or {})
        message = dict(getattr(result, "message", {}) or {})
        content = str(message.get("content") or "").strip()
        if self.cancellation is not None and self.cancellation.cancelled:
            self.calls.append(
                {
                    "status": "cancelled",
                    "usage": usage,
                    "reason": self.cancellation.reason,
                }
            )
            raise ExecutionCancelledError(self.cancellation.reason)
        if not content:
            self.calls.append({"status": "empty_response", "usage": usage})
            raise ValueError("report_writer_returned_empty_content")
        self.calls.append({"status": "completed", "usage": usage})
        return content


def build_provider_report_writer(
    config: Any,
    *,
    cancellation: ExecutionCancellation | None = None,
) -> ProviderReportWriter:
    """Build a report writer from the existing LLMConfig/provider factory."""

    from agent.llm.factory import build_provider

    return ProviderReportWriter(
        build_provider(config),
        cancellation=cancellation,
    )


def normalize_tool_runtime_result(
    result: Any,
    *,
    engagement_id: str = "",
    run_id: str = "",
    agent_role: str = "host_pentest",
    worker_kind: str = "host_tool_runtime",
    namespace: str | None = None,
    asset_id: str = "",
) -> ToolGatewayResult:
    """Normalize the existing Tool Runtime result shape for the kernel.

    This adapter is deliberately small: it does not decide evidence quality. It
    only makes status, parsed payload, artifact paths and explicit evidence refs
    available under one contract. A production gateway may instead normalize a
    ToolResultEnvelope, which already carries a stable envelope id.
    """

    output = getattr(result, "output", None)
    if output is None:
        return ToolGatewayResult(
            tool_id="",
            status="failed",
            error="tool_runtime_result_missing_output",
        )
    stdout = getattr(output, "stdout", "")
    payload: dict[str, Any] = {}
    if isinstance(stdout, str) and stdout.strip():
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            parsed = {}
        if isinstance(parsed, dict):
            payload = parsed
    request_arguments = dict(getattr(output, "request_arguments", {}) or {})
    for stage_name in ("change", "rollback", "readback"):
        stage_arguments = request_arguments.get(stage_name)
        if isinstance(stage_arguments, dict) and stage_arguments.get("url"):
            request_arguments.setdefault("url", str(stage_arguments["url"]))
            break
    if asset_id:
        request_arguments.setdefault("asset_id", asset_id)
    artifact_paths = tuple(str(item) for item in getattr(output, "artifact_paths", ()) or ())
    normalized_output = ToolOutput(
        tool_id=str(getattr(output, "tool_id") or ""),
        command=tuple(str(item) for item in getattr(output, "command", ()) or ()),
        status=str(getattr(output, "status") or ""),
        returncode=getattr(output, "returncode", None),
        stdout=str(stdout or ""),
        stderr=str(getattr(output, "stderr", "") or ""),
        started_at=str(getattr(output, "started_at", "") or ""),
        ended_at=str(getattr(output, "ended_at", "") or ""),
        artifact_paths=artifact_paths,
        parsed_findings=tuple(
            dict(item) for item in getattr(output, "parsed_findings", ()) or ()
        ),
        summary=str(getattr(output, "summary", "") or ""),
        request_arguments=request_arguments,
    )
    observation = ToolObservation(
        tool_id=str(getattr(output, "tool_id") or ""),
        status=str(getattr(output, "status") or ""),
        command=[str(item) for item in getattr(output, "command", ()) or ()],
        returncode=getattr(output, "returncode", None),
        summary=str(getattr(output, "summary", "") or ""),
        parsed_findings=[
            dict(item) for item in getattr(output, "parsed_findings", ()) or ()
        ],
        observation_packet={
            "summary": str(getattr(output, "summary", "") or ""),
            "key_facts": [],
            "worker_kind": worker_kind,
            "agent_role": agent_role,
            "information_source": "observation",
        },
        failure_category=None,
        artifact_paths=list(artifact_paths),
        request_arguments=request_arguments,
    )
    envelope = build_tool_result_envelope(
        normalized_output,
        observation,
        engagement_id=engagement_id or None,
        run_id=run_id or None,
        agent_role=agent_role,
        worker_kind=worker_kind,
        namespace=namespace,
    )
    envelope_payload = envelope.model_dump(mode="json")
    artifact_refs = {
        "workflow_stdout": artifact.artifact_uri
        for artifact in envelope.artifact_refs[:1]
        if artifact.artifact_uri
    }
    evidence_records = tuple(
        ref.model_dump(mode="json") for ref in envelope.evidence_refs
    )
    evidence_refs = tuple(ref.evidence_id for ref in envelope.evidence_refs)
    return ToolGatewayResult(
        tool_id=str(getattr(output, "tool_id") or ""),
        status=str(getattr(output, "status") or "failed"),
        payload=payload,
        artifact_refs=artifact_refs,
        evidence_refs=tuple(str(item) for item in evidence_refs),
        request_arguments=dict(getattr(output, "request_arguments", {}) or {}),
        envelope=envelope_payload,
        evidence_records=evidence_records,
        error=str(getattr(output, "stderr") or ""),
    )


class ToolRuntimeCallableGateway:
    """Adapt an existing callable Tool Runtime execution to the kernel protocol."""

    def __init__(
        self,
        executor: Callable[[str, dict[str, Any]], Any],
        *,
        engagement_id: str = "",
        run_id: str = "",
        agent_role: str = "host_pentest",
        worker_kind: str = "host_tool_runtime",
        namespace: str | None = None,
        asset_id: str = "",
    ) -> None:
        self.executor = executor
        self.engagement_id = engagement_id
        self.run_id = run_id
        self.agent_role = agent_role
        self.worker_kind = worker_kind
        self.namespace = namespace
        self.asset_id = asset_id

    def execute(self, tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
        return normalize_tool_runtime_result(
            self.executor(tool_id, arguments),
            engagement_id=self.engagement_id,
            run_id=self.run_id,
            agent_role=self.agent_role,
            worker_kind=self.worker_kind,
            namespace=self.namespace,
            asset_id=self.asset_id,
        )


class CancellableToolGateway:
    """Check cancellation before and after the wrapped gateway call."""

    def __init__(self, *, gateway: ToolGateway, cancellation: ExecutionCancellation) -> None:
        self.gateway = gateway
        self.cancellation = cancellation

    def execute(self, tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
        self.cancellation.raise_if_cancelled()
        result = self.gateway.execute(tool_id, arguments)
        if self.cancellation.cancelled:
            return ToolGatewayResult(
                tool_id=tool_id,
                status="cancelled",
                payload={"reason": self.cancellation.reason},
                error=self.cancellation.reason,
            )
        return result


class ExecutionKernelState(TypedDict, total=False):
    target: str
    request_headers: dict[str, str]
    state_change_assertions: dict[str, tuple[str, ...]]
    cancelled: bool
    cancellation_reason: str
    tool_calls: int
    model_calls: int
    writes: Annotated[list[str], _merge_unique_writes]
    tool_result: dict[str, Any]
    tool_envelope: dict[str, Any]
    evidence_records: list[dict[str, Any]]
    finding: dict[str, Any]
    report: str


def _merge_unique_writes(left: list[str], right: list[str]) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for item in (*left, *right):
        if item not in seen:
            seen.add(item)
            merged.append(item)
    return merged


def default_csrf_state_change_arguments(
    target: str,
    *,
    headers: dict[str, str] | None = None,
    assertions: dict[str, tuple[str, ...]] | None = None,
) -> dict[str, Any]:
    base_headers = dict(headers or {})
    assertions = assertions or {}
    return {
        "change": {
            "method": "GET",
            "url": f"{target.rstrip('/')}/vulnerabilities/csrf/",
            "headers": base_headers,
            "query_params": {
                "password_new": ["kernel-spike"],
                "password_conf": ["kernel-spike"],
                "Change": ["Change"],
            },
            "assert_contains": list(assertions.get("change") or ()),
        },
        "rollback": {
            "method": "GET",
            "url": f"{target.rstrip('/')}/vulnerabilities/csrf/",
            "headers": base_headers,
            "query_params": {
                "password_new": ["password"],
                "password_conf": ["password"],
                "Change": ["Change"],
            },
            "assert_contains": list(assertions.get("rollback") or ()),
        },
        "readback": {
            "method": "GET",
            "url": f"{target.rstrip('/')}/vulnerabilities/csrf/",
            "headers": base_headers,
            "assert_contains": list(assertions.get("readback") or ()),
        },
    }


def _state_change_evidence(result: ToolGatewayResult) -> dict[str, Any]:
    payload = result.payload
    stages = (
        payload.get("change") or {},
        payload.get("rollback") or {},
        payload.get("readback") or {},
    )
    artifact_refs = result.artifact_refs
    has_workflow_artifact = bool(artifact_refs.get("workflow_stdout"))
    required_stage_artifacts = ("change", "rollback", "readback")
    has_stage_artifacts = all(key in artifact_refs for key in required_stage_artifacts)
    missing: list[str] = []
    if not has_workflow_artifact and not has_stage_artifacts:
        missing.extend(
            key for key in required_stage_artifacts if key not in artifact_refs
        )
    if not result.evidence_refs:
        missing.append("target_bound_evidence_ref")
    for stage_name in required_stage_artifacts:
        stage = payload.get(stage_name) or {}
        request = result.request_arguments.get(stage_name) or {}
        markers = request.get("assert_contains") or []
        body = str(stage.get("body") or stage.get("response_preview") or "")
        assertions = stage.get("assertions")
        if not markers:
            missing.append(f"{stage_name}_assertion")
        elif isinstance(assertions, dict):
            if not all(assertions.get(str(marker)) is True for marker in markers):
                missing.append(f"{stage_name}_body_marker")
        elif not all(str(marker) in body for marker in markers):
            missing.append(f"{stage_name}_body_marker")
    if result.status != "success":
        return {
            "class": "csrf",
            "status": "needs_evidence",
            "missing": missing or ["successful_state_change_workflow"],
            "artifact_refs": artifact_refs,
            "evidence_refs": list(result.evidence_refs),
        }
    if not all(
        isinstance(stage, dict) and stage.get("status") in {200, 201, 301, 302}
        for stage in stages
    ):
        return {
            "class": "csrf",
            "status": "needs_evidence",
            "missing": missing or ["successful_change_rollback_readback_statuses"],
            "artifact_refs": artifact_refs,
            "evidence_refs": list(result.evidence_refs),
        }
    if missing:
        return {
            "class": "csrf",
            "status": "needs_evidence",
            "missing": missing,
            "artifact_refs": artifact_refs,
            "evidence_refs": list(result.evidence_refs),
        }
    return {
        "class": "csrf",
        "status": "confirmed",
        "evidence_refs": list(result.evidence_refs),
        "artifact_refs": artifact_refs,
    }


def compile_execution_kernel(
    *,
    gateway: ToolGateway,
    report_writer: ReportWriter,
    cancellation: ExecutionCancellation,
    checkpointer: Any | None = None,
) -> Any:
    """Compile the isolated P2 execution kernel.

    This graph is intentionally separate from the legacy task board. It proves
    the target execution invariants before the mainline runtime is replaced:
    one tool workflow, strict evidence judging, model-authored reporting, and
    no post-cancellation model/report writes.
    """

    from langgraph.graph import END, START, StateGraph

    def plan(state: ExecutionKernelState) -> dict[str, Any]:
        if cancellation.cancelled:
            return {"cancelled": True, "cancellation_reason": cancellation.reason}
        return {}

    def execute(state: ExecutionKernelState) -> dict[str, Any]:
        if cancellation.cancelled:
            return {"cancelled": True, "cancellation_reason": cancellation.reason}
        arguments = default_csrf_state_change_arguments(
            state.get("target", ""),
            headers=state.get("request_headers") or {},
            assertions=state.get("state_change_assertions") or {},
        )
        result = gateway.execute("http_state_change_workflow", arguments)
        if cancellation.cancelled or result.status == "cancelled":
            return {
                "cancelled": True,
                "cancellation_reason": cancellation.reason,
                "tool_calls": state.get("tool_calls", 0) + 1,
                "writes": ["tool:http_state_change_workflow"],
            }
        return {
            "tool_calls": state.get("tool_calls", 0) + 1,
            "tool_result": {
                "tool_id": result.tool_id,
                "status": result.status,
                "payload": result.payload,
                "artifact_refs": result.artifact_refs,
                "evidence_refs": list(result.evidence_refs),
                "request_arguments": result.request_arguments,
                "envelope_id": result.envelope.get("envelope_id") or "",
                "evidence_records": [dict(item) for item in result.evidence_records],
                "error": result.error,
            },
            "tool_envelope": result.envelope,
            "evidence_records": [dict(item) for item in result.evidence_records],
            "writes": ["tool:http_state_change_workflow"],
        }

    def judge(state: ExecutionKernelState) -> dict[str, Any]:
        if cancellation.cancelled:
            return {"cancelled": True, "cancellation_reason": cancellation.reason}
        raw = state.get("tool_result") or {}
        result = ToolGatewayResult(
            tool_id=str(raw.get("tool_id") or ""),
            status=str(raw.get("status") or "failed"),
            payload=dict(raw.get("payload") or {}),
            artifact_refs=dict(raw.get("artifact_refs") or {}),
            evidence_refs=tuple(raw.get("evidence_refs") or ()),
            request_arguments=dict(raw.get("request_arguments") or {}),
            envelope=dict(raw.get("envelope") or {}),
            evidence_records=tuple(raw.get("evidence_records") or ()),
            error=str(raw.get("error") or ""),
        )
        finding = _state_change_evidence(result)
        finding["envelope_id"] = raw.get("envelope_id") or ""
        finding["evidence_records"] = [dict(item) for item in result.evidence_records]
        return {"finding": finding}

    def report(state: ExecutionKernelState) -> dict[str, Any]:
        if cancellation.cancelled:
            return {"cancelled": True, "cancellation_reason": cancellation.reason}
        finding = state.get("finding") or {}
        if finding.get("status") != "confirmed":
            return {}
        try:
            written = report_writer.write_report(finding)
        except ExecutionCancelledError:
            return {
                "cancelled": True,
                "cancellation_reason": cancellation.reason,
                "model_calls": state.get("model_calls", 0) + 1,
                "writes": ["model:report_cancelled"],
            }
        return {
            "model_calls": state.get("model_calls", 0) + 1,
            "report": written,
            "writes": ["model:report"],
        }

    def cancelled(state: ExecutionKernelState) -> dict[str, Any]:
        return {"writes": ["runtime:cancelled"]}

    def route_after_plan(state: ExecutionKernelState) -> str:
        return "cancelled" if state.get("cancelled") else "execute"

    def route_after_execute(state: ExecutionKernelState) -> str:
        return "cancelled" if state.get("cancelled") else "judge"

    def route_after_judge(state: ExecutionKernelState) -> str:
        if state.get("cancelled"):
            return "cancelled"
        return (
            "report"
            if (state.get("finding") or {}).get("status") == "confirmed"
            else END
        )

    def route_after_report(state: ExecutionKernelState) -> str:
        return "cancelled" if state.get("cancelled") else END

    graph = StateGraph(ExecutionKernelState)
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
    graph.add_conditional_edges(
        "report",
        route_after_report,
        {"cancelled": "cancelled", END: END},
    )
    graph.add_edge("cancelled", END)
    if checkpointer is None:
        return graph.compile()
    return graph.compile(checkpointer=checkpointer)
