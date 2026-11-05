"""Legacy non-product execution-kernel spike; do not import from product code.

The supported runtime is the persistent Host target session
(``host_target_loop`` / ``host_target_worker``) plus the Agent Worker tool loop.
This module retains historical contract tests only and must not become a second
runtime or a target-specific proof shortcut.
"""

from __future__ import annotations

import hashlib
import json
from typing import Annotated, Any, Protocol, TypedDict

from .tool_gateway import (
    ExecutionCancellation,
    ExecutionCancelledError,
    ToolGateway,
    ToolGatewayResult,
)
from .memory import merge_memory_facts
from .mission import (
    merge_work_orders,
    mission_scope_summary,
    normalize_mission_scope,
    target_allowed_by_mission_scope,
    work_order_summaries,
)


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
        evidence_records = finding.get("evidence_records")
        evidence_records = (
            [dict(item) for item in evidence_records if isinstance(item, dict)]
            if isinstance(evidence_records, list)
            else []
        )
        memory_facts = finding.get("memory_facts")
        memory_facts = (
            [dict(item) for item in memory_facts if isinstance(item, dict)]
            if isinstance(memory_facts, list)
            else []
        )
        mission_scope = finding.get("mission_scope")
        mission_scope = dict(mission_scope) if isinstance(mission_scope, dict) else {}
        work_orders = finding.get("work_orders")
        work_orders = (
            [dict(item) for item in work_orders if isinstance(item, dict)]
            if isinstance(work_orders, list)
            else []
        )
        prompt_finding = {
            key: value for key, value in finding.items()
            if key not in {"evidence_records", "memory_facts", "mission_scope", "work_orders"}
        }
        prompt_finding["evidence_refs"] = list(
            dict.fromkeys(
                [
                    *(
                        str(item)
                        for item in prompt_finding.get("evidence_refs") or ()
                        if str(item)
                    ),
                    *(
                        str(item.get("evidence_id") or "")
                        for item in evidence_records
                        if str(item.get("evidence_id") or "")
                    ),
                ]
            )
        )
        prompt_finding["evidence_summaries"] = [
            {
                "evidence_id": str(item.get("evidence_id") or ""),
                "artifact_uri": str(item.get("artifact_uri") or ""),
                "artifact_hash": str(item.get("artifact_hash") or ""),
            }
            for item in evidence_records
        ]
        prompt_finding["memory_fact_summaries"] = [
            {
                "fact_id": str(item.get("fact_id") or ""),
                "fact": str(item.get("fact") or ""),
                "source_refs": [
                    str(ref) for ref in item.get("source_refs") or () if str(ref)
                ],
            }
            for item in memory_facts
        ]
        prompt_finding["mission_scope"] = mission_scope_summary(mission_scope)
        prompt_finding["work_order_summaries"] = work_order_summaries(work_orders)
        messages = [
            {"role": "system", "content": self.SYSTEM_PROMPT},
            {
                "role": "user",
                "content": json.dumps(
                    {"confirmed_finding": prompt_finding},
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            },
        ]
        serialized_prompt = json.dumps(
            messages,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        result = self.provider.chat(
            messages,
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
                    "prompt_sha256": hashlib.sha256(
                        serialized_prompt.encode("utf-8")
                    ).hexdigest(),
                    "prompt_chars": len(serialized_prompt),
                }
            )
            raise ExecutionCancelledError(self.cancellation.reason)
        if not content:
            self.calls.append({"status": "empty_response", "usage": usage})
            raise ValueError("report_writer_returned_empty_content")
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        cached_tokens = int(usage.get("cached_prompt_tokens") or 0)
        uncached_tokens = int(
            usage.get("uncached_prompt_tokens")
            or max(0, prompt_tokens - cached_tokens)
        )
        self.calls.append(
            {
                "status": "completed",
                "usage": usage,
                "prompt_sha256": hashlib.sha256(
                    serialized_prompt.encode("utf-8")
                ).hexdigest(),
                "prompt_chars": len(serialized_prompt),
                "cached_prompt_tokens": cached_tokens,
                "uncached_prompt_tokens": uncached_tokens,
                "cache_hit_ratio": (
                    cached_tokens / prompt_tokens if prompt_tokens > 0 else 0.0
                ),
            }
        )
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


class ExecutionKernelState(TypedDict, total=False):
    target: str
    mission_scope: dict[str, Any]
    work_orders: Annotated[list[dict[str, Any]], _merge_work_orders]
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
    memory_facts: Annotated[list[dict[str, Any]], _merge_memory_facts]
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


def _merge_memory_facts(left: list[dict[str, Any]], right: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return merge_memory_facts(left, right)


def _merge_work_orders(left: list[dict[str, Any]], right: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return merge_work_orders(left, right)


def default_csrf_state_change_arguments(
    target: str,
    *,
    headers: dict[str, str] | None = None,
    assertions: dict[str, tuple[str, ...]] | None = None,
) -> dict[str, Any]:
    base_headers = dict(headers or {})
    assertions = assertions or {}
    return {
        "reason": "Validate the authorized CSRF state-change workflow with rollback and readback.",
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
        return {
            "mission_scope": normalize_mission_scope(state.get("mission_scope")),
            "work_orders": merge_work_orders(state.get("work_orders") or ()),
        }

    def execute(state: ExecutionKernelState) -> dict[str, Any]:
        if cancellation.cancelled:
            return {"cancelled": True, "cancellation_reason": cancellation.reason}
        arguments = default_csrf_state_change_arguments(
            state.get("target", ""),
            headers=state.get("request_headers") or {},
            assertions=state.get("state_change_assertions") or {},
        )
        mission_scope = normalize_mission_scope(state.get("mission_scope"))
        allowed, scope_reason = target_allowed_by_mission_scope(
            str(state.get("target") or ""),
            mission_scope,
        )
        if not allowed:
            return {
                "finding": {
                    "class": "csrf",
                    "status": "blocked",
                    "blocker": "target_outside_mission_scope",
                    "reason": scope_reason,
                    "mission_scope": mission_scope,
                    "work_orders": merge_work_orders(state.get("work_orders") or ()),
                },
                "writes": ["scope:target_blocked"],
            }
        work_orders = merge_work_orders(state.get("work_orders") or ())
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
            "work_orders": merge_work_orders(
                work_orders,
                (
                    {
                        **item,
                        "status": "executed",
                    }
                    for item in work_orders
                    if item.get("status") in {"ready", "running"}
                ),
            ),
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
        finding["memory_facts"] = merge_memory_facts(state.get("memory_facts") or ())
        finding["mission_scope"] = normalize_mission_scope(state.get("mission_scope"))
        work_orders = merge_work_orders(state.get("work_orders") or ())
        next_status = "closed" if finding.get("status") == "confirmed" else "needs_evidence"
        next_work_orders = merge_work_orders(
            work_orders,
            (
                {
                    **item,
                    "status": next_status,
                }
                for item in work_orders
                if item.get("status") in {"executed", "ready", "running"}
            ),
        )
        finding["work_orders"] = next_work_orders
        return {"finding": finding, "work_orders": next_work_orders}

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
        if state.get("cancelled"):
            return "cancelled"
        if (state.get("finding") or {}).get("status") == "blocked":
            return END
        return "judge"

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
        {"judge": "judge", "cancelled": "cancelled", END: END},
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
