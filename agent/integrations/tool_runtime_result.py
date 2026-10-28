from __future__ import annotations

from typing import Any

from agent.core.models import Decision, PolicyDecision, ToolCall, ToolOutput
from agent.core.tool_registry import ToolRegistry
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore


class ToolRuntimeCallResult:
    def __init__(
        self,
        *,
        raw: dict[str, Any],
        output: ToolOutput,
        decision: PolicyDecision | None,
        tool: dict[str, Any],
        gateway_trace: dict[str, Any] | None = None,
    ) -> None:
        self.raw = raw
        self.output = output
        self.decision = decision
        self.tool = tool
        self.gateway_trace = dict(gateway_trace) if isinstance(gateway_trace, dict) else {}


def result_from_payload(
    result: dict[str, Any],
    *,
    tool_id: str,
    store: EvidenceStore | None,
    session: SessionStore,
    registry: ToolRegistry,
    event_type: str,
    method_label: str,
) -> ToolRuntimeCallResult:
    structured = result.get("structuredContent") if isinstance(result.get("structuredContent"), dict) else {}
    output = _tool_output_from_structured(structured.get("output"))
    decision = _policy_decision_from_structured(structured.get("policy_decision"), tool_id=tool_id)
    tool = structured.get("tool") if isinstance(structured.get("tool"), dict) else {}
    if store is not None:
        if decision is not None:
            store.record_policy_decision(decision)
        store.record_tool_output(output)
    _sync_registered_tools(output, registry=registry, session=session, store=store)
    session.record_event(
        event_type,
        {
            "tool_id": tool_id,
            "is_error": bool(result.get("isError")),
            "decision": decision.decision.value if decision else "",
            "status": output.status,
            "risk_level": str(tool.get("risk_level") or ""),
            "requires_human_gate": bool(tool.get("requires_human_gate", False)),
            "method": method_label,
        },
    )
    return ToolRuntimeCallResult(raw=result, output=output, decision=decision, tool=tool)


def _tool_output_from_structured(value: Any) -> ToolOutput:
    if not isinstance(value, dict):
        raise ValueError("Tool Runtime call result did not include structured output.")
    return ToolOutput(
        tool_id=str(value.get("tool_id") or ""),
        command=tuple(str(item) for item in value.get("command") or ()),
        status=str(value.get("status") or "failed"),
        returncode=value.get("returncode") if isinstance(value.get("returncode"), int) else None,
        stdout=str(value.get("stdout") or ""),
        stderr=str(value.get("stderr") or ""),
        started_at=str(value.get("started_at") or ""),
        ended_at=str(value.get("ended_at") or ""),
        artifact_paths=tuple(str(item) for item in value.get("artifact_paths") or ()),
        parsed_findings=tuple(dict(item) for item in value.get("parsed_findings") or () if isinstance(item, dict)),
        summary=str(value.get("summary") or ""),
        request_arguments=dict(value.get("request_arguments") or {}) if isinstance(value.get("request_arguments"), dict) else {},
    )


def _policy_decision_from_structured(value: Any, *, tool_id: str) -> PolicyDecision | None:
    if not isinstance(value, dict):
        return None
    try:
        decision = Decision(str(value.get("decision") or "block"))
    except ValueError:
        decision = Decision.BLOCK
    return PolicyDecision(
        decision=decision,
        reasons=tuple(str(item) for item in value.get("reasons") or ()),
        tool_call=ToolCall(
            tool_id=tool_id,
            arguments=dict(value.get("arguments") or {}),
            reason=str((value.get("arguments") or {}).get("reason") or "tool_runtime tool call"),
        ),
        modified_arguments=dict(value.get("arguments") or {}) if decision == Decision.MODIFY else None,
    )


def _sync_registered_tools(
    output: ToolOutput,
    *,
    registry: ToolRegistry,
    session: SessionStore,
    store: EvidenceStore | None,
) -> None:
    for finding in output.parsed_findings:
        if not isinstance(finding, dict) or finding.get("type") != "tool_registration_result":
            continue
        spec = finding.get("tool_spec")
        if not isinstance(spec, dict) or not finding.get("enabled"):
            continue
        tool_id = str(spec.get("id") or "")
        if not tool_id or registry.has(tool_id):
            continue
        registered = registry.register_from_mapping(spec)
        session.write_snapshot("tools.json", registry.list(include_hidden=True))
        session.record_event(
            "tool_runtime_tool_registration_enabled",
            {
                "tool_id": registered.id,
                "binary": registered.binary,
                "category": registered.category,
                "risk_level": registered.risk_level,
            },
        )
        if store is not None:
            store.record_event(
                "tool_runtime_tool_registration_enabled",
                {
                    "tool_id": registered.id,
                    "binary": registered.binary,
                    "category": registered.category,
                    "risk_level": registered.risk_level,
                },
            )
