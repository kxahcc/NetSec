"""Worker-side composition for the active persistent Host target session."""

from __future__ import annotations

import json
from pathlib import Path
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote

from agent.core.tool_call import (
    internal_tool_id_from_function_name,
    tool_call_arguments,
    tool_call_function_name,
)
from netsec_agent_framework.host_target_adapters import HostToolGatewayAdapter
from netsec_agent_framework.host_target_context import (
    HostTargetPromptAssembler,
    HostTargetPromptModelAdapter,
)
from netsec_agent_framework.host_target_loop import (
    HostTargetLoopResult,
    HostTargetLoopRunner,
    HostTargetLoopState,
)
from netsec_agent_framework.tool_gateway import (
    ExecutionCancellation,
    ToolRuntimeCallableGateway,
)

from .host_target_adapters import build_control_plane_claim_judge


def host_target_loop_paths(
    engagement_id: str,
    run_id: str,
) -> tuple[str, str, str]:
    base = (
        f"/engagements/{quote(engagement_id, safe='')}/host-runs/"
        f"{quote(run_id, safe='')}/target-loop"
    )
    return f"{base}/state", f"{base}:checkpoint", f"{base}:complete"


def complete_host_target_session(
    *,
    client: Any,
    task: Mapping[str, Any],
    result: HostTargetLoopResult,
) -> None:
    if result.status not in {"finished", "budget_exhausted"}:
        return
    engagement_id = str(task.get("engagement_id") or "")
    run_id = str(task.get("host_run_id") or "")
    _state_path, _checkpoint_path, complete_path = host_target_loop_paths(
        engagement_id,
        run_id,
    )
    client.post_json(
        complete_path,
        {
            "status": result.status,
            "reason": result.reason,
            "state": result.state.model_dump(mode="json"),
        },
    )


def run_host_target_session(
    *,
    client: Any,
    config: Any,
    task: dict[str, Any],
    envelope: dict[str, Any],
    runtime: Any,
    provider: Any,
    provider_meta: Mapping[str, Any],
    tools: Sequence[Mapping[str, Any]],
    max_turns: int,
) -> HostTargetLoopResult:
    """Run one persistent Host target claim through the new loop."""

    state_path, checkpoint_path, _complete_path = host_target_loop_paths(
        str(task.get("engagement_id") or config.engagement_id),
        str(task.get("host_run_id") or ""),
    )
    state_payload = client.get_json(state_path)
    state = HostTargetLoopState.model_validate(
        state_payload.get("state") if isinstance(state_payload, Mapping) else {}
    )
    cancellation = getattr(runtime, "_native_tool_cancellation", None)
    if not isinstance(cancellation, ExecutionCancellation):
        cancellation = ExecutionCancellation()

    prompt_assembler = HostTargetPromptAssembler(tools=tools)

    def prompt_provider(
        messages: tuple[dict[str, Any], ...],
        prompt_tools: tuple[dict[str, Any], ...],
    ) -> Mapping[str, Any]:
        result = provider.chat(
            messages=list(messages),
            tools=list(prompt_tools),
            temperature=float(provider_meta.get("temperature") or 0.2),
            tool_choice="auto",
        )
        return _decision_from_provider_result(result)

    model_turn = HostTargetPromptModelAdapter(
        prompt_provider,
        assembler=prompt_assembler,
    )

    asset_id = str(
        (state.target_state or {}).get("asset_id")
        or (envelope.get("target") or {}).get("asset_id")
        or ""
    )
    gateway = ToolRuntimeCallableGateway(
        lambda tool_id, arguments: runtime._call_tool_runtime(tool_id, arguments),
        engagement_id=state.engagement_id,
        run_id=state.host_run_id,
        agent_role="host_pentest",
        worker_kind="host_target_agent",
        namespace=state.host_run_id,
        asset_id=asset_id,
        registry=runtime.registry,
    )
    execute_tools = HostToolGatewayAdapter(
        gateway,
        cancellation=cancellation,
        parallel_safe=lambda call: _parallel_safe_tool(runtime.registry, call),
    )

    def judge_provider(
        claims: tuple[dict[str, Any], ...],
        current: HostTargetLoopState,
    ) -> tuple[dict[str, Any], ...]:
        messages = _judge_messages(claims, current)
        result = provider.chat(
            messages=messages,
            tools=None,
            temperature=0.0,
            tool_choice="none",
        )
        content = getattr(getattr(result, "message", None), "get", lambda *_: "")(
            "content",
            "",
        )
        parsed = _parse_json_value(str(content or ""))
        rows = parsed.get("verdicts") if isinstance(parsed, Mapping) else parsed
        if not isinstance(rows, list):
            raise ValueError("Host claim judge did not return a verdict list")
        return tuple(dict(row) for row in rows if isinstance(row, Mapping))

    verify_claims = build_control_plane_claim_judge(
        judge_provider,
        read_bytes=lambda uri: _read_evidence_bytes(runtime, uri),
    )

    def checkpoint(current: HostTargetLoopState, node_id: str) -> None:
        client.post_json(
            checkpoint_path,
            {
                "node_id": node_id,
                "state": current.model_dump(mode="json"),
            },
        )

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=execute_tools,
        verify_claims=verify_claims,
        max_turns=max(1, int(max_turns)),
        checkpoint=checkpoint,
        cancellation=cancellation,
    )
    return runner.run(state)


def _decision_from_provider_result(result: Any) -> dict[str, Any]:
    message = getattr(result, "message", None)
    content = message.get("content", "") if isinstance(message, Mapping) else ""
    tool_calls = tuple(getattr(result, "tool_calls", ()) or ())
    if tool_calls:
        return {
            "decision": "execute_tools",
            "reason": str(content or "model selected tools"),
            "tool_calls": [_tool_call_from_provider(row) for row in tool_calls],
            "usage": dict(getattr(result, "usage", {}) or {}),
        }
    parsed = _parse_json_value(str(content or ""))
    if not isinstance(parsed, Mapping):
        raise ValueError("Host target model did not return a JSON decision")
    decision = dict(parsed)
    decision["usage"] = dict(getattr(result, "usage", {}) or {})
    return decision


def _tool_call_from_provider(call: Mapping[str, Any]) -> dict[str, Any]:
    function_name = tool_call_function_name(dict(call)).strip()
    tool_id = internal_tool_id_from_function_name(function_name) or function_name
    if not tool_id:
        raise ValueError("Host target model tool call has no tool id")
    return {
        "call_id": str(call.get("id") or ""),
        "tool_id": tool_id,
        "arguments": tool_call_arguments(dict(call)),
    }


def _parallel_safe_tool(registry: Any, call: Mapping[str, Any]) -> bool:
    tool_id = registry.resolve(str(call.get("tool_id") or ""))
    if not registry.has(tool_id):
        return False
    spec = registry.get(tool_id)
    return bool(spec.repeatable and not spec.mutates_target_state)


def _read_evidence_bytes(runtime: Any, uri: str) -> bytes | None:
    text = str(uri or "").strip()
    if not text:
        return None
    direct = Path(text)
    candidates = [direct]
    store = getattr(runtime, "store", None)
    run_dir = getattr(store, "run_dir", None)
    if run_dir is not None:
        root = Path(run_dir)
        candidates.extend((root / text, root / direct.name))
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate.read_bytes()
        except OSError:
            continue
    return None


def _judge_messages(
    claims: tuple[dict[str, Any], ...],
    state: HostTargetLoopState,
) -> list[dict[str, Any]]:
    evidence = {
        evidence_id: {
            "artifact_uri": row.get("artifact_uri"),
            "artifact_hash": row.get("artifact_hash"),
            "agent_read": bool(row.get("agent_read")),
        }
        for evidence_id, row in list(state.evidence_index.items())[:96]
    }
    return [
        {
            "role": "system",
            "content": (
                "You are the independent evidence judge for one authorized Host target. "
                "Judge each submitted claim only from the cited target-bound evidence. "
                "Return JSON: {\"verdicts\":[{\"obligation_id\":\"...\","
                "\"status\":\"accepted|refuted|inconclusive|needs_evidence|not_attempted\","
                "\"evidence_refs\":[\"...\"],\"missing\":[\"...\"],\"reason\":\"...\","
                "\"self_review\":{\"counter_hypothesis\":\"another explanation for the same bytes\","
                "\"ruled_out\":true|false}}]}. "
                "Every submission must receive exactly one verdict. Never infer a "
                "vulnerability from reachability, a version string, or a platform opinion."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "target": state.target,
                    "claims": list(claims),
                    "evidence": evidence,
                    "recent_results": [
                        {
                            "tool_id": item.get("tool_id"),
                            "status": item.get("status"),
                            "summary": item.get("summary"),
                            "evidence_refs": item.get("evidence_refs"),
                        }
                        for item in state.recent_results[-12:]
                    ],
                },
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ),
        },
    ]


def _parse_json_value(text: str) -> Any:
    value = str(text or "").strip()
    if value.startswith("```"):
        lines = value.splitlines()
        if lines:
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        value = "\n".join(lines).strip()
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        start = value.find("{")
        end = value.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            return json.loads(value[start : end + 1])
        except json.JSONDecodeError:
            return None
