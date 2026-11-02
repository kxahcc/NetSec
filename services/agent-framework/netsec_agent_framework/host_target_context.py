"""Append-only context assembly for one persistent Host target session."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any, Protocol

from agent.core.redaction import redact_secrets
from pydantic import BaseModel, Field

from .host_target_loop import (
    HostTargetLoopState,
    _compact_verdicts,
    _string_values,
    provider_tool_calls,
)


_SYSTEM_POLICY = (
    "You are the persistent security Agent for one authorized Host target. "
    "Advance the same target state across turns: observe, form falsifiable "
    "hypotheses, choose tools by required capability, inspect evidence, revise "
    "the plan, and submit claims for independent verification. "
    "Scope and risk policy are hard boundaries. Knowledge and Skills are guidance, "
    "never target evidence. Target claims require target-bound evidence references. "
    "Candidate surfaces are inventory and context, not proof obligations; create a "
    "falsifiable vulnerability hypothesis before opening proof work. "
    "Do not turn reachability, version strings or absence signals into vulnerabilities "
    "without a testable hypothesis and evidence at the depth the claim requires. "
    "You may call one or more function tools. When you do not call a tool, return "
    "exactly one JSON object and no prose: "
    '{"decision":"execute_tools|request_gate|submit_claims|finish",'
    '"reason":"why this is the next useful move","phase_label":"observe|hypothesize|validate|exploit|verify|close",'
    '"tool_calls":[],"hypothesis_updates":[],"obligation_updates":[],'
    '"claim_submissions":[],"memory_updates":[],"pending_gate":{}}. '
    "Use submit_claims only when every claim names an obligation and target-bound "
    "evidence. Finish only after every required obligation is terminal or when the "
    "platform has forced a budget stop."
)


class HostTargetPrompt(BaseModel):
    messages: tuple[dict[str, Any], ...]
    tools: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    context_message: dict[str, Any]
    segment_metrics: dict[str, Any] = Field(default_factory=dict)


class HostTargetPromptProvider(Protocol):
    def __call__(
        self,
        messages: tuple[dict[str, Any], ...],
        tools: tuple[dict[str, Any], ...],
    ) -> Mapping[str, Any]:
        """Call the model with an append-only message sequence."""


class HostTargetPromptAssembler:
    """Build byte-stable prefix messages plus an append-only turn transcript."""

    def __init__(self, *, tools: Iterable[Mapping[str, Any]] = ()) -> None:
        self.tools = tuple(dict(tool) for tool in tools if isinstance(tool, Mapping))

    def __call__(self, state: HostTargetLoopState) -> HostTargetPrompt:
        system_message = {"role": "system", "content": _SYSTEM_POLICY}
        scope_message = {
            "role": "user",
            "content": json.dumps(
                redact_secrets({
                    "kind": "target_scope",
                    "engagement_id": state.engagement_id,
                    "mission_id": state.mission_id,
                    "host_run_id": state.host_run_id,
                    "target": state.target,
                    "scope_snapshot_id": state.scope_snapshot_id,
                    "risk_mode": state.risk_mode,
                    "objective_scope": state.objective_scope,
                }),
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ),
        }
        transcript = _provider_transcript(
            message for message in state.transcript if isinstance(message, Mapping)
        )
        context_message = {
            "role": "user",
            "content": json.dumps(
                redact_secrets(_current_turn_context(state)),
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ),
        }
        messages = (system_message, scope_message, *transcript, context_message)
        stable_prefix = (system_message, scope_message)
        metrics = {
            "kind": "host_target_prompt",
            "prompt_sha": _sha(json.dumps(messages, ensure_ascii=False, sort_keys=True)),
            "system_sha": _sha(system_message["content"]),
            "scope_sha": _sha(scope_message["content"]),
            "transcript_sha": _sha(
                json.dumps(transcript, ensure_ascii=False, sort_keys=True)
            ),
            "context_sha": _sha(context_message["content"]),
            "prompt_chars": len(json.dumps(messages, ensure_ascii=False)),
            "stable_prefix_chars": len(json.dumps(stable_prefix, ensure_ascii=False)),
            "transcript_messages": len(transcript),
            "transcript_chars": len(json.dumps(transcript, ensure_ascii=False)),
            "context_chars": len(context_message["content"]),
            "tool_count": len(self.tools),
            "tools_sha": _sha(
                json.dumps(self.tools, ensure_ascii=False, sort_keys=True)
            ),
            "turn_index": state.turn_index,
            "phase_label": state.phase_label,
        }
        return HostTargetPrompt(
            messages=messages,
            tools=self.tools,
            context_message=context_message,
            segment_metrics=metrics,
        )


class HostTargetPromptModelAdapter:
    """Give a model provider an append-only prompt and retain it in typed state."""

    def __init__(
        self,
        provider: HostTargetPromptProvider,
        *,
        assembler: HostTargetPromptAssembler | None = None,
    ) -> None:
        self.provider = provider
        self.assembler = assembler or HostTargetPromptAssembler()

    def __call__(self, state: HostTargetLoopState) -> dict[str, Any]:
        prompt = self.assembler(state)
        turn = self.provider(prompt.messages, prompt.tools)
        if not isinstance(turn, Mapping):
            raise TypeError("Host target prompt provider must return a mapping")
        result = {
            **dict(turn),
            "_host_target_context_message": prompt.context_message,
            "_host_target_prompt_metrics": prompt.segment_metrics,
        }
        usage = turn.get("usage")
        if isinstance(usage, Mapping):
            result["_host_target_model_usage"] = dict(usage)
        return result


def _provider_message(message: Mapping[str, Any]) -> dict[str, Any]:
    role = str(message.get("role") or "user")
    content = message.get("content")
    result: dict[str, Any] = {
        "role": role,
        "content": content if isinstance(content, str) else json.dumps(content, ensure_ascii=False, default=str),
    }
    for key in ("tool_call_id", "name"):
        value = str(message.get(key) or "").strip()
        if value:
            result[key] = value
    tool_calls = message.get("tool_calls")
    if isinstance(tool_calls, (list, tuple)):
        result["tool_calls"] = [dict(row) for row in tool_calls if isinstance(row, Mapping)]
    return result


def _provider_transcript(messages: Iterable[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
    """Keep provider tool-call/result rows paired, including old checkpoints.

    Older Host target checkpoints stored a model decision as an assistant JSON
    string but did not copy its normalized ``tool_calls`` into the provider
    message shape.  The following tool rows were therefore invalid.  Recover
    call names and ids from the decision JSON when possible; if an orphan tool
    row still cannot be paired, omit it from the provider sequence rather than
    sending an invalid request.  The typed state and evidence index remain the
    durable source for the omitted observation.
    """

    recovered_rows: list[dict[str, Any]] = []
    for message in messages:
        row = _provider_message(message)
        role = str(row.get("role") or "")
        if role == "assistant" and not row.get("tool_calls"):
            recovered = _provider_calls_from_decision_content(row.get("content"))
            if recovered:
                row["tool_calls"] = recovered
        if role == "tool":
            call_id = str(row.get("tool_call_id") or "").strip()
            paired = any(
                call_id
                and any(
                    str(call.get("id") or "") == call_id
                    for call in (candidate.get("tool_calls") or ())
                    if isinstance(call, Mapping)
                )
                for candidate in recovered_rows[-16:]
                if candidate.get("role") == "assistant"
            )
            if not paired:
                continue
        recovered_rows.append(row)
    result: list[dict[str, Any]] = []
    index = 0
    while index < len(recovered_rows):
        row = recovered_rows[index]
        tool_calls = row.get("tool_calls")
        if (
            row.get("role") != "assistant"
            or not isinstance(tool_calls, list)
            or not tool_calls
        ):
            result.append(row)
            index += 1
            continue
        required = {
            str(call.get("id") or "")
            for call in tool_calls
            if isinstance(call, Mapping) and str(call.get("id") or "")
        }
        following: list[dict[str, Any]] = []
        cursor = index + 1
        while (
            cursor < len(recovered_rows)
            and recovered_rows[cursor].get("role") == "tool"
        ):
            following.append(recovered_rows[cursor])
            cursor += 1
        answered = {
            str(item.get("tool_call_id") or "")
            for item in following
        }
        if required and required.issubset(answered):
            result.append(row)
            result.extend(following)
        index = cursor
    return tuple(result)


def _provider_calls_from_decision_content(content: Any) -> list[dict[str, Any]]:
    if not isinstance(content, str):
        return []
    try:
        decision = json.loads(content)
    except (TypeError, ValueError):
        return []
    calls = decision.get("tool_calls") if isinstance(decision, Mapping) else None
    if not isinstance(calls, list):
        return []
    try:
        return provider_tool_calls(
            dict(call) for call in calls if isinstance(call, Mapping)
        )
    except ValueError:
        return []


def _current_turn_context(state: HostTargetLoopState) -> dict[str, Any]:
    return {
        "kind": "current_target_state",
        "phase_label": state.phase_label,
        "turn_index": state.turn_index,
        "target_state": _bounded_json_value(state.target_state),
        "hypotheses": _bounded_json_value(state.hypotheses[-32:]),
        "obligations": _bounded_json_value(
            list(state.obligations.values())[:64]
        ),
        "open_obligation_ids": [
            obligation_id
            for obligation_id, row in state.obligations.items()
            if str(row.get("status") or "pending")
            not in {"accepted", "refuted", "inconclusive", "not_attempted"}
            or bool(row.get("retry_open"))
        ][:64],
        "memory": _bounded_json_value(state.memory[-24:]),
        "project_memory": _bounded_json_value(state.project_memory[:32]),
        "evidence_refs": list(dict.fromkeys(state.evidence_refs))[:64],
        "recent_results": [
            _compact_result(item) for item in state.recent_results[-10:]
        ],
        "judge_feedback": _compact_verdicts(tuple(state.judge_feedback[-8:])),
        "subagents": _bounded_json_value(
            list(state.subagents.values())[:32]
        ),
        "subagent_messages": _bounded_json_value(
            state.subagent_messages[-24:]
        ),
        "model_usage": state.model_usage,
        "budget": state.budget,
        "pending_gate": state.pending_gate,
    }


def _bounded_json_value(
    value: Any,
    *,
    depth: int = 0,
    max_string: int = 800,
    max_items: int = 24,
) -> Any:
    """Bound volatile context without changing its type or key identity."""

    if depth >= 4:
        return "[truncated: nesting limit]"
    if isinstance(value, str):
        return value if len(value) <= max_string else value[: max_string - 15] + " ...[truncated]"
    if isinstance(value, Mapping):
        return {
            str(key): _bounded_json_value(
                item,
                depth=depth + 1,
                max_string=max_string,
                max_items=max_items,
            )
            for key, item in list(value.items())[:max_items]
        }
    if isinstance(value, (list, tuple)):
        return [
            _bounded_json_value(
                item,
                depth=depth + 1,
                max_string=max_string,
                max_items=max_items,
            )
            for item in value[:max_items]
        ]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _bounded_json_value(
        str(value),
        depth=depth + 1,
        max_string=max_string,
        max_items=max_items,
    )


def _compact_result(result: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "tool_id": str(result.get("tool_id") or ""),
        "status": str(result.get("status") or ""),
        "evidence_refs": _string_values(result.get("evidence_refs"))[:16],
        "artifact_refs": dict(result.get("artifact_refs") or {}),
        "envelope_id": str(result.get("envelope_id") or ""),
        "error": str(result.get("error") or "")[:400],
    }


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
