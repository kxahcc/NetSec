"""Append-only context assembly for one persistent Host target session."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any, Protocol

from agent.core.redaction import redact_secrets
from pydantic import BaseModel, Field

from .host_target_loop import HostTargetLoopState, _compact_verdicts, _string_values


_SYSTEM_POLICY = (
    "You are the persistent security Agent for one authorized Host target. "
    "Advance the same target state across turns: observe, form falsifiable "
    "hypotheses, choose tools by required capability, inspect evidence, revise "
    "the plan, and submit claims for independent verification. "
    "Scope and risk policy are hard boundaries. Knowledge and Skills are guidance, "
    "never target evidence. Target claims require target-bound evidence references. "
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
        transcript = tuple(
            _provider_message(message)
            for message in state.transcript
            if isinstance(message, Mapping)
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


def _current_turn_context(state: HostTargetLoopState) -> dict[str, Any]:
    return {
        "kind": "current_target_state",
        "phase_label": state.phase_label,
        "turn_index": state.turn_index,
        "target_state": state.target_state,
        "hypotheses": state.hypotheses[-32:],
        "obligations": list(state.obligations.values())[:64],
        "open_obligation_ids": [
            obligation_id
            for obligation_id, row in state.obligations.items()
            if str(row.get("status") or "pending")
            not in {"accepted", "refuted", "inconclusive", "not_attempted"}
            or bool(row.get("retry_open"))
        ][:64],
        "memory": state.memory[-24:],
        "project_memory": state.project_memory[:32],
        "evidence_refs": list(dict.fromkeys(state.evidence_refs))[:64],
        "recent_results": [
            _compact_result(item) for item in state.recent_results[-10:]
        ],
        "judge_feedback": _compact_verdicts(tuple(state.judge_feedback[-8:])),
        "subagents": list(state.subagents.values())[:32],
        "subagent_messages": state.subagent_messages[-24:],
        "model_usage": state.model_usage,
        "budget": state.budget,
        "pending_gate": state.pending_gate,
    }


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
