"""Persistent Host target-session contracts.

This module defines the target-level Agent loop that replaces staged cognition.
It is intentionally independent from the current Host stage graph so it can be
validated as a shadow path before activation.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Literal, Mapping

from agent.core.redaction import redact_secrets
from agent.core.tool_call import provider_tool_function_name
from pydantic import BaseModel, Field

from .graph_consistency import ensure_graph_spec_valid
from .models import AgentGraphEdge, AgentGraphNode, AgentGraphSpec
from .state import (
    default_checkpoint_policy,
    default_human_interrupts,
    default_state_lanes,
)
from .tool_gateway import ExecutionCancellation, ExecutionCancelledError


INITIALIZE = "initialize"
AGENT_TURN = "agent_turn"
TOOL_ACTIONS = "tool_actions"
HUMAN_GATE = "human_gate"
VERIFY_CLAIMS = "verify_claims"
FINISH = "finish"

HostLoopDecision = Literal[
    "execute_tools",
    "request_gate",
    "submit_claims",
    "finish",
]

_ACTIVE_HOST_TARGET_RUNS: set[str] = set()
_HOST_TARGET_OWNERSHIP_LOCK = threading.RLock()
_MODEL_OBLIGATION_STATUSES = frozenset(
    {"", "pending", "in_progress", "testing", "hypothesis", "open"}
)
_JUDGE_ONLY_OBLIGATION_STATUSES = frozenset(
    {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
        "needs_evidence",
    }
)


class HostTargetLoopState(BaseModel):
    """Typed state owned by one persistent Host target session."""

    engagement_id: str
    mission_id: str = ""
    host_run_id: str
    target: str
    scope_snapshot_id: str = ""
    risk_mode: str = ""
    objective_scope: dict[str, Any] = Field(default_factory=dict)
    target_state: dict[str, Any] = Field(default_factory=dict)
    hypotheses: list[dict[str, Any]] = Field(default_factory=list)
    obligations: dict[str, dict[str, Any]] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list)
    evidence_index: dict[str, dict[str, Any]] = Field(default_factory=dict)
    recent_results: list[dict[str, Any]] = Field(default_factory=list)
    memory: list[dict[str, Any]] = Field(default_factory=list)
    project_memory: list[dict[str, Any]] = Field(default_factory=list)
    transcript: list[dict[str, Any]] = Field(default_factory=list)
    context_metrics: list[dict[str, Any]] = Field(default_factory=list)
    model_usage: dict[str, Any] = Field(default_factory=dict)
    subagents: dict[str, dict[str, Any]] = Field(default_factory=dict)
    subagent_messages: list[dict[str, Any]] = Field(default_factory=list)
    pending_tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    pending_gate: dict[str, Any] = Field(default_factory=dict)
    claim_submissions: list[dict[str, Any]] = Field(default_factory=list)
    judge_feedback: list[dict[str, Any]] = Field(default_factory=list)
    phase_label: str = "observe"
    turn_index: int = 0
    budget: dict[str, Any] = Field(default_factory=dict)
    loop_condition: str = ""
    terminal_status: str = ""


@dataclass(frozen=True)
class HostTargetLoopResult:
    status: Literal[
        "finished",
        "waiting_gate",
        "budget_exhausted",
        "waiting_subagent",
        "cancelled",
        "failed",
    ]
    state: HostTargetLoopState
    reason: str = ""


ModelTurnCallback = Callable[
    [HostTargetLoopState],
    Mapping[str, Any],
]
ToolBatchCallback = Callable[
    [tuple[dict[str, Any], ...], HostTargetLoopState],
    Iterable[Mapping[str, Any]],
]
ClaimJudgeCallback = Callable[
    [tuple[dict[str, Any], ...], HostTargetLoopState],
    Iterable[Mapping[str, Any]],
]
CheckpointCallback = Callable[[HostTargetLoopState, str], None]


class HostTargetLoopRunner:
    """LangGraph runtime for one persistent Host target session.

    Model, Tool Gateway, Judge and checkpoint authority remain injected ports.
    The graph owns lifecycle routing; one runner can have at most one active
    invocation for a Host run.
    """

    def __init__(
        self,
        *,
        model_turn: ModelTurnCallback,
        execute_tools: ToolBatchCallback,
        verify_claims: ClaimJudgeCallback,
        max_turns: int = 32,
        checkpoint: CheckpointCallback | None = None,
        cancellation: ExecutionCancellation | None = None,
        checkpointer: Any | None = None,
    ) -> None:
        self.model_turn = model_turn
        self.execute_tools = execute_tools
        self.verify_claims = verify_claims
        self.max_turns = max(1, int(max_turns))
        self.checkpoint = checkpoint
        self.cancellation = cancellation or ExecutionCancellation()
        self.graph = self._compile_graph(checkpointer)
        self._checkpointer = checkpointer
        self._run_lock = threading.RLock()
        self._active = False
        self._last_state: HostTargetLoopState | None = None

    def run(self, initial: HostTargetLoopState) -> HostTargetLoopResult:
        state = initial.model_copy(deep=True)
        terminal = self._terminal_result(state)
        if terminal is not None:
            return terminal
        with self._run_lock:
            if self._active:
                return HostTargetLoopResult(
                    status="failed",
                    state=state,
                    reason="host_target_loop_already_active",
                )
            with _HOST_TARGET_OWNERSHIP_LOCK:
                if state.host_run_id in _ACTIVE_HOST_TARGET_RUNS:
                    return HostTargetLoopResult(
                        status="failed",
                        state=state,
                        reason="host_run_already_has_active_runner",
                    )
                _ACTIVE_HOST_TARGET_RUNS.add(state.host_run_id)
            self._active = True
            self._last_state = state
        try:
            graph_input = state.model_dump(mode="json")
            config = {"configurable": {"thread_id": state.host_run_id}}
            result = self.graph.invoke(graph_input, config=config)
            state = HostTargetLoopState.model_validate(dict(result or {}))
            self._last_state = state
            terminal = self._terminal_result(state)
            if terminal is not None:
                return terminal
            return HostTargetLoopResult(
                status="failed",
                state=state,
                reason="host_target_loop_stopped_without_terminal_state",
            )
        except Exception as exc:  # noqa: BLE001 - surfaced as loop failure
            state = self._last_state or state
            if isinstance(exc, ExecutionCancelledError):
                return self._cancelled_result(state, exc)
            if isinstance(exc, ValueError):
                return HostTargetLoopResult(
                    status="failed",
                    state=state,
                    reason=str(exc),
                )
            return HostTargetLoopResult(
                status="failed",
                state=state,
                reason=f"host_target_loop_failed:{type(exc).__name__}:{exc}",
            )
        finally:
            with self._run_lock:
                self._active = False
                with _HOST_TARGET_OWNERSHIP_LOCK:
                    _ACTIVE_HOST_TARGET_RUNS.discard(state.host_run_id)

    def _compile_graph(self, checkpointer: Any | None) -> Any:
        try:
            from langgraph.graph import END, START, StateGraph
        except ImportError as exc:  # pragma: no cover - dependency guard
            raise RuntimeError(
                "LangGraph is required for the persistent Host target loop"
            ) from exc

        graph = StateGraph(HostTargetLoopState)
        graph.add_node(INITIALIZE, self._initialize_node)
        graph.add_node(AGENT_TURN, self._agent_turn_node)
        graph.add_node(TOOL_ACTIONS, self._tool_actions_node)
        graph.add_node(HUMAN_GATE, self._human_gate_node)
        graph.add_node(VERIFY_CLAIMS, self._verify_claims_node)
        graph.add_node(FINISH, self._finish_node)
        graph.add_node("budget_exhausted", self._budget_node)
        graph.add_node("cancelled", self._cancelled_node)
        graph.add_edge(START, INITIALIZE)
        graph.add_conditional_edges(
            INITIALIZE,
            self._route_from_initialize,
            {AGENT_TURN: AGENT_TURN, "budget_exhausted": "budget_exhausted"},
        )
        graph.add_conditional_edges(
            AGENT_TURN,
            self._route_from_agent_turn,
            {
                TOOL_ACTIONS: TOOL_ACTIONS,
                HUMAN_GATE: HUMAN_GATE,
                VERIFY_CLAIMS: VERIFY_CLAIMS,
                FINISH: FINISH,
                "budget_exhausted": "budget_exhausted",
            },
        )
        graph.add_conditional_edges(
            TOOL_ACTIONS,
            self._route_to_next_turn,
            {
                AGENT_TURN: AGENT_TURN,
                "budget_exhausted": "budget_exhausted",
                "waiting_subagent": END,
            },
        )
        graph.add_edge(HUMAN_GATE, END)
        graph.add_conditional_edges(
            VERIFY_CLAIMS,
            self._route_to_next_turn,
            {AGENT_TURN: AGENT_TURN, "budget_exhausted": "budget_exhausted"},
        )
        graph.add_edge(FINISH, END)
        graph.add_edge("budget_exhausted", END)
        graph.add_edge("cancelled", END)
        return graph.compile(checkpointer=checkpointer) if checkpointer else graph.compile()

    def _initialize_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        self._remember(state)
        self._save_checkpoint(state, INITIALIZE)
        return state.model_dump(mode="json")

    def _agent_turn_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        self._remember(state)
        self.cancellation.raise_if_cancelled()
        if state.loop_condition:
            return state.model_dump(mode="json")
        state, _compaction = compact_host_target_transcript(state)
        self._remember(state)
        turn = dict(self.model_turn(state) or {})
        self.cancellation.raise_if_cancelled()
        update, _condition = validate_agent_decision_turn(state, turn)
        self._remember(update)
        self._save_checkpoint(update, AGENT_TURN)
        return update.model_dump(mode="json")

    def _tool_actions_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        self._remember(state)
        self.cancellation.raise_if_cancelled()
        results = tuple(
            dict(row)
            for row in self.execute_tools(
                tuple(state.pending_tool_calls),
                state,
            )
            if isinstance(row, Mapping)
        )
        update = state.model_copy(deep=True)
        update.recent_results.extend(results)
        for result in results:
            update.transcript.append(_tool_transcript_message(result))
            _merge_subagent_result(update, result)
        update.evidence_refs.extend(
            dict.fromkeys(
                evidence_ref
                for result in results
                for evidence_ref in _string_values(
                    result.get("evidence_refs")
                    or result.get("evidence_ref")
                )
            )
        )
        for result in results:
            for record in result.get("evidence_records") or ():
                if not isinstance(record, Mapping):
                    continue
                evidence_id = str(
                    record.get("evidence_id") or record.get("id") or ""
                ).strip()
                if evidence_id:
                    update.evidence_index[evidence_id] = dict(record)
            if str(result.get("tool_id") or "") == "resource_read":
                arguments = (
                    result.get("request_arguments")
                    if isinstance(result.get("request_arguments"), Mapping)
                    else {}
                )
                uri = str(arguments.get("uri") or "").strip()
                for record in update.evidence_index.values():
                    artifact_uri = str(record.get("artifact_uri") or "").strip()
                    if artifact_uri and (
                        artifact_uri == uri
                        or (uri and artifact_uri.endswith(uri))
                    ):
                        record["agent_read"] = True
        update.pending_tool_calls = []
        update.loop_condition = ""
        if any(str(result.get("status") or "") == "waiting_agent" for result in results):
            update.loop_condition = "waiting_subagent"
        self._remember(update)
        # Preserve real observations even when cancellation arrived immediately
        # after the gateway returned.
        self.cancellation.raise_if_cancelled()
        self._save_checkpoint(update, TOOL_ACTIONS)
        return update.model_dump(mode="json")

    def _human_gate_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        update = state.model_copy(deep=True)
        update.loop_condition = HUMAN_GATE
        self._remember(update)
        self._save_checkpoint(update, HUMAN_GATE)
        return update.model_dump(mode="json")

    def _verify_claims_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        self._remember(state)
        self.cancellation.raise_if_cancelled()
        verdicts = tuple(
            dict(row)
            for row in self.verify_claims(
                tuple(state.claim_submissions),
                state,
            )
            if isinstance(row, Mapping)
        )
        if not verdicts:
            raise ValueError("claim_judge_returned_no_verdict")
        update = state.model_copy(deep=True)
        update.judge_feedback.extend(verdicts)
        update.transcript.append(
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "kind": "judge_feedback",
                        "verdicts": _compact_verdicts(verdicts),
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            }
        )
        submitted_obligations = {
            str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip()
            for claim in update.claim_submissions
        }
        judged_obligations: set[str] = set()
        for verdict in verdicts:
            obligation_id = str(
                verdict.get("obligation_id")
                or verdict.get("obligation_ref")
                or ""
            ).strip()
            status = str(
                verdict.get("status") or verdict.get("verdict") or ""
            ).strip()
            if not obligation_id or status not in {
                "accepted",
                "refuted",
                "inconclusive",
                "not_attempted",
                "needs_evidence",
            }:
                raise ValueError("claim_judge_contract_invalid")
            if obligation_id not in update.obligations:
                raise ValueError(
                    f"claim_judge_unknown_obligation:{obligation_id}"
                )
            row = update.obligations[obligation_id]
            row["status"] = status
            row["evidence_refs"] = _string_values(
                verdict.get("evidence_refs")
                or verdict.get("evidence_ref")
            )
            row["missing"] = _string_values(verdict.get("missing"))
            row["reason"] = str(verdict.get("reason") or "")
            row["retry_open"] = status == "needs_evidence"
            judged_obligations.add(obligation_id)
        if (
            not submitted_obligations
            or "" in submitted_obligations
            or not submitted_obligations.issubset(judged_obligations)
        ):
            raise ValueError("claim_judge_did_not_cover_every_submission")
        update.claim_submissions = []
        update.loop_condition = ""
        self._remember(update)
        self.cancellation.raise_if_cancelled()
        self._save_checkpoint(update, VERIFY_CLAIMS)
        return update.model_dump(mode="json")

    def _finish_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        update = state.model_copy(deep=True)
        update.terminal_status = "finished"
        update.loop_condition = ""
        self._remember(update)
        self._save_checkpoint(update, FINISH)
        return update.model_dump(mode="json")

    def _budget_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        update = state.model_copy(deep=True)
        update.terminal_status = "budget_exhausted"
        update.loop_condition = ""
        self._remember(update)
        self._save_checkpoint(update, "budget_exhausted")
        return update.model_dump(mode="json")

    def _cancelled_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        update = state.model_copy(deep=True)
        update.terminal_status = "cancelled"
        update.loop_condition = ""
        return update.model_dump(mode="json")

    def _route_from_initialize(self, state: HostTargetLoopState) -> str:
        if state.turn_index >= self.max_turns and not state.loop_condition:
            return "budget_exhausted"
        return AGENT_TURN

    def _route_from_agent_turn(self, state: HostTargetLoopState) -> str:
        if state.loop_condition == "execute_tools":
            return TOOL_ACTIONS
        if state.loop_condition == HUMAN_GATE:
            return HUMAN_GATE
        if state.loop_condition == VERIFY_CLAIMS:
            return VERIFY_CLAIMS
        if state.loop_condition == FINISH:
            return FINISH
        if state.turn_index >= self.max_turns:
            return "budget_exhausted"
        raise ValueError(
            f"Host target loop has no route for condition {state.loop_condition!r}"
        )

    def _route_to_next_turn(self, state: HostTargetLoopState) -> str:
        if state.loop_condition == "waiting_subagent":
            return "waiting_subagent"
        if state.turn_index >= self.max_turns and not state.loop_condition:
            return "budget_exhausted"
        return AGENT_TURN

    def _remember(self, state: HostTargetLoopState) -> None:
        self._last_state = state.model_copy(deep=True)

    def _terminal_result(
        self,
        state: HostTargetLoopState,
    ) -> HostTargetLoopResult | None:
        if state.terminal_status == "finished":
            return HostTargetLoopResult(status="finished", state=state)
        if state.terminal_status == "cancelled":
            return HostTargetLoopResult(
                status="cancelled",
                state=state,
                reason="execution_cancelled",
            )
        if state.terminal_status == "budget_exhausted":
            return HostTargetLoopResult(
                status="budget_exhausted",
                state=state,
                reason="max_turns_exhausted",
            )
        if state.loop_condition == "waiting_subagent":
            return HostTargetLoopResult(
                status="waiting_subagent",
                state=state,
                reason="subagent_wait",
            )
        if state.loop_condition == HUMAN_GATE and state.pending_gate:
            return HostTargetLoopResult(
                status="waiting_gate",
                state=state,
                reason="human_gate_pending",
            )
        return None

    def _save_checkpoint(self, state: HostTargetLoopState, node_id: str) -> None:
        if self.checkpoint is None:
            return
        self.checkpoint(state.model_copy(deep=True), node_id)

    def _cancelled_result(
        self,
        state: HostTargetLoopState,
        exc: ExecutionCancelledError,
    ) -> HostTargetLoopResult:
        state.terminal_status = "cancelled"
        state.loop_condition = ""
        try:
            self._save_checkpoint(state, "cancelled")
            if self._checkpointer is not None:
                self.graph.update_state(
                    {"configurable": {"thread_id": state.host_run_id}},
                    state.model_dump(mode="json"),
                    as_node="cancelled",
                )
        except Exception as checkpoint_exc:  # noqa: BLE001
            return HostTargetLoopResult(
                status="failed",
                state=state,
                reason=(
                    f"cancellation_checkpoint_failed:"
                    f"{type(checkpoint_exc).__name__}:{checkpoint_exc}"
                ),
            )
        return HostTargetLoopResult(
            status="cancelled",
            state=state,
            reason=str(exc) or "execution_cancelled",
        )


def _string_values(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        values = (value,)
    elif isinstance(value, Mapping):
        values = tuple(value.values())
    elif isinstance(value, Iterable):
        values = tuple(value)
    else:
        values = (value,)
    return [str(item).strip() for item in values if str(item).strip()]


def compact_host_target_transcript(
    state: HostTargetLoopState,
    *,
    max_chars: int | None = None,
    compact_to_ratio: float = 0.6,
    keep_recent_messages: int = 12,
) -> tuple[HostTargetLoopState, dict[str, Any]]:
    """Compact a long target transcript once, preserving the durable workboard."""

    configured = int(state.budget.get("transcript_max_chars") or 0)
    ceiling = max(8_000, int(max_chars or configured or 120_000))
    transcript_chars = _transcript_chars(state.transcript)
    if transcript_chars <= ceiling:
        return state, {
            "compacted": False,
            "transcript_chars": transcript_chars,
            "ceiling_chars": ceiling,
        }
    target_chars = max(2_000, int(ceiling * min(0.9, max(0.2, compact_to_ratio))))
    keep: list[dict[str, Any]] = []
    used = 0
    for message in reversed(state.transcript):
        size = _message_chars(message)
        if keep and (used + size > target_chars or len(keep) >= keep_recent_messages):
            break
        keep.append(dict(message))
        used += size
    keep.reverse()
    omitted = max(0, len(state.transcript) - len(keep))
    summary = {
        "role": "user",
        "content": json.dumps(
            redact_secrets({
                "kind": "compacted_target_state",
                "notice": (
                    "Earlier target transcript was compacted. Continue from this "
                    "durable workboard; request artifacts again only when required."
                ),
                "hypotheses": state.hypotheses[:32],
                "obligations": list(state.obligations.values())[:48],
                "memory": state.memory[-24:],
                "project_memory": state.project_memory[:32],
                "evidence_refs": list(dict.fromkeys(state.evidence_refs))[:64],
                "recent_judge_feedback": _compact_verdicts(
                    tuple(state.judge_feedback[-8:])
                ),
                "omitted_transcript_messages": omitted,
            }),
            ensure_ascii=False,
            sort_keys=True,
        ),
    }
    update = state.model_copy(deep=True)
    update.transcript = [summary, *keep]
    report = {
        "compacted": True,
        "transcript_chars_before": transcript_chars,
        "transcript_chars_after": _transcript_chars(update.transcript),
        "omitted_messages": omitted,
        "kept_messages": len(keep),
        "ceiling_chars": ceiling,
        "target_chars": target_chars,
    }
    update.context_metrics.append({"kind": "transcript_compaction", **report})
    return update, report


def apply_host_subagent_message(
    state: HostTargetLoopState,
    message: Mapping[str, Any],
) -> HostTargetLoopState:
    """Deliver one child completion/message and wake the same parent loop."""

    update = state.model_copy(deep=True)
    row = dict(message)
    update.subagent_messages.append(row)
    agent_id = str(row.get("agent_id") or row.get("from_agent_id") or "").strip()
    child = update.subagents.get(agent_id)
    if child is not None:
        status = str(row.get("status") or row.get("agent_status") or "").strip()
        if status:
            child["status"] = status
        result = row.get("result")
        if isinstance(result, Mapping):
            child["result"] = dict(result)
        child["evidence_refs"] = _string_values(
            row.get("evidence_refs") or child.get("evidence_refs")
        )
    if update.loop_condition == "waiting_subagent":
        update.loop_condition = ""
    return update


def _tool_transcript_message(result: Mapping[str, Any]) -> dict[str, Any]:
    content = json.dumps(
        redact_secrets({
            "kind": "tool_result",
            "tool_id": str(result.get("tool_id") or ""),
            "status": str(result.get("status") or ""),
            "summary": _bounded_text(
                result.get("payload") or result.get("error") or "",
                limit=4_000,
            ),
            "evidence_refs": _string_values(result.get("evidence_refs"))[:24],
            "artifact_refs": dict(result.get("artifact_refs") or {}),
            "envelope_id": str(result.get("envelope_id") or ""),
        }),
        ensure_ascii=False,
        sort_keys=True,
    )
    message = {"role": "tool", "content": content}
    call_id = str(result.get("call_id") or "").strip()
    if call_id:
        message["tool_call_id"] = call_id
    return message


def _merge_subagent_result(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    tool_id = str(result.get("tool_id") or "")
    arguments = (
        result.get("request_arguments")
        if isinstance(result.get("request_arguments"), Mapping)
        else {}
    )
    payload = result.get("payload") if isinstance(result.get("payload"), Mapping) else {}
    if tool_id == "agent_spawn":
        agent_id = str(payload.get("agent_id") or "").strip()
        obligation_id = str(arguments.get("obligation_id") or "").strip()
        if not agent_id:
            raise ValueError("agent_spawn_result_missing_agent_id")
        if not obligation_id:
            raise ValueError("agent_spawn_requires_obligation_id")
        if obligation_id not in state.obligations:
            raise ValueError(f"agent_spawn_unknown_obligation:{obligation_id}")
        state.subagents[agent_id] = {
            "agent_id": agent_id,
            "task_id": str(payload.get("task_id") or ""),
            "name": str(payload.get("name") or arguments.get("name") or ""),
            "profile": str(arguments.get("profile") or ""),
            "obligation_id": obligation_id,
            "evidence_contract": _string_values(arguments.get("evidence_contract")),
            "status": str(payload.get("status") or "running"),
            "result": {},
            "evidence_refs": [],
        }
        return
    if tool_id == "agent_send_message":
        target = str(
            payload.get("target_agent_id")
            or arguments.get("target_agent_id")
            or ""
        ).strip()
        if target:
            state.subagent_messages.append(
                {
                    "direction": "outbound",
                    "agent_id": target,
                    "message": str(arguments.get("message") or ""),
                    "message_type": str(arguments.get("message_type") or "information"),
                }
            )
        return
    if tool_id == "agent_wait":
        for message in payload.get("messages") or ():
            if isinstance(message, Mapping):
                state.subagent_messages.append(dict(message))
        return
    if tool_id in {"agent_finish", "agent_stop"}:
        target = str(
            payload.get("agent_id")
            or arguments.get("target_agent_id")
            or ""
        ).strip()
        child = state.subagents.get(target)
        if child is None:
            return
        child["status"] = "completed" if tool_id == "agent_finish" else "stopped"
        child["result"] = dict(payload)
        child["evidence_refs"] = _string_values(
            arguments.get("evidence_refs")
            or result.get("evidence_refs")
        )


def _compact_verdicts(
    verdicts: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for verdict in verdicts:
        rows.append(
            {
                "obligation_id": str(
                    verdict.get("obligation_id")
                    or verdict.get("obligation_ref")
                    or ""
                ),
                "status": str(
                    verdict.get("status") or verdict.get("verdict") or ""
                ),
                "missing": _string_values(verdict.get("missing"))[:16],
                "reason": _bounded_text(verdict.get("reason") or "", limit=600),
                "evidence_refs": _string_values(
                    verdict.get("evidence_refs")
                    or verdict.get("evidence_ref")
                )[:24],
            }
        )
    return rows[:48]


def _transcript_chars(messages: Iterable[Mapping[str, Any]]) -> int:
    return sum(_message_chars(message) for message in messages)


def _message_chars(message: Mapping[str, Any]) -> int:
    return len(json.dumps(dict(message), ensure_ascii=False, default=str))


def _bounded_text(value: Any, *, limit: int) -> str:
    if isinstance(value, str):
        text = value
    else:
        text = json.dumps(value, ensure_ascii=False, default=str)
    if len(text) <= limit:
        return text
    return text[: limit - 15].rstrip() + " ...[truncated]"


def _merge_model_usage(
    current: Mapping[str, Any],
    usage: Mapping[str, Any],
) -> dict[str, Any]:
    def number(*keys: str) -> int:
        for key in keys:
            value = usage.get(key)
            if isinstance(value, (int, float)):
                return int(value)
        return 0

    prompt = number("prompt_tokens", "input_tokens")
    cached = number(
        "cached_prompt_tokens",
        "cached_tokens",
        "cached_input_tokens",
        "prompt_cache_hit_tokens",
    )
    uncached = number(
        "uncached_prompt_tokens",
        "uncached_tokens",
        "uncached_input_tokens",
        "prompt_cache_miss_tokens",
    )
    if not uncached and prompt:
        uncached = max(0, prompt - cached)
    completion = number("completion_tokens", "output_tokens")
    cost = usage.get("cost_usd")
    merged = {
        "calls": int(current.get("calls") or 0) + 1,
        "prompt_tokens": int(current.get("prompt_tokens") or 0) + prompt,
        "cached_prompt_tokens": int(current.get("cached_prompt_tokens") or 0) + cached,
        "uncached_prompt_tokens": int(current.get("uncached_prompt_tokens") or 0) + uncached,
        "completion_tokens": int(current.get("completion_tokens") or 0) + completion,
        "cost_usd": round(float(current.get("cost_usd") or 0.0) + float(cost or 0.0), 6),
    }
    total_prompt = merged["prompt_tokens"]
    merged["cache_hit_rate"] = (
        round(merged["cached_prompt_tokens"] / total_prompt, 4)
        if total_prompt
        else 0.0
    )
    return merged


def build_host_target_agent_loop_graph_spec() -> AgentGraphSpec:
    """Build the six-role lifecycle around one persistent Agent loop."""

    return ensure_graph_spec_valid(
        AgentGraphSpec(
            graph_id="netsec-v2-host-target-agent-loop",
            title="Host Target Session: persistent Agent loop + independent verification",
            entrypoint=INITIALIZE,
            terminal_nodes=(FINISH,),
            state_contract={
                "target": "The single approved Host target owned by this session.",
                "scope_snapshot_id": "Immutable authorization boundary.",
                "target_state": "Typed observed services, inputs, auth and technology state.",
                "hypotheses": "Model-authored falsifiable hypotheses.",
                "obligations": "Workboard keyed by obligation identity.",
                "evidence_refs": "Target-bound evidence index.",
                "evidence_index": "Canonical evidence records keyed by evidence id.",
                "recent_results": "Compact tool results with artifact readback handles.",
                "memory": "Durable facts and prior attempts for this target.",
                "project_memory": "Reviewable cross-mission project memory.",
                "transcript": "Append-only model conversation for this target session.",
                "context_metrics": "Prompt segment, compaction and cache/cost readings.",
                "model_usage": "Cumulative provider usage for this target session.",
                "subagents": "Model-delegated child Agents bound to target obligations.",
                "subagent_messages": "Structured child results and coordination messages.",
                "budget": "Turn, token, time, cost and tool-call budgets.",
                "pending_gate": "One unresolved human decision, if any.",
                "claim_submissions": "Claims awaiting independent judge verification.",
            },
            nodes=(
                AgentGraphNode(
                    node_id=INITIALIZE,
                    title="Initialize persistent target state",
                    kind="supervisor",
                    agent_role="host_pentest",
                    netsec_service="netsec_control_plane.host_session",
                    state_reads=("target", "scope_snapshot_id"),
                    state_writes=(
                        "target_state",
                        "obligations",
                        "evidence_refs",
                        "memory",
                    ),
                ),
                AgentGraphNode(
                    node_id=AGENT_TURN,
                    title="Agent plans, observes, hypothesizes and chooses capabilities",
                    kind="host_pentest_worker",
                    agent_role="host_pentest",
                    netsec_service="agent.core.orchestrator",
                    owns_tools=True,
                    owns_attack_tools=True,
                    state_reads=(
                        "target_state",
                        "hypotheses",
                        "obligations",
                        "evidence_refs",
                        "recent_results",
                        "memory",
                        "budget",
                    ),
                    state_writes=(
                        "hypotheses",
                        "obligations",
                        "memory",
                        "phase_label",
                        "pending_tool_calls",
                        "pending_gate",
                        "claim_submissions",
                    ),
                ),
                AgentGraphNode(
                    node_id=TOOL_ACTIONS,
                    title="Execute capability-directed tool batch",
                    kind="host_stage_worker",
                    agent_role="host_pentest",
                    netsec_service="netsec_control_plane.tool_gateway",
                    owns_tools=True,
                    owns_attack_tools=True,
                    state_reads=("pending_tool_calls", "target_state"),
                    state_writes=(
                        "recent_results",
                        "evidence_refs",
                        "evidence_index",
                    ),
                ),
                AgentGraphNode(
                    node_id=HUMAN_GATE,
                    title="Resolve boundedly one high-risk or scope decision",
                    kind="human_gate",
                    agent_role="host_pentest",
                    netsec_service="netsec_control_plane.action_requests",
                    state_reads=("pending_gate",),
                    state_writes=("pending_gate", "memory"),
                ),
                AgentGraphNode(
                    node_id=VERIFY_CLAIMS,
                    title="Independently verify submitted claims",
                    kind="evidence_worker",
                    agent_role="evidence_judge",
                    netsec_service="netsec_control_plane.host_evidence",
                    state_reads=(
                        "claim_submissions",
                        "obligations",
                        "evidence_refs",
                    ),
                    state_writes=("obligations", "judge_feedback"),
                ),
                AgentGraphNode(
                    node_id=FINISH,
                    title="Finish only when the target workboard is terminal",
                    kind="report_worker",
                    agent_role="report_writer",
                    netsec_service="netsec_control_plane.reporting",
                    state_reads=("obligations", "budget", "terminal_status"),
                    state_writes=("terminal_status",),
                ),
            ),
            edges=(
                AgentGraphEdge(
                    source=INITIALIZE,
                    target=AGENT_TURN,
                    framework_target="langgraph_edge",
                ),
                AgentGraphEdge(
                    source=AGENT_TURN,
                    target=TOOL_ACTIONS,
                    condition="execute_tools",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=AGENT_TURN,
                    target=HUMAN_GATE,
                    condition="request_gate",
                    framework_target="langgraph_conditional_edge",
                    gate="human_in_the_loop",
                ),
                AgentGraphEdge(
                    source=AGENT_TURN,
                    target=VERIFY_CLAIMS,
                    condition="submit_claims",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=AGENT_TURN,
                    target=FINISH,
                    condition="finish",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=TOOL_ACTIONS,
                    target=AGENT_TURN,
                    framework_target="langgraph_edge",
                ),
                AgentGraphEdge(
                    source=HUMAN_GATE,
                    target=AGENT_TURN,
                    condition="gate_resolved",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=HUMAN_GATE,
                    target=FINISH,
                    condition="operator_stopped",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=VERIFY_CLAIMS,
                    target=AGENT_TURN,
                    condition="evidence_needs_work",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=VERIFY_CLAIMS,
                    target=FINISH,
                    condition="claims_terminal",
                    framework_target="langgraph_conditional_edge",
                ),
            ),
            invariants=(
                "One Host run owns one target and one active Agent session.",
                "The Agent owns sequence, hypotheses, capability choice and claims.",
                "The platform owns scope, policy, evidence identity, budgets and persistence.",
                "Stage labels are projections; they never create new cognitive tasks.",
                "A claim is terminal only after independent verification.",
                "Finish is forbidden while required obligations remain open.",
            ),
            long_task_capabilities=(
                "global_state",
                "iterative_repair_loop",
                "checkpoint_resume",
                "fork_from_checkpoint",
                "human_in_the_loop_interrupts",
                "multi_agent_subgraphs",
                "context_compression",
                "knowledge_retrieval",
                "skill_loading_and_distillation",
                "native_tool_runtime_wrapped_as_langchain_tools",
                "external_mcp_connector_after_review",
            ),
            state_lanes=tuple(
                item.model_dump(mode="json") for item in default_state_lanes()
            ),
            human_interrupts=tuple(
                item.model_dump(mode="json") for item in default_human_interrupts()
            ),
            checkpoint_policy=default_checkpoint_policy().model_dump(mode="json"),
            metadata={
                "orchestration_framework": "LangGraph",
                "stage_boundary": "target_session_agent_loop",
                "loop_roles": [
                    INITIALIZE,
                    AGENT_TURN,
                    TOOL_ACTIONS,
                    HUMAN_GATE,
                    VERIFY_CLAIMS,
                    FINISH,
                ],
            },
        )
    )


def open_obligation_ids(state: HostTargetLoopState) -> tuple[str, ...]:
    return tuple(
        obligation_id
        for obligation_id, row in state.obligations.items()
        if str(row.get("status") or "pending") not in {
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
        }
        or bool(row.get("retry_open"))
    )


def validate_agent_decision_turn(
    state: HostTargetLoopState,
    turn: dict[str, Any],
) -> tuple[HostTargetLoopState, str]:
    """Apply one model-authored turn and return the next loop condition."""

    decision = str(turn.get("decision") or "").strip()
    if decision not in {
        "execute_tools",
        "request_gate",
        "submit_claims",
        "finish",
    }:
        raise ValueError(f"unknown Host Agent decision {decision!r}")

    update = state.model_copy(deep=True)
    update.turn_index += 1
    update.phase_label = str(turn.get("phase_label") or update.phase_label)
    update.pending_tool_calls = []
    update.pending_gate = {}
    update.claim_submissions = []
    update.loop_condition = decision
    if decision == "submit_claims":
        update.loop_condition = VERIFY_CLAIMS
    elif decision == "request_gate":
        update.loop_condition = HUMAN_GATE
    elif decision == "finish":
        update.loop_condition = FINISH

    for row in turn.get("hypothesis_updates") or ():
        if isinstance(row, dict) and str(row.get("id") or "").strip():
            update.hypotheses.append(dict(row))
    for row in turn.get("obligation_updates") or ():
        if not isinstance(row, dict):
            continue
        obligation_id = str(row.get("id") or row.get("obligation_id") or "").strip()
        if obligation_id:
            existing = update.obligations.get(obligation_id, {})
            current_status = str(existing.get("status") or "").strip().lower()
            proposed_status = str(row.get("status") or "").strip().lower()
            if current_status in _JUDGE_ONLY_OBLIGATION_STATUSES:
                raise ValueError(
                    f"obligation_terminal_state_is_judge_owned:{obligation_id}"
                )
            if (
                proposed_status in _JUDGE_ONLY_OBLIGATION_STATUSES
                or proposed_status not in _MODEL_OBLIGATION_STATUSES
            ):
                raise ValueError(
                    f"obligation_status_requires_judge:{obligation_id}:{proposed_status or '<empty>'}"
                )
            update.obligations[obligation_id] = {
                **existing,
                **dict(row),
            }
    for row in turn.get("memory_updates") or ():
        if isinstance(row, dict):
            update.memory.append(dict(row))

    if decision == "execute_tools":
        tool_calls: list[dict[str, Any]] = []
        for index, row in enumerate(turn.get("tool_calls") or ()):
            if not isinstance(row, dict):
                continue
            call = dict(row)
            call["call_id"] = (
                str(call.get("call_id") or call.get("id") or "").strip()
                or f"host-call-{update.turn_index}-{index + 1}"
            )
            tool_calls.append(call)
        if not tool_calls:
            raise ValueError("execute_tools requires at least one tool call")
        update.pending_tool_calls = tool_calls
    elif decision == "request_gate":
        gate = turn.get("pending_gate")
        if not isinstance(gate, dict) or not gate:
            raise ValueError("request_gate requires pending_gate")
        update.pending_gate = dict(gate)
    elif decision == "submit_claims":
        claims = [
            dict(row)
            for row in (turn.get("claim_submissions") or ())
            if isinstance(row, dict)
        ]
        if not claims:
            raise ValueError("submit_claims requires at least one claim")
        update.claim_submissions = claims
    elif decision == "finish" and open_obligation_ids(update):
        raise ValueError("finish is forbidden while required obligations remain open")
    prompt_context = turn.get("_host_target_context_message")
    if isinstance(prompt_context, Mapping):
        update.transcript.append(dict(prompt_context))
    prompt_metrics = turn.get("_host_target_prompt_metrics")
    if isinstance(prompt_metrics, Mapping):
        update.context_metrics.append(dict(prompt_metrics))
    model_usage = turn.get("_host_target_model_usage") or turn.get("usage")
    if isinstance(model_usage, Mapping):
        update.model_usage = _merge_model_usage(update.model_usage, model_usage)
    public_turn = {
        key: value
        for key, value in turn.items()
        if not str(key).startswith("_host_target_")
    }
    assistant_message = {
        "role": "assistant",
        "content": _bounded_text(redact_secrets(public_turn), limit=12_000),
    }
    if decision == "execute_tools":
        # Provider protocols require each tool-role result to answer an
        # assistant tool call with the same id.  Keeping only the JSON
        # decision text made the following tool rows invalid on the next
        # request (DeepSeek rejects them with HTTP 400).
        assistant_message["tool_calls"] = provider_tool_calls(
            update.pending_tool_calls
        )
    update.transcript.append(assistant_message)
    return update, decision


def provider_tool_calls(calls: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Convert loop calls to the provider's paired assistant tool-call shape."""

    rows: list[dict[str, Any]] = []
    for call in calls:
        call_id = str(call.get("call_id") or call.get("id") or "").strip()
        tool_id = str(call.get("tool_id") or "").strip()
        if not call_id or not tool_id:
            raise ValueError("provider_tool_call_requires_call_id_and_tool_id")
        arguments = call.get("arguments")
        rows.append(
            {
                "id": call_id,
                "type": "function",
                "function": {
                    "name": provider_tool_function_name(tool_id),
                    "arguments": (
                        arguments
                        if isinstance(arguments, str)
                        else json.dumps(arguments or {}, ensure_ascii=False, default=str)
                    ),
                },
            }
        )
    return rows
