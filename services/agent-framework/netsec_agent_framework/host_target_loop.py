"""Persistent Host target-session contracts.

This module defines the target-level Agent loop that replaces staged cognition.
It is intentionally independent from the current Host stage graph so it can be
validated as a shadow path before activation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Literal, Mapping

from pydantic import BaseModel, Field

from .graph_consistency import ensure_graph_spec_valid
from .models import AgentGraphEdge, AgentGraphNode, AgentGraphSpec
from .state import (
    default_checkpoint_policy,
    default_human_interrupts,
    default_state_lanes,
)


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
    recent_results: list[dict[str, Any]] = Field(default_factory=list)
    memory: list[dict[str, Any]] = Field(default_factory=list)
    pending_tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    pending_gate: dict[str, Any] = Field(default_factory=dict)
    claim_submissions: list[dict[str, Any]] = Field(default_factory=list)
    judge_feedback: list[dict[str, Any]] = Field(default_factory=list)
    phase_label: str = "observe"
    turn_index: int = 0
    budget: dict[str, Any] = Field(default_factory=dict)
    terminal_status: str = ""


@dataclass(frozen=True)
class HostTargetLoopResult:
    status: Literal[
        "finished",
        "waiting_gate",
        "budget_exhausted",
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


class HostTargetLoopRunner:
    """Shadow runner for the persistent target loop.

    Callbacks are injected until the real Tool Gateway, model provider and
    Evidence Judge adapters are wired.  Every state transition still uses the
    product contracts above.
    """

    def __init__(
        self,
        *,
        model_turn: ModelTurnCallback,
        execute_tools: ToolBatchCallback,
        verify_claims: ClaimJudgeCallback,
        max_turns: int = 32,
    ) -> None:
        self.model_turn = model_turn
        self.execute_tools = execute_tools
        self.verify_claims = verify_claims
        self.max_turns = max(1, int(max_turns))

    def run(self, initial: HostTargetLoopState) -> HostTargetLoopResult:
        state = initial.model_copy(deep=True)
        while state.turn_index < self.max_turns:
            try:
                turn = dict(self.model_turn(state) or {})
                state, condition = validate_agent_decision_turn(state, turn)
            except Exception as exc:  # noqa: BLE001 - surfaced as loop failure
                return HostTargetLoopResult(
                    status="failed",
                    state=state,
                    reason=f"agent_turn_invalid:{type(exc).__name__}:{exc}",
                )

            if condition == "execute_tools":
                try:
                    results = tuple(
                        dict(row)
                        for row in self.execute_tools(
                            tuple(state.pending_tool_calls),
                            state,
                        )
                        if isinstance(row, Mapping)
                    )
                except Exception as exc:  # noqa: BLE001
                    return HostTargetLoopResult(
                        status="failed",
                        state=state,
                        reason=f"tool_batch_failed:{type(exc).__name__}:{exc}",
                    )
                state.recent_results.extend(results)
                state.evidence_refs.extend(
                    dict.fromkeys(
                        evidence_ref
                        for result in results
                        for evidence_ref in _string_values(
                            result.get("evidence_refs")
                            or result.get("evidence_ref")
                        )
                    )
                )
                state.pending_tool_calls = []
                continue

            if condition == "request_gate":
                return HostTargetLoopResult(
                    status="waiting_gate",
                    state=state,
                    reason="human_gate_pending",
                )

            if condition == "submit_claims":
                try:
                    verdicts = tuple(
                        dict(row)
                        for row in self.verify_claims(
                            tuple(state.claim_submissions),
                            state,
                        )
                        if isinstance(row, Mapping)
                    )
                except Exception as exc:  # noqa: BLE001
                    return HostTargetLoopResult(
                        status="failed",
                        state=state,
                        reason=f"claim_judge_failed:{type(exc).__name__}:{exc}",
                    )
                if not verdicts:
                    return HostTargetLoopResult(
                        status="failed",
                        state=state,
                        reason="claim_judge_returned_no_verdict",
                    )
                state.judge_feedback.extend(verdicts)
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
                        return HostTargetLoopResult(
                            status="failed",
                            state=state,
                            reason="claim_judge_contract_invalid",
                        )
                    row = state.obligations.setdefault(
                        obligation_id,
                        {"id": obligation_id, "status": "pending"},
                    )
                    row["status"] = status
                    row["evidence_refs"] = _string_values(
                        verdict.get("evidence_refs")
                        or verdict.get("evidence_ref")
                    )
                    row["missing"] = _string_values(verdict.get("missing"))
                    row["reason"] = str(verdict.get("reason") or "")
                    row["retry_open"] = status == "needs_evidence"
                state.claim_submissions = []
                continue

            if condition == "finish":
                state.terminal_status = "finished"
                return HostTargetLoopResult(
                    status="finished",
                    state=state,
                )

        state.terminal_status = "budget_exhausted"
        return HostTargetLoopResult(
            status="budget_exhausted",
            state=state,
            reason="max_turns_exhausted",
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
                "recent_results": "Compact tool results with artifact readback handles.",
                "memory": "Durable facts and prior attempts for this target.",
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
                    state_writes=("recent_results", "evidence_refs"),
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

    for row in turn.get("hypothesis_updates") or ():
        if isinstance(row, dict) and str(row.get("id") or "").strip():
            update.hypotheses.append(dict(row))
    for row in turn.get("obligation_updates") or ():
        if not isinstance(row, dict):
            continue
        obligation_id = str(row.get("id") or row.get("obligation_id") or "").strip()
        if obligation_id:
            update.obligations[obligation_id] = {
                **update.obligations.get(obligation_id, {}),
                **dict(row),
            }
    for row in turn.get("memory_updates") or ():
        if isinstance(row, dict):
            update.memory.append(dict(row))

    if decision == "execute_tools":
        tool_calls = [
            dict(row)
            for row in (turn.get("tool_calls") or ())
            if isinstance(row, dict)
        ]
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
    return update, decision
