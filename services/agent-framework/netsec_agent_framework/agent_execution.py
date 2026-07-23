from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .models import AgentGraphNode


ToolReadMode = Literal["head", "tail", "range", "grep", "jsonpath", "full"]


class AgentExecutionResourceReadIntent(BaseModel):
    """A narrow, model-visible request to inspect deferred raw output later."""

    model_config = ConfigDict(extra="forbid")

    uri: str
    mode: ToolReadMode = "head"
    query: str = ""
    reason: str = ""
    max_chars: int = Field(default=8000, ge=1, le=200_000)
    expected_hash: str = ""


class AgentExecutionToolIntent(BaseModel):
    """A tool capability hint for a node-level LLM tool loop.

    This is intentionally an intent, not a fixed command.  The model can still
    use tool_search/tool_detail before choosing concrete adapters.
    """

    model_config = ConfigDict(extra="forbid")

    tool_id: str
    source: str = ""
    tool_interface: str = ""
    risk_level: str = ""
    phase: str = ""
    intent: str = ""
    required: bool = False
    requires_human_gate: bool = False
    argument_hints: dict[str, Any] = Field(default_factory=dict)


class AgentExecutionOutputContract(BaseModel):
    """Expected structured outputs from one LLM/tool-loop node."""

    model_config = ConfigDict(extra="forbid")

    key: str
    description: str
    refs_field: str = ""
    required: bool = False
    evidence_level: str = ""


class AgentNodeExecutionEnvelope(BaseModel):
    """Production-facing execution packet for a LangGraph Agent node.

    LangGraph owns state routing; LangChain/tool adapters own the callable
    function surface; NetSec owns scope, evidence, artifact and recovery
    contracts.  This envelope is the bridge consumed by a real LLM tool loop.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_node_execution_envelope/1"] = "netsec.agent_node_execution_envelope/1"
    execution_id: str
    engagement_id: str
    run_id: str = ""
    target_asset_id: str = ""
    target: str = ""
    node_id: str
    node_title: str = ""
    agent_role: str = "host_pentest"
    node_phase: str = ""
    risk_mode: str = ""
    autonomy_mode: str = ""
    reasoning_patterns: tuple[str, ...] = Field(default_factory=tuple)
    objective: str
    system_prompt: str = ""
    task_prompt: str = ""
    response_contract: dict[str, Any] = Field(default_factory=dict)
    context_refs: dict[str, Any] = Field(default_factory=dict)
    resource_read_plan: tuple[AgentExecutionResourceReadIntent, ...] = Field(default_factory=tuple)
    tool_intents: tuple[AgentExecutionToolIntent, ...] = Field(default_factory=tuple)
    expected_outputs: tuple[AgentExecutionOutputContract, ...] = Field(default_factory=tuple)
    evidence_requirements: tuple[str, ...] = Field(default_factory=tuple)
    success_criteria: tuple[str, ...] = Field(default_factory=tuple)
    failure_categories: tuple[str, ...] = Field(default_factory=tuple)
    reflection_policy: dict[str, Any] = Field(default_factory=dict)
    judge_policy: dict[str, Any] = Field(default_factory=dict)
    tool_loop_policy: dict[str, Any] = Field(default_factory=dict)
    budget: dict[str, int | str | bool] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentNodeObservationFeedback(BaseModel):
    """Compact post-node feedback used by reflection and Evidence Judge."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_node_observation_feedback/1"] = "netsec.agent_node_observation_feedback/1"
    feedback_id: str
    execution_id: str
    node_id: str
    status: str
    summary: str
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    tool_result_envelope_refs: tuple[str, ...] = Field(default_factory=tuple)
    tool_result_resource_refs: tuple[str, ...] = Field(default_factory=tuple)
    stale_or_superseded_refs: tuple[str, ...] = Field(default_factory=tuple)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    failure_category: str = ""
    failure_class: str = ""
    repair_actions: tuple[str, ...] = Field(default_factory=tuple)
    reflection_required: bool = False
    judge_required: bool = False
    next_action: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def build_host_node_execution_envelope(
    *,
    node: AgentGraphNode,
    state: Any,
    objective: str = "",
    context_plan_summary: dict[str, Any] | None = None,
    framework_context_assembly_summary: dict[str, Any] | None = None,
    tool_catalog: dict[str, Any] | None = None,
    task_metadata: dict[str, Any] | None = None,
) -> AgentNodeExecutionEnvelope:
    """Build a mature LLM tool-loop packet for one Host-stage node.

    The function does not decide the exploit path.  It gives the model a
    bounded execution contract: which state refs are pinned, which artifacts are
    deferred, how to read exact output, what evidence level is expected, and
    when reflection/judge must be invoked.
    """

    context_plan = context_plan_summary or {}
    framework_summary = framework_context_assembly_summary or {}
    metadata = task_metadata or {}
    node_id = node.node_id
    resource_refs = _strings(getattr(state, "tool_result_resource_refs", ()), limit=16)
    envelope_refs = _strings(getattr(state, "tool_result_envelope_refs", ()), limit=24)
    evidence_refs = _strings(getattr(state, "evidence_refs", ()), limit=24)
    stale_refs = _stale_or_superseded_tool_refs(getattr(state, "metadata", {}) or {})
    response_contract = {
        "format": "json",
        "required_top_level_keys": [
            "thought_summary",
            "chosen_action",
            "tool_calls",
            "observation_updates",
            "evidence_judgements",
            "failure_attribution",
            "repair_actions",
            "stop_reason",
        ],
        "evidence_rule": (
            "Return evidence_judgements only for target-bound callback/readback/session/before-after proof. "
            "Keep attempted, candidate, L3, Command Primitive, L4 and L5 separate."
        ),
        "tool_result_rule": (
            "Treat ToolResultEnvelope as observation context. Use resource_read for exact raw output before citing "
            "a detail that is absent from the compact facts."
        ),
    }
    envelope = AgentNodeExecutionEnvelope(
        execution_id=_stable_id(
            "host-node-exec",
            getattr(state, "engagement_id", ""),
            getattr(state, "host_run_id", ""),
            node_id,
            getattr(state, "metadata", {}).get("context_fingerprint", "") if isinstance(getattr(state, "metadata", {}), dict) else "",
            objective,
        ),
        engagement_id=str(getattr(state, "engagement_id", "") or ""),
        run_id=str(getattr(state, "host_run_id", "") or ""),
        target_asset_id=str(getattr(state, "target_asset_id", "") or ""),
        target=str(getattr(state, "target", "") or ""),
        node_id=node_id,
        node_title=node.title,
        agent_role=node.agent_role or "host_pentest",
        node_phase=node_id,
        risk_mode=str(getattr(state, "risk_mode", "") or ""),
        autonomy_mode=str(getattr(state, "autonomy_mode", "") or ""),
        reasoning_patterns=_reasoning_patterns(node_id),
        objective=objective or _node_objective(node_id, state),
        system_prompt=_compact_text(_framework_prompt(framework_summary, "system_prompt_preview"), 5000),
        task_prompt=_host_node_task_prompt(
            node_id=node_id,
            state=state,
            base_prompt=_framework_prompt(framework_summary, "task_prompt_preview"),
        ),
        response_contract=response_contract,
        context_refs=_context_refs(
            state=state,
            context_plan_summary=context_plan,
            framework_summary=framework_summary,
            task_metadata=metadata,
            stale_refs=stale_refs,
        ),
        resource_read_plan=_resource_read_plan(node_id=node_id, resource_refs=resource_refs, stale_refs=stale_refs),
        tool_intents=_tool_intents(
            node_id=node_id,
            context_plan_summary=context_plan,
            framework_summary=framework_summary,
            tool_catalog=tool_catalog or {},
            resource_refs=resource_refs,
        ),
        expected_outputs=_expected_outputs(node_id),
        evidence_requirements=_evidence_requirements(node_id),
        success_criteria=_success_criteria(node_id),
        failure_categories=(
            "dependency_missing",
            "target_unreachable",
            "auth_failed",
            "tool_misuse",
            "parser_gap",
            "evidence_insufficient",
            "scope_drift",
            "operator_gate",
            "no_progress",
        ),
        reflection_policy=_reflection_policy(node_id),
        judge_policy=_judge_policy(node_id),
        tool_loop_policy=_tool_loop_policy(node_id, owns_attack_tools=node.owns_attack_tools),
        budget={
            "max_tool_calls": _max_tool_calls(node_id),
            "max_reflection_rounds": 2,
            "context_budget_tokens": _int_from_path(context_plan, ("llm_contract", "context_budget_tokens"), default=0),
            "retrieval_budget_tokens": _int_from_path(context_plan, ("llm_contract", "retrieval_budget_tokens"), default=0),
            "raw_artifact_policy": "deferred_resource_read",
        },
    )
    return envelope


def build_host_node_observation_feedback(
    *,
    envelope: AgentNodeExecutionEnvelope,
    status: str,
    summary: str,
    blockers: tuple[str, ...] = (),
    evidence_refs: tuple[str, ...] = (),
    tool_result_envelope_refs: tuple[str, ...] = (),
    tool_result_resource_refs: tuple[str, ...] = (),
    metadata: dict[str, Any] | None = None,
    next_action: str = "",
) -> AgentNodeObservationFeedback:
    metadata = metadata or {}
    stale_refs = tuple(_strings(metadata.get("stale_or_superseded_refs"), limit=24))
    failure_category = str(metadata.get("failure_category") or _failure_category_from_status(status, blockers) or "")
    repair_actions = tuple(_strings(metadata.get("repair_actions"), limit=16))
    reflection_required = bool(
        metadata.get("reflection_required")
        or status in {"blocked", "failed", "deferred"}
        or blockers
        or failure_category
        or stale_refs
    )
    judge_required = bool(
        metadata.get("judge_required")
        or envelope.node_id in {"l3_safe_validation", "command_primitive_verification", "l4_control_validation", "l5_impact_validation", "host_evidence_judge"}
        or evidence_refs
    )
    return AgentNodeObservationFeedback(
        feedback_id=_stable_id("host-node-feedback", envelope.execution_id, status, summary, ",".join(blockers)),
        execution_id=envelope.execution_id,
        node_id=envelope.node_id,
        status=status,
        summary=_compact_text(summary, 1200),
        evidence_refs=tuple(_strings(evidence_refs, limit=32)),
        tool_result_envelope_refs=tuple(_strings(tool_result_envelope_refs, limit=32)),
        tool_result_resource_refs=tuple(_strings(tool_result_resource_refs, limit=32)),
        stale_or_superseded_refs=stale_refs,
        blockers=tuple(_strings(blockers, limit=16)),
        failure_category=failure_category,
        failure_class=str(metadata.get("failure_class") or ""),
        repair_actions=repair_actions,
        reflection_required=reflection_required,
        judge_required=judge_required,
        next_action=_compact_text(next_action, 1200),
    )


def compact_agent_execution_envelope(envelope: AgentNodeExecutionEnvelope | dict[str, Any]) -> dict[str, Any]:
    payload = envelope.model_dump(mode="json") if isinstance(envelope, AgentNodeExecutionEnvelope) else dict(envelope)
    return {
        "schema_version": payload.get("schema_version"),
        "execution_id": payload.get("execution_id"),
        "node_id": payload.get("node_id"),
        "node_title": payload.get("node_title"),
        "agent_role": payload.get("agent_role"),
        "node_phase": payload.get("node_phase"),
        "risk_mode": payload.get("risk_mode"),
        "autonomy_mode": payload.get("autonomy_mode"),
        "reasoning_patterns": list(payload.get("reasoning_patterns") or ())[:8],
        "objective": _compact_text(payload.get("objective"), 500),
        "context_refs": _compact_mapping(payload.get("context_refs") if isinstance(payload.get("context_refs"), dict) else {}),
        "resource_read_plan": [
            _compact_mapping(item if isinstance(item, dict) else {})
            for item in list(payload.get("resource_read_plan") or [])[:6]
        ],
        "tool_intents": [
            _compact_mapping(item if isinstance(item, dict) else {})
            for item in list(payload.get("tool_intents") or [])[:10]
        ],
        "expected_outputs": [
            _compact_mapping(item if isinstance(item, dict) else {})
            for item in list(payload.get("expected_outputs") or [])[:8]
        ],
        "success_criteria": list(payload.get("success_criteria") or ())[:8],
        "evidence_requirements": list(payload.get("evidence_requirements") or ())[:8],
        "reflection_policy": _compact_mapping(payload.get("reflection_policy") if isinstance(payload.get("reflection_policy"), dict) else {}),
        "judge_policy": _compact_mapping(payload.get("judge_policy") if isinstance(payload.get("judge_policy"), dict) else {}),
        "tool_loop_policy": _compact_mapping(payload.get("tool_loop_policy") if isinstance(payload.get("tool_loop_policy"), dict) else {}),
        "budget": _compact_mapping(payload.get("budget") if isinstance(payload.get("budget"), dict) else {}),
    }


def _reasoning_patterns(node_id: str) -> tuple[str, ...]:
    mapping = {
        "host_context_bootstrap": ("context_assembly", "plan_and_execute"),
        "l1_service_recheck": ("react", "plan_execute", "tool_result_summarization"),
        "l2_hypothesis_generation": ("rag_augmented_planning", "plan_execute", "multi_perspective_hypothesis_review"),
        "l3_safe_validation": ("react", "safe_validation", "reflection_on_failure", "evidence_calibration"),
        "poc_strategy_selection": ("plan_execute", "strategy_comparison", "risk_review"),
        "host_high_risk_gate": ("human_in_the_loop", "checkpoint_before_action"),
        "command_primitive_verification": ("react", "proof_loop", "reflection_on_failure", "evidence_judge_feedback"),
        "l4_control_validation": ("react", "feedback_control_validation", "evidence_judge_feedback"),
        "l5_impact_validation": ("plan_execute", "before_after_validation", "evidence_judge_feedback"),
        "host_evidence_judge": ("evidence_judge", "reflection_router", "failure_attribution"),
        "host_report_recovery": ("report_recovery", "skill_distillation_signal", "checkpoint_resume"),
    }
    return mapping.get(node_id, ("react", "plan_execute"))


def _node_objective(node_id: str, state: Any) -> str:
    target = str(getattr(state, "target", "") or "approved target")
    objectives = {
        "host_context_bootstrap": f"Assemble compact Host Agent context for {target}.",
        "l1_service_recheck": f"Recheck exposed ports/services and bind observations for {target}.",
        "l2_hypothesis_generation": "Generate vulnerability hypotheses and AttackWorkOrder/TTP branches from current service facts.",
        "l3_safe_validation": "Run or request non-destructive validation and calibrate candidate evidence.",
        "poc_strategy_selection": "Compare mature tool, Metasploit, custom helper and Skill-backed PoC strategies without executing high-risk actions.",
        "host_high_risk_gate": "Present proposed high-risk action, evidence standard and rollback/fork context to the operator.",
        "command_primitive_verification": "Verify Command Primitive with target-side callback/readback/session proof.",
        "l4_control_validation": "Validate feedback-capable control when risk mode and operator approval allow it.",
        "l5_impact_validation": "Validate operator-selected impact with before/after evidence in full-lab mode.",
        "host_evidence_judge": "Judge evidence levels, reject attempted-only claims and route repair/reflection.",
        "host_report_recovery": "Summarize report/recovery state and signal Skill distillation candidates.",
    }
    return objectives.get(node_id, f"Execute Host stage node {node_id} for {target}.")


def _context_refs(
    *,
    state: Any,
    context_plan_summary: dict[str, Any],
    framework_summary: dict[str, Any],
    task_metadata: dict[str, Any],
    stale_refs: tuple[str, ...],
) -> dict[str, Any]:
    return {
        "scope": {
            "engagement_id": getattr(state, "engagement_id", ""),
            "handoff_id": getattr(state, "handoff_id", ""),
            "target_asset_id": getattr(state, "target_asset_id", ""),
            "target": getattr(state, "target", ""),
        },
        "state_refs": {
            "service_finding_refs": _strings(getattr(state, "service_finding_refs", ()), limit=12),
            "hypothesis_refs": _strings(getattr(state, "hypothesis_refs", ()), limit=12),
            "work_order_refs": _strings(getattr(state, "work_order_refs", ()), limit=12),
            "poc_strategy_refs": _strings(getattr(state, "poc_strategy_refs", ()), limit=12),
            "command_primitive_refs": _strings(getattr(state, "command_primitive_refs", ()), limit=12),
            "l4_control_refs": _strings(getattr(state, "l4_control_refs", ()), limit=12),
            "l5_impact_refs": _strings(getattr(state, "l5_impact_refs", ()), limit=12),
            "evidence_refs": _strings(getattr(state, "evidence_refs", ()), limit=24),
            "tool_result_envelope_refs": _strings(getattr(state, "tool_result_envelope_refs", ()), limit=24),
            "tool_result_resource_refs": _strings(getattr(state, "tool_result_resource_refs", ()), limit=24),
            "knowledge_refs": _strings(getattr(state, "knowledge_refs", ()), limit=16),
            "skill_refs": _strings(getattr(state, "skill_refs", ()), limit=16),
            "pending_gate_ids": _strings(getattr(state, "pending_gate_ids", ()), limit=12),
            "repair_actions": _strings(getattr(state, "repair_actions", ()), limit=12),
            "stale_or_superseded_tool_result_refs": list(stale_refs),
        },
        "context_plan": {
            "fingerprint": task_metadata.get("context_fingerprint") or getattr(state, "metadata", {}).get("context_fingerprint", ""),
            "planner_strategy": context_plan_summary.get("planner_strategy") or "",
            "query_focus": list(context_plan_summary.get("query_focus") or ())[:12],
            "recommended_actions": list(context_plan_summary.get("recommended_actions") or ())[:8],
            "warnings": list(context_plan_summary.get("warnings") or ())[:8],
        },
        "framework_context_assembly": {
            "available": bool(framework_summary.get("available")),
            "assembly_fingerprint": framework_summary.get("assembly_fingerprint") or "",
            "context_section_keys": list(framework_summary.get("context_section_keys") or ())[:12],
            "retrieval": framework_summary.get("retrieval") or {},
            "compression_policy": framework_summary.get("compression_policy") or {},
        },
    }


def _resource_read_plan(
    *,
    node_id: str,
    resource_refs: list[str],
    stale_refs: tuple[str, ...],
) -> tuple[AgentExecutionResourceReadIntent, ...]:
    intents: list[AgentExecutionResourceReadIntent] = []
    if stale_refs:
        for ref in stale_refs[:4]:
            intents.append(
                AgentExecutionResourceReadIntent(
                    uri=_resource_uri(ref),
                    mode="head",
                    reason="Refresh or inspect stale/superseded observation before using it for planning.",
                    max_chars=5000,
                )
            )
    mode, query = _read_mode_for_node(node_id)
    for ref in resource_refs[:8]:
        if any(intent.uri == ref for intent in intents):
            continue
        intents.append(
            AgentExecutionResourceReadIntent(
                uri=ref,
                mode=mode,
                query=query,
                reason=_resource_read_reason(node_id),
                max_chars=9000 if node_id in {"host_evidence_judge", "command_primitive_verification"} else 6000,
            )
        )
    return tuple(intents[:10])


def _resource_uri(ref: str) -> str:
    if "://" in ref or "/" in ref or "\\" in ref:
        return ref
    return f"netsec://tool-result-envelope/{ref}"


def _read_mode_for_node(node_id: str) -> tuple[ToolReadMode, str]:
    if node_id in {"command_primitive_verification", "l4_control_validation", "l5_impact_validation", "host_evidence_judge"}:
        return "grep", "success|session|callback|readback|proof|error|failed|timeout|denied"
    if node_id in {"l3_safe_validation", "poc_strategy_selection"}:
        return "grep", "vulnerable|not vulnerable|candidate|error|failed|timeout|missing|denied"
    if node_id == "l1_service_recheck":
        return "tail", ""
    return "head", ""


def _resource_read_reason(node_id: str) -> str:
    if node_id == "host_evidence_judge":
        return "Inspect exact observation lines needed to accept, downgrade or repair evidence claims."
    if node_id in {"command_primitive_verification", "l4_control_validation", "l5_impact_validation"}:
        return "Confirm proof details from raw tool output without loading the full artifact into the prompt."
    if node_id in {"l3_safe_validation", "poc_strategy_selection"}:
        return "Inspect validation and error details before deciding the next strategy."
    return "Load only the relevant slice of deferred tool output when compact facts are insufficient."


def _tool_intents(
    *,
    node_id: str,
    context_plan_summary: dict[str, Any],
    framework_summary: dict[str, Any],
    tool_catalog: dict[str, Any],
    resource_refs: list[str],
) -> tuple[AgentExecutionToolIntent, ...]:
    tool_preflight = context_plan_summary.get("tool_preflight") if isinstance(context_plan_summary.get("tool_preflight"), dict) else {}
    tool_contract = framework_summary.get("tool_contract") if isinstance(framework_summary.get("tool_contract"), dict) else {}
    bootstrap = _strings(
        tool_preflight.get("bootstrap_tool_ids")
        or tool_contract.get("bootstrap_tool_ids")
        or ("tool_search", "tool_detail", "resource_read", "prompt_get", "tool_call"),
        limit=12,
    )
    native = _strings(
        tool_preflight.get("native_callable_tool_ids")
        or tool_contract.get("native_callable_tool_ids")
        or _tool_ids_from_catalog(tool_catalog.get("callable_tools")),
        limit=24,
    )
    external = _strings(tool_preflight.get("external_mcp_tool_ids") or tool_contract.get("external_mcp_tool_ids"), limit=12)
    gated = set(_strings(tool_preflight.get("gated_tool_ids") or tool_contract.get("gated_tool_ids"), limit=24))
    intents: list[AgentExecutionToolIntent] = []
    for tool_id in bootstrap:
        intents.append(
            AgentExecutionToolIntent(
                tool_id=tool_id,
                source="bootstrap",
                tool_interface="builtin_function",
                risk_level="low",
                phase=node_id,
                intent=_bootstrap_intent(tool_id, has_resource_refs=bool(resource_refs)),
                required=tool_id in {"tool_search", "tool_detail", "tool_call"} or (tool_id == "resource_read" and bool(resource_refs)),
                requires_human_gate=False,
            )
        )
    for tool_id in native[:14]:
        intents.append(
            AgentExecutionToolIntent(
                tool_id=tool_id,
                source="native_tool_runtime",
                tool_interface="native_adapter",
                risk_level="node_scoped",
                phase=node_id,
                intent=_native_intent(node_id),
                required=False,
                requires_human_gate=tool_id in gated or node_id in {"host_high_risk_gate", "command_primitive_verification", "l4_control_validation", "l5_impact_validation"},
                argument_hints={"target": "use approved handoff target only", "phase": node_id},
            )
        )
    for tool_id in external[:8]:
        intents.append(
            AgentExecutionToolIntent(
                tool_id=tool_id,
                source="external_mcp",
                tool_interface="external_mcp_client",
                risk_level="reviewed_connector",
                phase=node_id,
                intent="Use only if the connector is approved and adds relevant evidence or context.",
                required=False,
                requires_human_gate=tool_id in gated,
            )
        )
    return tuple(_dedupe_tool_intents(intents)[:28])


def _expected_outputs(node_id: str) -> tuple[AgentExecutionOutputContract, ...]:
    defaults = (
        AgentExecutionOutputContract(
            key="tool_result_envelopes",
            refs_field="tool_result_envelope_refs",
            description="Compact observation envelopes for every tool call or resource read used by the node.",
            required=False,
        ),
        AgentExecutionOutputContract(
            key="failure_attribution",
            description="Structured cause when progress is blocked or evidence is insufficient.",
            required=True,
        ),
    )
    mapping = {
        "l1_service_recheck": (
            AgentExecutionOutputContract(key="service_findings", refs_field="service_finding_refs", description="Target-bound port/service observations.", required=True, evidence_level="observation"),
        ),
        "l2_hypothesis_generation": (
            AgentExecutionOutputContract(key="hypotheses", refs_field="hypothesis_refs", description="Candidate vulnerabilities/TTPs tied to services and work orders.", required=True),
            AgentExecutionOutputContract(key="attack_work_orders", refs_field="work_order_refs", description="Stateful test branches that prevent skipped lifecycle steps.", required=True),
        ),
        "l3_safe_validation": (
            AgentExecutionOutputContract(key="l3_candidates", refs_field="evidence_refs", description="Non-destructive validation evidence or explicit negative evidence.", required=True, evidence_level="l3_candidate"),
        ),
        "poc_strategy_selection": (
            AgentExecutionOutputContract(key="poc_strategy", refs_field="poc_strategy_refs", description="Selected PoC/tool/helper strategy with evidence standard and rollback/fork notes.", required=True),
        ),
        "command_primitive_verification": (
            AgentExecutionOutputContract(key="command_primitive", refs_field="command_primitive_refs", description="Callback/readback/session proof for command execution primitive.", required=True, evidence_level="command_primitive"),
        ),
        "l4_control_validation": (
            AgentExecutionOutputContract(key="l4_control", refs_field="l4_control_refs", description="Feedback-capable control proof.", required=True, evidence_level="l4_control"),
        ),
        "l5_impact_validation": (
            AgentExecutionOutputContract(key="l5_impact", refs_field="l5_impact_refs", description="Operator-selected before/after impact proof.", required=True, evidence_level="l5_impact"),
        ),
        "host_evidence_judge": (
            AgentExecutionOutputContract(key="evidence_judgements", refs_field="evidence_refs", description="Strict level judgement and repair route.", required=True),
        ),
    }
    return (*mapping.get(node_id, ()), *defaults)


def _evidence_requirements(node_id: str) -> tuple[str, ...]:
    common = (
        "Bind every claim to the approved target asset/host/port/run.",
        "Keep raw tool outputs as artifact refs; quote only focused slices when needed.",
    )
    specific = {
        "l1_service_recheck": ("Banner or open port is observation only; it is not vulnerability proof.",),
        "l3_safe_validation": ("Positive L3 requires target-side output, matched template evidence, or explicit safe validation facts.",),
        "command_primitive_verification": ("Command Primitive requires callback, readback, session, or equivalent target-origin proof.",),
        "l4_control_validation": ("L4 requires feedback-capable control; blind attempted execution is insufficient.",),
        "l5_impact_validation": ("L5 requires operator-selected impact with before/after or externally observable proof.",),
        "host_evidence_judge": ("Downgrade attempted-only, stale, superseded, or unbound evidence instead of promoting it.",),
    }
    return (*common, *specific.get(node_id, ()))


def _success_criteria(node_id: str) -> tuple[str, ...]:
    mapping = {
        "host_context_bootstrap": ("Context, Skill, Knowledge, Tool Runtime and deferred resource refs are assembled.",),
        "l1_service_recheck": ("Fresh service observations are available or the node explicitly requests a bounded tool run.",),
        "l2_hypothesis_generation": ("At least one service-bound hypothesis/work order exists, or no viable hypothesis is explained.",),
        "l3_safe_validation": ("Validated/negative L3 evidence is separated from attempted execution.",),
        "poc_strategy_selection": ("A strategy is selected with evidence criteria and human-gate metadata, without high-risk execution.",),
        "host_high_risk_gate": ("Operator decision is recorded, or a pending gate remains visible with exact action context.",),
        "command_primitive_verification": ("Command Primitive proof ref exists; otherwise reflection proposes concrete repair/retry.",),
        "l4_control_validation": ("L4 feedback-control proof exists or a gated/negative result is explicit.",),
        "l5_impact_validation": ("L5 impact proof exists or the impact path is explicitly deferred/rejected.",),
        "host_evidence_judge": ("Accepted evidence, downgrade, blocker, or repair route is explicit and auditable.",),
        "host_report_recovery": ("Report/recovery refs are ready and Skill distillation signal is preserved.",),
    }
    return mapping.get(node_id, ("Node status, next action and evidence refs are explicit.",))


def _reflection_policy(node_id: str) -> dict[str, Any]:
    return {
        "enabled": node_id not in {"host_context_bootstrap", "host_high_risk_gate", "host_report_recovery"},
        "trigger_on": ["blocked", "failed", "deferred", "stale_observation", "evidence_insufficient"],
        "failure_taxonomy": [
            "dependency_missing",
            "target_unreachable",
            "auth_failed",
            "tool_misuse",
            "parser_gap",
            "evidence_insufficient",
            "scope_drift",
            "no_progress",
        ],
        "expected_output": "repair_actions with one concrete retry, alternate tool, narrower scope, or evidence downgrade.",
    }


def _judge_policy(node_id: str) -> dict[str, Any]:
    return {
        "enabled": node_id
        in {"l3_safe_validation", "command_primitive_verification", "l4_control_validation", "l5_impact_validation", "host_evidence_judge"},
        "judge_worker": "host_evidence_judge",
        "strict_levels": ["attempted", "l3_candidate", "command_primitive", "l4_control", "l5_impact"],
        "downgrade_policy": "Unbound, stale, superseded, banner-only or attempted-only observations remain candidates or failures.",
    }


def _tool_loop_policy(node_id: str, *, owns_attack_tools: bool) -> dict[str, Any]:
    return {
        "execution_style": "react_tool_loop_with_plan_and_reflection",
        "llm_decides_next_tool": True,
        "platform_enforces_scope": True,
        "platform_enforces_evidence_store": True,
        "native_kali_tools_are_builtin_adapters": True,
        "external_mcp_is_optional_connector": True,
        "owns_attack_tools": owns_attack_tools,
        "raw_output_handling": "ToolResultEnvelope first; resource_read focused slices on demand; full raw output only with reason.",
        "human_gate_policy": "High-risk Host actions expose proposed action/evidence/rollback context and pause for operator decision.",
    }


def _host_node_task_prompt(*, node_id: str, state: Any, base_prompt: str = "") -> str:
    facts = [
        f"Host node: {node_id}",
        f"Target: {getattr(state, 'target', '')}",
        f"Risk mode: {getattr(state, 'risk_mode', '')}; autonomy: {getattr(state, 'autonomy_mode', '')}",
        f"Service refs: {', '.join(_strings(getattr(state, 'service_finding_refs', ()), limit=8)) or 'none'}",
        f"Hypothesis refs: {', '.join(_strings(getattr(state, 'hypothesis_refs', ()), limit=8)) or 'none'}",
        f"Evidence refs: {', '.join(_strings(getattr(state, 'evidence_refs', ()), limit=8)) or 'none'}",
        f"Tool envelopes: {', '.join(_strings(getattr(state, 'tool_result_envelope_refs', ()), limit=8)) or 'none'}",
        f"Deferred resources: {', '.join(_strings(getattr(state, 'tool_result_resource_refs', ()), limit=8)) or 'none'}",
        f"Next action: {getattr(state, 'next_action', '')}",
    ]
    prompt = "\n".join([line for line in (base_prompt, *facts) if line])
    return _compact_text(prompt, 7000)


def _framework_prompt(framework_summary: dict[str, Any], key: str) -> str:
    value = framework_summary.get(key)
    return str(value or "")


def _bootstrap_intent(tool_id: str, *, has_resource_refs: bool) -> str:
    if tool_id == "tool_search":
        return "Search candidate native adapters and approved external connectors by phase/objective."
    if tool_id == "tool_detail":
        return "Read exact schema, parser, risk and retry metadata before calling a concrete tool."
    if tool_id == "resource_read":
        return (
            "Read focused slices of deferred tool artifacts before making evidence claims."
            if has_resource_refs
            else "Available for deferred artifacts created later in this node."
        )
    if tool_id == "prompt_get":
        return "Load role/phase prompt fragments if the current node needs additional procedure guidance."
    if tool_id == "tool_call":
        return "Execute selected native Tool Runtime adapter through NetSec policy/parser/evidence wrappers."
    return "Use as a bootstrap function if it improves the current node's reasoning or execution."


def _native_intent(node_id: str) -> str:
    if node_id == "l1_service_recheck":
        return "Collect service/fingerprint observations inside the approved target boundary."
    if node_id == "l2_hypothesis_generation":
        return "Support hypothesis generation with targeted facts, not fixed exploit mappings."
    if node_id == "l3_safe_validation":
        return "Perform non-destructive validation and produce structured observation envelopes."
    if node_id == "poc_strategy_selection":
        return "Inspect available mature tools/modules/helpers before proposing a gated strategy."
    if node_id in {"command_primitive_verification", "l4_control_validation", "l5_impact_validation"}:
        return "Execute only after gate/risk conditions and capture target-origin proof as evidence."
    return "Use only when relevant to the node objective and current context."


def _stale_or_superseded_tool_refs(metadata: dict[str, Any]) -> tuple[str, ...]:
    rows = []
    for item in metadata.get("tool_result_envelope_summaries") or ():
        if not isinstance(item, dict):
            continue
        freshness = str(item.get("freshness") or "").lower()
        if freshness in {"stale", "superseded", "expired"}:
            ref = str(item.get("envelope_id") or "").strip()
            if ref:
                rows.append(ref)
    return tuple(_dedupe(rows)[:12])


def _tool_ids_from_catalog(value: Any) -> tuple[str, ...]:
    rows = []
    for item in value or ():
        if isinstance(item, dict):
            rows.append(str(item.get("tool_id") or ""))
    return tuple(_dedupe(rows))


def _dedupe_tool_intents(intents: list[AgentExecutionToolIntent]) -> tuple[AgentExecutionToolIntent, ...]:
    seen: set[str] = set()
    result: list[AgentExecutionToolIntent] = []
    for intent in intents:
        key = f"{intent.source}:{intent.tool_id}"
        if not intent.tool_id or key in seen:
            continue
        seen.add(key)
        result.append(intent)
    return tuple(result)


def _failure_category_from_status(status: str, blockers: tuple[str, ...]) -> str:
    if status == "completed":
        return ""
    text = " ".join(blockers).lower()
    if "runtime" in text:
        return "host_runtime"
    if "evidence" in text or status == "deferred":
        return "evidence_gap"
    if "gate" in text or "operator" in text:
        return "operator_gate"
    return "no_progress"


def _max_tool_calls(node_id: str) -> int:
    if node_id in {"host_context_bootstrap", "host_high_risk_gate", "host_report_recovery"}:
        return 2
    if node_id in {"command_primitive_verification", "l4_control_validation", "l5_impact_validation"}:
        return 8
    return 6


def _int_from_path(value: dict[str, Any], path: tuple[str, ...], *, default: int = 0) -> int:
    current: Any = value
    for key in path:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
    try:
        return int(current)
    except Exception:
        return default


def _stable_id(prefix: str, *parts: Any) -> str:
    encoded = json.dumps([str(part) for part in parts], ensure_ascii=False, sort_keys=True).encode("utf-8")
    return f"{prefix}-{hashlib.sha256(encoded).hexdigest()[:16]}"


def _strings(value: Any, *, limit: int | None = None) -> list[str]:
    if isinstance(value, str):
        rows = [value] if value else []
    elif isinstance(value, (list, tuple, set)):
        rows = [str(item) for item in value if str(item)]
    else:
        rows = []
    rows = list(_dedupe(rows))
    return rows[:limit] if limit is not None else rows


def _dedupe(values: Any) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in values or ():
        value = str(raw or "").strip()
        if not value or value in seen:
            continue
        seen.add(value)
        result.append(value)
    return tuple(result)


def _compact_mapping(value: dict[str, Any], *, limit: int = 8) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for index, (key, item) in enumerate(value.items()):
        if index >= limit:
            result["..."] = f"{len(value) - limit} more key(s)"
            break
        if isinstance(item, dict):
            result[str(key)] = _compact_mapping(item, limit=limit)
        elif isinstance(item, (list, tuple)):
            result[str(key)] = [
                _compact_mapping(child, limit=4) if isinstance(child, dict) else _compact_text(child, 220)
                for child in list(item)[:8]
            ]
        else:
            result[str(key)] = _compact_text(item, 320) if isinstance(item, str) else item
    return result


def _compact_text(value: Any, limit: int = 1200) -> str:
    text = str(value or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"
