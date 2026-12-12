from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Literal, Mapping

from pydantic import BaseModel, ConfigDict, Field

from .models import AgentGraphNode


ToolReadMode = Literal["head", "tail", "range", "grep", "jsonpath", "full"]


def model_route_options(node_id: str) -> tuple[str, ...]:
    """Return no hard-coded successors; the active graph owns routing."""

    _ = node_id
    return ()


def model_route_guidance(node_id: str) -> str:
    """Describe the graph-owned routing boundary without legacy node tables."""

    _ = node_id
    return "Follow only the successors declared by the active graph."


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
    response_language: Literal["zh-CN", "en-US"] = "en-US"
    response_language_instruction: str = ""
    reasoning_patterns: tuple[str, ...] = Field(default_factory=tuple)
    objective: str
    system_prompt: str = ""
    task_prompt: str = ""
    response_contract: dict[str, Any] = Field(default_factory=dict)
    context_refs: dict[str, Any] = Field(default_factory=dict)
    knowledge_hits: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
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
    checkpoint_refs: tuple[str, ...] = Field(default_factory=tuple)
    resume_plan_refs: tuple[str, ...] = Field(default_factory=tuple)
    failure_attribution_refs: tuple[str, ...] = Field(default_factory=tuple)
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
    available_skill_catalog: tuple[dict[str, Any], ...] = (),
    forced_skill_contents: tuple[dict[str, Any], ...] = (),
    obligations: tuple[tuple[str, str], ...] = (),
    task_metadata: dict[str, Any] | None = None,
    response_language: Literal["zh-CN", "en-US"] = "en-US",
    response_language_instruction: str = "",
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
    input_evidence_records = tuple(
        dict(item)
        for item in _list(metadata.get("input_evidence_records"))[:8]
        if isinstance(item, dict) and item.get("evidence_id")
    )
    input_resource_refs = tuple(
        str(item.get("artifact_uri") or "")
        for item in input_evidence_records
        if str(item.get("artifact_uri") or "").strip()
    )
    resource_refs = list(
        _dedupe(
            (
                *input_resource_refs,
                *resource_refs,
            )
        )
    )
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
            "Every judgement must declare information_source=observation and cite a real EvidenceReference id; "
            "information_source=knowledge can guide hypotheses but can never promote evidence. "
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
        response_language=response_language,
        response_language_instruction=response_language_instruction,
        reasoning_patterns=_reasoning_patterns(node_id),
        objective=objective or _node_objective(node_id, state),
        system_prompt=_compact_text(_framework_prompt(framework_summary, "system_prompt_preview"), 5000),
        task_prompt=_host_node_task_prompt(
            node_id=node_id,
            state=state,
            base_prompt=_framework_prompt(framework_summary, "task_prompt_preview"),
            obligations=obligations,
        ),
        response_contract=response_contract,
        context_refs=_context_refs(
            node_id=node_id,
            state=state,
            context_plan_summary=context_plan,
            framework_summary=framework_summary,
            task_metadata=metadata,
            input_evidence_records=input_evidence_records,
            stale_refs=stale_refs,
            available_skill_catalog=available_skill_catalog,
            forced_skill_contents=forced_skill_contents,
        ),
        resource_read_plan=_resource_read_plan(node_id=node_id, resource_refs=resource_refs, stale_refs=stale_refs),
        tool_intents=_tool_intents(
            node_id=node_id,
            context_plan_summary=context_plan,
            framework_summary=framework_summary,
            tool_catalog=tool_catalog or {},
            resource_refs=resource_refs,
            obligations=obligations,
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
            "checkpoint_resume_required",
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
        checkpoint_refs=tuple(_strings(metadata.get("checkpoint_refs"), limit=16)),
        resume_plan_refs=tuple(_strings(metadata.get("resume_plan_refs"), limit=16)),
        failure_attribution_refs=tuple(_strings(metadata.get("failure_attribution_refs"), limit=16)),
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


def build_runtime_task_execution_envelope(
    *,
    task: Any,
    agent_context: Any | None = None,
    objective: str = "",
    context_plan_summary: dict[str, Any] | None = None,
    framework_context_assembly_summary: dict[str, Any] | None = None,
    tool_catalog: dict[str, Any] | None = None,
    tool_result_envelopes: Any = (),
    extra_context_refs: dict[str, Any] | None = None,
) -> AgentNodeExecutionEnvelope:
    """Build the production LLM/tool-loop envelope for any Runtime task.

    Host-stage nodes have richer L1-L5 semantics and are handled by
    ``build_host_node_execution_envelope``. This generic builder covers the
    platform workers around them: Web Asset, Knowledge, Skill, Evidence Judge,
    Host handoff and Supervisor tasks.  It keeps the same mature Agent
    contract: LangGraph/Runtime own state, LCEL context assembly owns prompt
    packing, Tool Runtime owns tool execution, and the LLM decides the next
    useful action from a bounded but non-hardcoded envelope.
    """

    task_payload = _model_dump(task)
    context_payload = _model_dump(agent_context)
    context_plan = context_plan_summary or _dict(context_payload.get("context_plan"))
    framework_summary = framework_context_assembly_summary or _framework_context_assembly_payload(
        _dict(context_payload.get("framework_context_assembly"))
    )
    catalog = tool_catalog or _dict(context_payload.get("tool_catalog"))
    worker_kind = str(task_payload.get("worker_kind") or "supervisor")
    agent_role = str(task_payload.get("agent_role") or context_payload.get("agent_role") or _role_for_worker(worker_kind))
    phase = str(task_payload.get("phase") or context_payload.get("current_phase") or worker_kind)
    target_asset_ids = _strings(task_payload.get("target_asset_ids"), limit=24)
    target = _target_from_context(context_payload, target_asset_ids=target_asset_ids)
    tool_envelopes = _tool_envelopes(tool_result_envelopes or context_payload.get("tool_result_envelopes"))
    stale_refs = _stale_or_superseded_tool_refs_from_envelopes(tool_envelopes)
    extra_context = extra_context_refs or {}
    input_evidence_records = tuple(
        dict(item)
        for item in _list(extra_context.get("input_evidence_records"))[:24]
        if isinstance(item, dict) and item.get("evidence_id")
    )
    resource_refs = list(
        _dedupe(
            (
                *_tool_result_resource_refs(tool_envelopes),
                *(
                    str(item.get("artifact_uri") or "")
                    for item in input_evidence_records
                    if str(item.get("artifact_uri") or "").strip()
                ),
            )
        )
    )
    selected_skill_refs = _strings_from_context(context_payload, "skill_recommendations", "skill", "name", limit=20)
    forced_skill_contents = tuple(
        dict(item)
        for item in _list(context_payload.get("forced_skill_contents"))[:12]
        if isinstance(item, dict) and item.get("name")
    )
    available_skill_catalog = tuple(
        dict(item)
        for item in _list(context_payload.get("available_skill_catalog"))[:60]
        if isinstance(item, dict) and item.get("name")
    )
    selected_skill_refs = list(
        dict.fromkeys(
            (
                *(str(item.get("name") or "") for item in forced_skill_contents),
                *selected_skill_refs,
            )
        )
    )
    knowledge_refs = _strings_from_context(context_payload, "knowledge_hits", "source", "source_id", limit=20)
    knowledge_hits = tuple(
        {
            "source_id": str(item.get("source_id") or _dict(item.get("source")).get("source_id") or "")[:120],
            "chunk_id": str(item.get("chunk_id") or _dict(item.get("source")).get("chunk_id") or "")[:160],
            "title": _compact_text(item.get("title") or _dict(item.get("source")).get("title"), 240),
            "trust_level": str(item.get("trust_level") or _dict(item.get("source")).get("trust_level") or "")[:80],
            "uri": str(item.get("uri") or _dict(item.get("source")).get("uri") or "")[:300],
            "text": _compact_text(item.get("text") or item.get("summary") or item.get("content"), 700),
        }
        for item in _list(context_payload.get("knowledge_hits"))[:6]
        if isinstance(item, dict)
        and str(item.get("text") or item.get("summary") or item.get("content") or "").strip()
    )
    if not selected_skill_refs:
        selected_skill_refs = _strings_from_context(context_payload, "skill_recommendations", "", "skill_id", limit=20)
    if not knowledge_refs:
        knowledge_refs = _strings_from_context(context_payload, "knowledge_hits", "", "source_id", limit=20)
    metadata = _dict(task_payload.get("metadata"))
    prompt_brief = _dict(context_payload.get("prompt_brief"))
    response_language = "zh-CN" if prompt_brief.get("response_language") == "zh-CN" else "en-US"
    envelope = AgentNodeExecutionEnvelope(
        execution_id=_stable_id(
            "runtime-task-exec",
            task_payload.get("engagement_id") or context_payload.get("engagement_id") or "",
            task_payload.get("task_id") or "",
            worker_kind,
            task_payload.get("context_fingerprint") or context_payload.get("context_fingerprint") or "",
            objective or task_payload.get("objective") or "",
        ),
        engagement_id=str(task_payload.get("engagement_id") or context_payload.get("engagement_id") or ""),
        run_id=str(task_payload.get("host_run_id") or ""),
        target_asset_id=",".join(target_asset_ids),
        target=target,
        node_id=worker_kind,
        node_title=str(task_payload.get("title") or _title(worker_kind)),
        agent_role=agent_role,
        node_phase=phase,
        risk_mode=_risk_mode_from_context(context_payload),
        autonomy_mode=_autonomy_mode_from_context(context_payload),
        response_language=response_language,
        response_language_instruction=str(prompt_brief.get("response_language_instruction") or ""),
        reasoning_patterns=_runtime_reasoning_patterns(worker_kind, agent_role=agent_role),
        objective=str(objective or task_payload.get("objective") or _runtime_objective(worker_kind, target=target)),
        system_prompt=_compact_text(_framework_prompt(framework_summary, "system_prompt_preview"), 6000),
        task_prompt=_runtime_task_prompt(
            worker_kind=worker_kind,
            task_payload=task_payload,
            context_payload=context_payload,
            base_prompt=_framework_prompt(framework_summary, "task_prompt_preview"),
        ),
        response_contract=_runtime_response_contract(worker_kind),
        context_refs=_runtime_context_refs(
            task_payload=task_payload,
            context_payload=context_payload,
            context_plan_summary=context_plan,
            framework_summary=framework_summary,
            knowledge_refs=knowledge_refs,
            skill_refs=selected_skill_refs,
            available_skill_catalog=available_skill_catalog,
            forced_skill_contents=forced_skill_contents,
            tool_envelopes=tool_envelopes,
            stale_refs=stale_refs,
            extra_context_refs=extra_context,
        ),
        knowledge_hits=knowledge_hits,
        resource_read_plan=_runtime_resource_read_plan(
            worker_kind=worker_kind,
            resource_refs=resource_refs,
            stale_refs=stale_refs,
        ),
        tool_intents=_runtime_tool_intents(
            worker_kind=worker_kind,
            context_plan_summary=context_plan,
            framework_summary=framework_summary,
            tool_catalog=catalog,
            resource_refs=resource_refs,
        ),
        expected_outputs=_runtime_expected_outputs(worker_kind),
        evidence_requirements=_runtime_evidence_requirements(worker_kind),
        success_criteria=_runtime_success_criteria(worker_kind),
        failure_categories=(
            "dependency_missing",
            "target_unreachable",
            "auth_failed",
            "tool_misuse",
            "parser_gap",
            "evidence_insufficient",
            "scope_drift",
            "quota_exhausted",
            "operator_gate",
            "knowledge_stale",
            "skill_mismatch",
            "no_progress",
        ),
        reflection_policy=_runtime_reflection_policy(worker_kind),
        judge_policy=_runtime_judge_policy(worker_kind),
        tool_loop_policy=_runtime_tool_loop_policy(worker_kind, metadata=metadata),
        budget={
            "max_tool_calls": _runtime_max_tool_calls(worker_kind, context_plan=context_plan),
            "max_reflection_rounds": 2 if worker_kind not in {"supervisor", "host_handoff"} else 1,
            "context_budget_tokens": _int_from_path(context_plan, ("llm_contract", "context_budget_tokens"), default=0)
            or _int_from_path(context_payload, ("model_provider", "max_context_tokens"), default=0),
            "retrieval_budget_tokens": _int_from_path(context_plan, ("llm_contract", "retrieval_budget_tokens"), default=0),
            "raw_artifact_policy": "deferred_resource_read",
            "token_cache_policy": "reuse context_fingerprint and only refresh stale lanes",
        },
    )
    return envelope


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
        "response_language": payload.get("response_language"),
        "response_language_instruction": _compact_text(payload.get("response_language_instruction"), 800),
        "reasoning_patterns": list(payload.get("reasoning_patterns") or ())[:8],
        "objective": _compact_text(payload.get("objective"), 500),
        "context_refs": _compact_mapping(payload.get("context_refs") if isinstance(payload.get("context_refs"), dict) else {}),
        "knowledge_hits": [
            _compact_mapping(item if isinstance(item, dict) else {})
            for item in list(payload.get("knowledge_hits") or [])[:6]
        ],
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


def _runtime_reasoning_patterns(worker_kind: str, *, agent_role: str) -> tuple[str, ...]:
    mapping = {
        "supervisor": ("conversation_intake", "plan_and_execute", "human_in_the_loop", "state_review"),
        "passive_recon": ("plan_execute", "osint_source_fanout", "coverage_reflection", "citation_grounding"),
        "dns_ownership": ("multi_source_corroboration", "ownership_boundary_review", "confidence_calibration"),
        "web_surface": ("react", "web_surface_graph_building", "observation_compression", "reflection_on_coverage"),
        "technology_waf": ("fingerprint_correlation", "rag_augmented_planning", "multi_signal_verification"),
        "safe_validation": ("react", "non_destructive_validation", "evidence_calibration", "reflection_on_failure"),
        "host_handoff": ("handoff_contract_mapping", "scope_binding_review", "plan_execute"),
        "host_pentest": ("react", "plan_execute", "proof_loop", "reflection_on_failure", "evidence_judge_feedback"),
        "knowledge_retriever": ("rag_retrieval", "citation_filtering", "freshness_ranking", "context_compression"),
        "skill_loader": ("skill_selection", "applicability_matching", "version_policy", "operator_choice"),
        "skill_distiller": ("reflection", "skill_distillation", "secret_scrub", "offline_eval_gate"),
        "evidence_judge": ("evidence_judge", "strict_level_calibration", "repair_router", "contradiction_check"),
    }
    patterns = mapping.get(worker_kind, ("react", "plan_execute", "context_grounded_tool_use"))
    if agent_role == "host_pentest" and "proof_loop" not in patterns:
        return (*patterns, "proof_loop")
    return patterns


def _runtime_objective(worker_kind: str, *, target: str) -> str:
    target_label = target or "the approved engagement context"
    mapping = {
        "passive_recon": f"Discover candidate external assets for {target_label} with source citations.",
        "dns_ownership": "Correlate DNS, CDN/WAF, cloud and ownership boundary signals for candidate assets.",
        "web_surface": f"Map Web/API/admin/login/path surface for {target_label} without destructive testing.",
        "technology_waf": "Fingerprint technology, framework, WAF/CDN and shared-hosting signals.",
        "safe_validation": "Run non-destructive validation and produce candidate findings with target-bound evidence refs.",
        "host_handoff": "Build isolated Host Pentest handoff packages for selected approved targets.",
        "host_pentest": "Advance the Host Pentest proof-loop inside the approved handoff and evidence contract.",
        "knowledge_retriever": "Retrieve fresh, cited Knowledge for the current Agent task and target context.",
        "skill_loader": "Recommend approved Skills whose applicability matches the current task context.",
        "skill_distiller": "Draft reusable Skill knowledge from evidence-accepted successful paths.",
        "evidence_judge": "Judge evidence levels and return repair routes for insufficient or stale observations.",
    }
    return mapping.get(worker_kind, f"Execute runtime worker {worker_kind} for {target_label}.")


def _runtime_response_contract(worker_kind: str) -> dict[str, Any]:
    keys = [
        "thought_summary",
        "chosen_action",
        "tool_calls",
        "observation_updates",
        "evidence_judgements",
        "failure_attribution",
        "repair_actions",
        "status",
        "summary",
        "next_action",
    ]
    return {
        "format": "json",
        "required_top_level_keys": keys,
        "status_values": ["running", "waiting_user", "blocked", "deferred", "completed", "failed"],
        "worker_kind": worker_kind,
        "llm_decision_rule": (
            "Choose the next useful tool, retrieval, skill or final response from current observations. "
            "Do not follow fixed port/banner-to-exploit shortcuts; use evidence and context to justify movement."
        ),
        "evidence_rule": (
            "Keep candidate signals, attempted actions, validated findings, Command Primitive, L4 and L5 as separate states."
        ),
        "tool_result_rule": (
            "Use ToolResultEnvelope summaries as hot context and resource_read only for exact raw lines, screenshots, "
            "parser details or proof snippets."
        ),
    }


def _runtime_context_refs(
    *,
    task_payload: dict[str, Any],
    context_payload: dict[str, Any],
    context_plan_summary: dict[str, Any],
    framework_summary: dict[str, Any],
    knowledge_refs: list[str],
    skill_refs: list[str],
    available_skill_catalog: tuple[dict[str, Any], ...],
    forced_skill_contents: tuple[dict[str, Any], ...],
    tool_envelopes: list[dict[str, Any]],
    stale_refs: tuple[str, ...],
    extra_context_refs: dict[str, Any],
) -> dict[str, Any]:
    runtime_context = _dict(context_payload.get("runtime_context"))
    task_metadata = _dict(task_payload.get("metadata"))
    evidence_refs = list(
        _dedupe(
            (
                *_strings_from_context(context_payload, "evidence_refs", "", "evidence_id", limit=24),
                *_strings(task_metadata.get("input_evidence_refs"), limit=24),
                *_strings(extra_context_refs.get("input_evidence_refs"), limit=24),
            )
        )
    )[:24]
    compact_extra_context = _compact_mapping(extra_context_refs, limit=12)
    input_evidence_records = [
        _compact_mapping(item, limit=12)
        for item in _list(extra_context_refs.get("input_evidence_records"))[:8]
        if isinstance(item, dict)
    ]
    if input_evidence_records:
        compact_extra_context["input_evidence_records"] = input_evidence_records
    return {
        "task": {
            "task_id": task_payload.get("task_id") or "",
            "parent_task_id": task_payload.get("parent_task_id") or "",
            "depends_on_task_ids": _strings(task_payload.get("depends_on_task_ids"), limit=16),
            "session_id": task_payload.get("session_id") or "",
            "branch_id": task_payload.get("branch_id") or "",
            "attempt": task_payload.get("attempt") or 1,
            "status": task_payload.get("status") or "",
            "priority": task_payload.get("priority") or 0,
        },
        "scope": {
            "engagement_id": task_payload.get("engagement_id") or context_payload.get("engagement_id") or "",
            "target_asset_ids": _strings(task_payload.get("target_asset_ids"), limit=24),
            "host_run_id": task_payload.get("host_run_id") or "",
            "proof_channels": _strings(
                task_metadata.get("proof_channels"),
                limit=8,
            ),
            "allowed_roots": _strings(
                task_metadata.get("allowed_roots"),
                limit=24,
            ),
        },
        "runtime_context": {
            "session_id": runtime_context.get("session_id") or "",
            "current_task_id": runtime_context.get("current_task_id") or "",
            "context_fingerprint": runtime_context.get("context_fingerprint") or context_payload.get("context_fingerprint") or "",
            "orchestration_policy": _strings(runtime_context.get("orchestration_policy"), limit=10),
            "task_refs": _strings(runtime_context.get("task_refs"), limit=12),
            "session_refs": _strings(runtime_context.get("session_refs"), limit=12),
        },
        "state_refs": {
            "knowledge_refs": knowledge_refs[:20],
            "skill_refs": skill_refs[:20],
            "evidence_refs": evidence_refs,
            "tool_result_envelope_refs": [
                str(item.get("envelope_id") or "") for item in tool_envelopes[:24] if item.get("envelope_id")
            ],
            "stale_or_superseded_tool_result_refs": list(stale_refs),
        },
        "skill_context": {
            "available_catalog": [
                {
                    "name": str(item.get("name") or ""),
                    "description": _compact_text(item.get("description") or item.get("summary"), 800),
                    "kind": str(item.get("kind") or "plugin"),
                    "version": str(item.get("version") or ""),
                    "allowed_tools": _strings(item.get("allowed_tools"), limit=24),
                }
                for item in available_skill_catalog
            ],
            "forced_skill_contents": [
                {
                    **dict(item),
                    # Skill bodies are large (SKILL.md can be 10k+ chars); the
                    # envelope only carries the core-steps preview. The full
                    # body stays addressable via skill_load (resource_uri), so
                    # the model never loses access - it just does not pay the
                    # full-body token cost on every single call.
                    "body": _compact_text(item.get("body") or "", 2500),
                }
                for item in forced_skill_contents
            ],
            "policy": (
                "Use the plugin catalog for optional discovery through skill_search/skill_suggest/skill_chain, then skill_load only selected bodies and unload them after use. "
                "Read the forced Skill previews (core steps) before planning or calling tools; if a preview lacks a "
                "detail you need, skill_load the full body by name or read its resource_uri. Load referenced bundled "
                "resources through resource_read only when they are relevant."
            ),
        },
        "context_plan": {
            "fingerprint": context_plan_summary.get("context_fingerprint")
            or context_payload.get("context_fingerprint")
            or task_payload.get("context_fingerprint")
            or "",
            "planner_strategy": context_plan_summary.get("planner_strategy") or "",
            "query_focus": list(context_plan_summary.get("query_focus") or ())[:12],
            "recommended_actions": list(context_plan_summary.get("recommended_actions") or ())[:8],
            "warnings": list(context_plan_summary.get("warnings") or ())[:8],
        },
        "framework_context_assembly": {
            "available": bool(framework_summary.get("available")),
            "assembly_fingerprint": framework_summary.get("assembly_fingerprint") or framework_summary.get("context_fingerprint") or "",
            "context_section_keys": list(framework_summary.get("context_section_keys") or ())[:12],
            "retrieval": framework_summary.get("retrieval") or {},
            "compression_policy": framework_summary.get("compression_policy") or framework_summary.get("compression") or {},
        },
        "tool_result_summaries": [_compact_tool_envelope_summary(item) for item in tool_envelopes[:10]],
        "extra_context": compact_extra_context,
    }


def _runtime_resource_read_plan(
    *,
    worker_kind: str,
    resource_refs: list[str],
    stale_refs: tuple[str, ...],
) -> tuple[AgentExecutionResourceReadIntent, ...]:
    intents: list[AgentExecutionResourceReadIntent] = []
    for ref in stale_refs[:4]:
        intents.append(
            AgentExecutionResourceReadIntent(
                uri=_resource_uri(ref),
                mode="head",
                reason="Refresh or inspect stale/superseded observation before using it for planning.",
                max_chars=5000,
            )
        )
    mode, query = _runtime_read_mode(worker_kind)
    for ref in resource_refs[:8]:
        if any(intent.uri == ref for intent in intents):
            continue
        intents.append(
            AgentExecutionResourceReadIntent(
                uri=ref,
                mode=mode,
                query=query,
                reason=_runtime_resource_read_reason(worker_kind),
                max_chars=9000 if worker_kind in {"evidence_judge", "host_pentest"} else 6000,
            )
        )
    return tuple(intents[:10])


def _runtime_tool_intents(
    *,
    worker_kind: str,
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
        or ("tool_search", "tool_detail", "resource_read", "prompt_get", "online_search", "tool_call"),
        limit=12,
    )
    native = _strings(
        tool_preflight.get("native_callable_tool_ids")
        or tool_contract.get("native_callable_tool_ids")
        or _tool_ids_from_catalog(tool_catalog.get("callable_tools")),
        limit=30,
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
                phase=worker_kind,
                intent=_runtime_bootstrap_intent(tool_id, has_resource_refs=bool(resource_refs)),
                required=tool_id in {"tool_search", "tool_detail", "tool_call"} or (tool_id == "resource_read" and bool(resource_refs)),
            )
        )
    for tool_id in _rank_native_tools_for_worker(native, worker_kind=worker_kind)[:16]:
        intents.append(
            AgentExecutionToolIntent(
                tool_id=tool_id,
                source="native_tool_runtime",
                tool_interface="native_adapter",
                risk_level="node_scoped",
                phase=worker_kind,
                intent=_runtime_native_intent(worker_kind, tool_id=tool_id),
                required=False,
                requires_human_gate=tool_id in gated or worker_kind in {"host_pentest"},
                argument_hints={"scope": "use approved task target/scope only", "phase": worker_kind},
            )
        )
    for tool_id in external[:8]:
        intents.append(
            AgentExecutionToolIntent(
                tool_id=tool_id,
                source="external_mcp",
                tool_interface="external_mcp_client",
                risk_level="reviewed_connector",
                phase=worker_kind,
                intent="Use only if the reviewed connector materially improves the current task.",
                required=False,
                requires_human_gate=tool_id in gated,
            )
        )
    return tuple(_dedupe_tool_intents(intents)[:30])


def _runtime_expected_outputs(worker_kind: str) -> tuple[AgentExecutionOutputContract, ...]:
    defaults = (
        AgentExecutionOutputContract(
            key="tool_result_envelopes",
            refs_field="tool_result_envelope_refs",
            description="Compact observation envelopes for each tool call or deferred resource read used by the task.",
            required=False,
        ),
        AgentExecutionOutputContract(
            key="failure_attribution",
            description="Structured cause and repair action when progress stalls, evidence is insufficient, or a tool fails.",
            required=True,
        ),
    )
    mapping = {
        "passive_recon": (
            AgentExecutionOutputContract(key="candidate_assets", description="Normalized candidate assets with source/citation refs.", required=True, evidence_level="candidate"),
        ),
        "dns_ownership": (
            AgentExecutionOutputContract(key="asset_relations", description="Ownership/CDN/WAF/SaaS boundary relations with confidence.", required=True),
        ),
        "web_surface": (
            AgentExecutionOutputContract(key="web_surface", description="HTTP liveness, URLs, paths, API/admin/login entries, screenshots and service facts.", required=True, evidence_level="observation"),
        ),
        "technology_waf": (
            AgentExecutionOutputContract(key="technology_fingerprints", description="Technology, framework, WAF/CDN and shared-hosting fingerprints.", required=True),
        ),
        "safe_validation": (
            AgentExecutionOutputContract(key="candidate_findings", refs_field="evidence_refs", description="Non-destructive validation candidates with target-bound evidence refs.", required=True, evidence_level="candidate"),
        ),
        "host_handoff": (
            AgentExecutionOutputContract(key="pentest_handoff", description="Versioned isolated PentestHandoff per selected target.", required=True),
        ),
        "knowledge_retriever": (
            AgentExecutionOutputContract(key="knowledge_refs", refs_field="knowledge_refs", description="Cited Knowledge hits with TTL/trust/source metadata.", required=True),
        ),
        "skill_loader": (
            AgentExecutionOutputContract(key="skill_refs", refs_field="skill_refs", description="Approved Skill recommendations with applicability reasons.", required=True),
        ),
        "skill_distiller": (
            AgentExecutionOutputContract(key="skill_draft", refs_field="skill_refs", description="Reviewed Skill draft candidate generated from evidence-accepted path.", required=True),
        ),
        "evidence_judge": (
            AgentExecutionOutputContract(key="evidence_judgements", refs_field="evidence_refs", description="Strict evidence level accept/downgrade/repair decisions.", required=True),
        ),
    }
    return (*mapping.get(worker_kind, ()), *defaults)


def _runtime_evidence_requirements(worker_kind: str) -> tuple[str, ...]:
    common = (
        "Bind target-facing observations to the task target, approved asset IDs, host run, or engagement scope.",
        "Keep raw outputs as artifact/resource refs and load exact lines only when the claim requires them.",
    )
    specific = {
        "passive_recon": ("OSINT discoveries remain candidate assets until scope/ownership approval.",),
        "dns_ownership": ("CDN/WAF/cloud/shared IP and third-party SaaS signals require confidence, not automatic ownership.",),
        "web_surface": ("HTTP status, headers, redirects and screenshots are observations, not vulnerability proof.",),
        "technology_waf": ("Fingerprinting should cite multiple signals when possible and preserve uncertainty.",),
        "safe_validation": ("Non-destructive validation can create candidates; promotion needs target-bound evidence.",),
        "host_handoff": ("Handoff must preserve scope snapshot, selected target, evidence refs and per-target isolation.",),
        "knowledge_retriever": ("Knowledge must carry source, fetch/index time, TTL/trust and citation metadata.",),
        "skill_loader": ("Only approved Skills are loadable by default; drafts require operator review.",),
        "skill_distiller": ("Generated Skills must be evidence-backed, de-identified, duplicate-checked and review-gated.",),
        "evidence_judge": ("Downgrade banner-only, stale, superseded, unbound or attempted-only claims.",),
        "host_pentest": ("Command Primitive requires callback, readback, session, or equivalent target-origin proof.",),
    }
    return (*common, *specific.get(worker_kind, ()))


def _runtime_success_criteria(worker_kind: str) -> tuple[str, ...]:
    mapping = {
        "passive_recon": ("Candidate assets are normalized with sources, or coverage gaps are explicit.",),
        "dns_ownership": ("Ownership/boundary confidence and risky shared infrastructure are explicit.",),
        "web_surface": ("Web/API/admin/login/path surface and observation envelopes are available or repair actions are concrete.",),
        "technology_waf": ("Technology/WAF/CDN findings are linked to retrieval/Skill selection hints.",),
        "safe_validation": ("Candidate findings or negative validation evidence are separated from exploit success.",),
        "host_handoff": ("Each selected target has an isolated handoff/run boundary or an explicit blocker.",),
        "knowledge_retriever": ("Relevant Knowledge refs are retrieved with citations and stale content is filtered or marked.",),
        "skill_loader": ("Applicable approved Skills are ranked with reasons, or absence is explained.",),
        "skill_distiller": ("Skill draft or rejection reason is recorded with safety/evidence checks.",),
        "evidence_judge": ("Evidence accept/downgrade/repair decisions are auditable and target-bound.",),
        "host_pentest": ("Host proof-loop has a concrete next state, evidence refs, or repair/fork plan.",),
    }
    return mapping.get(worker_kind, ("Task status, summary, next action and evidence/repair refs are explicit.",))


def _runtime_reflection_policy(worker_kind: str) -> dict[str, Any]:
    return {
        "enabled": worker_kind not in {"supervisor", "host_handoff"},
        "trigger_on": ["blocked", "failed", "deferred", "stale_observation", "evidence_insufficient", "no_progress"],
        "failure_taxonomy": [
            "dependency_missing",
            "target_unreachable",
            "auth_failed",
            "tool_misuse",
            "parser_gap",
            "evidence_insufficient",
            "scope_drift",
            "quota_exhausted",
            "knowledge_stale",
            "skill_mismatch",
            "no_progress",
        ],
        "expected_output": "Classify failure, propose one concrete repair/retry or evidence downgrade, and avoid repeating the same failed call.",
    }


def _runtime_judge_policy(worker_kind: str) -> dict[str, Any]:
    return {
        "enabled": worker_kind in {"safe_validation", "evidence_judge", "host_pentest", "skill_distiller"},
        "judge_worker": "evidence_judge",
        "strict_levels": ["observation", "candidate", "attempted", "l3_candidate", "command_primitive", "l4_control", "l5_impact"],
        "downgrade_policy": "Unbound, stale, superseded, banner-only or attempted-only observations remain candidates or failures.",
    }


def _runtime_tool_loop_policy(worker_kind: str, *, metadata: dict[str, Any]) -> dict[str, Any]:
    return {
        "execution_style": "react_tool_loop_with_plan_execute_and_reflection",
        "llm_decides_next_tool": True,
        "platform_enforces_scope_boundary": True,
        "platform_enforces_evidence_store": True,
        "native_kali_tools_are_builtin_adapters": True,
        "external_mcp_is_optional_connector": True,
        "worker_kind": worker_kind,
        "requires_explicit_host_runtime_start": bool(metadata.get("requires_explicit_host_runtime_start")),
        "raw_output_handling": "ToolResultEnvelope first; focused resource_read on demand; full raw output requires reason.",
        "human_gate_policy": (
            "Operator-visible gates are used for scope expansion, target selection, Skill publish and high-risk Host actions. "
            "Within user-provided direct targets, the model can choose the appropriate start stage and tool path."
        ),
    }


def _runtime_task_prompt(
    *,
    worker_kind: str,
    task_payload: dict[str, Any],
    context_payload: dict[str, Any],
    base_prompt: str = "",
) -> str:
    context_plan = _dict(context_payload.get("context_plan"))
    prompt_parts = [
        base_prompt,
        f"Runtime task: {task_payload.get('task_id') or ''}",
        f"Worker: {worker_kind}; role={task_payload.get('agent_role') or context_payload.get('agent_role') or ''}; phase={task_payload.get('phase') or context_payload.get('current_phase') or ''}",
        f"Objective: {task_payload.get('objective') or ''}",
        f"Next action: {task_payload.get('next_action') or ''}",
        f"Blockers: {', '.join(_strings(task_payload.get('blockers'), limit=6)) or 'none'}",
        f"Context fingerprint: {context_payload.get('context_fingerprint') or task_payload.get('context_fingerprint') or ''}",
        f"Knowledge refs: {', '.join(_strings_from_context(context_payload, 'knowledge_hits', 'source', 'source_id', limit=8)) or 'none'}",
        f"Skill refs: {', '.join(_strings_from_context(context_payload, 'skill_recommendations', 'skill', 'name', limit=8)) or 'none'}",
        (
            "Use ReAct-style tool calls when useful, but keep the final response as JSON with status, summary, "
            "next_action, evidence_judgements, failure_attribution and repair_actions."
        ),
    ]
    if context_plan:
        prompt_parts.append(
            "Context plan: "
            + json.dumps(
                _compact_mapping(
                    {
                        "planner_strategy": context_plan.get("planner_strategy"),
                        "query_focus": context_plan.get("query_focus"),
                        "recommended_actions": context_plan.get("recommended_actions"),
                    },
                    limit=8,
                ),
                ensure_ascii=False,
                default=str,
            )
        )
    return _compact_text("\n".join(part for part in prompt_parts if part), 8000)


def _runtime_read_mode(worker_kind: str) -> tuple[ToolReadMode, str]:
    if worker_kind in {"evidence_judge", "host_pentest", "skill_distiller"}:
        return (
            "grep",
            "regex:HTTP/|status|ok|success|session|callback|readback|proof|evidence|error|failed|timeout|denied",
        )
    if worker_kind in {"safe_validation", "web_surface", "technology_waf"}:
        return "grep", "regex:vulnerable|exposed|admin|login|api|waf|cdn|redirect|error|timeout|denied"
    if worker_kind in {"knowledge_retriever", "skill_loader"}:
        return "jsonpath", "$"
    return "head", ""


def _runtime_resource_read_reason(worker_kind: str) -> str:
    if worker_kind == "evidence_judge":
        return "Inspect exact lines needed to accept, downgrade, or repair evidence claims."
    if worker_kind == "host_pentest":
        return "Inspect proof-loop observations and failures without loading full raw artifacts into the prompt."
    if worker_kind in {"web_surface", "technology_waf", "safe_validation"}:
        return "Inspect focused Web/API/validation output for surface facts, failures, and candidate evidence."
    if worker_kind in {"knowledge_retriever", "skill_loader"}:
        return "Inspect structured context refs to refine retrieval or Skill applicability."
    return "Load only the relevant resource slice required for the current runtime task."


def _runtime_bootstrap_intent(tool_id: str, *, has_resource_refs: bool) -> str:
    if tool_id == "tool_search":
        return "Search native Tool Runtime and reviewed external connector capabilities by role, phase and objective."
    if tool_id == "tool_detail":
        return "Read exact schema, risk, parser, argument and retry metadata before executing a selected tool."
    if tool_id == "resource_read":
        return (
            "Read focused slices from deferred tool/evidence/artifact resources."
            if has_resource_refs
            else "Available after this task creates tool/evidence/resource refs."
        )
    if tool_id == "prompt_get":
        return "Load role, phase, Skill or evidence-judge prompt fragments without expanding the base prompt."
    if tool_id == "tool_call":
        return "Execute a selected native adapter or reviewed external MCP connector through NetSec Tool Runtime."
    return "Use this bootstrap function only if it improves the current model decision."


def _runtime_native_intent(worker_kind: str, *, tool_id: str) -> str:
    """Worker-kind intent used to steer a runtime task without hard-coded flow."""
    intents = {
        "passive_recon": "Collect OSINT/passive discovery facts with source citations.",
        "dns_ownership": "Resolve and correlate ownership, CNAME, CDN/WAF, cloud and third-party boundary signals.",
        "web_surface": (
            "Enumerate the Web surface before closing: root plus common paths (robots.txt, sitemap.xml, login, "
            "admin, api, upload, config backups, .env), and any links/forms/endpoints visible in returned pages. "
            "Record login/admin/upload/API endpoints as structured observations and produce candidate findings for "
            "every real exposure (default credentials, login wall, sensitive path, version disclosure, missing "
            "security headers)."
        ),
        "technology_waf": "Fingerprint technologies, WAF/CDN and framework signals for Knowledge/Skill selection.",
        "safe_validation": "Run non-destructive checks and create candidate evidence only when target-bound.",
        "host_handoff": "Inspect selected targets and create isolated Stage 2 handoff context.",
        "knowledge_retriever": "Retrieve or update cited Knowledge through the Knowledge Gateway.",
        "skill_loader": "Search, inspect or load approved Skills matching current observations.",
        "skill_distiller": "Create a de-identified, evidence-backed Skill draft for review.",
        "evidence_judge": "Inspect evidence refs and tool observations to accept, downgrade or route repair.",
        "host_pentest": "Advance approved Host proof-loop, using gated actions only when the task context allows it.",
    }
    return intents.get(worker_kind, f"Use {tool_id} only if it materially advances this task.")


def _rank_native_tools_for_worker(tool_ids: list[str], *, worker_kind: str) -> list[str]:
    preferences = {
        "supervisor": (
            "agent_view_graph",
            "agent_spawn",
            "agent_wait",
            "agent_finish",
            "agent_send_message",
            "agent_stop",
            "tool_search",
            "tool_detail",
            "resource_read",
            "tool_call",
            "knowledge",
            "skill",
        ),
        "passive_recon": ("subfinder", "amass", "crtsh", "whois", "dnsx", "httpx"),
        "dns_ownership": ("dnsx", "cdncheck", "tlsx", "wafw00f", "httpx"),
        "web_surface": ("httpx", "katana", "whatweb", "browser", "screenshot", "nuclei"),
        "technology_waf": ("whatweb", "wafw00f", "cdncheck", "tlsx", "httpx"),
        "safe_validation": ("nuclei", "httpx", "katana", "curl"),
        "host_handoff": ("resource_read", "tool_search"),
        "knowledge_retriever": ("knowledge", "search", "rag", "online"),
        "skill_loader": ("skill", "resource_read"),
        "skill_distiller": ("skill", "evidence", "resource_read"),
        "evidence_judge": ("evidence", "resource_read", "tool_result"),
        "host_pentest": ("nmap", "metasploit", "netexec", "smb", "curl", "python", "shell"),
    }
    tokens = preferences.get(worker_kind, ())

    def score(tool_id: str) -> tuple[int, str]:
        lowered = tool_id.lower()
        for index, token in enumerate(tokens):
            if token in lowered:
                return (index, tool_id)
        return (len(tokens) + 1, tool_id)

    return sorted(_dedupe(tool_ids), key=score)


def _runtime_max_tool_calls(worker_kind: str, *, context_plan: dict[str, Any]) -> int:
    configured = _int_from_path(context_plan, ("llm_contract", "max_tool_calls"), default=0)
    if configured:
        return configured
    if worker_kind in {"passive_recon", "web_surface", "safe_validation", "host_pentest"}:
        return 8
    if worker_kind in {"knowledge_retriever", "skill_loader", "technology_waf", "dns_ownership", "evidence_judge"}:
        return 6
    return 4


def _target_from_context(context_payload: dict[str, Any], *, target_asset_ids: list[str]) -> str:
    candidates: list[tuple[int, int, str]] = []
    for key in ("target_assets", "selected_assets", "assets"):
        for asset_order, item in enumerate(_list(context_payload.get(key))):
            row = _dict(item)
            if target_asset_ids and str(row.get("asset_id") or "") not in set(target_asset_ids):
                continue
            for field_name in ("url", "host", "domain", "ip", "value", "name"):
                value = str(row.get(field_name) or "").strip()
                if value:
                    has_endpoint = "://" in value or (
                        value.count(":") == 1 and value.rsplit(":", 1)[1].isdigit()
                    )
                    specificity = 0 if field_name == "url" else 1 if has_endpoint else 2
                    candidates.append((specificity, asset_order, value))
    if candidates:
        return min(candidates)[2]
    host_run = _dict(context_payload.get("host_run"))
    handoff = _dict(host_run.get("handoff"))
    target = _dict(handoff.get("target"))
    for field_name in ("url", "host", "ip", "domain", "value"):
        value = str(target.get(field_name) or "").strip()
        if value:
            return value
    return ""


def _risk_mode_from_context(context_payload: dict[str, Any]) -> str:
    safety = _dict(context_payload.get("safety_policy"))
    return str(safety.get("risk_mode") or context_payload.get("risk_mode") or "safe_mode")


def _autonomy_mode_from_context(context_payload: dict[str, Any]) -> str:
    guidance = _dict(context_payload.get("guidance_policy"))
    return str(guidance.get("autonomy_mode") or "bounded_exploration")


def _role_for_worker(worker_kind: str) -> str:
    if worker_kind in {"passive_recon", "dns_ownership", "web_surface", "technology_waf", "safe_validation"}:
        return "web_asset_intelligence"
    if worker_kind in {"host_handoff", "host_pentest"}:
        return "host_pentest"
    if worker_kind == "knowledge_retriever":
        return "knowledge"
    if worker_kind == "skill_distiller":
        return "skill_distiller"
    if worker_kind == "evidence_judge":
        return "evidence_judge"
    return "supervisor"


def _title(value: str) -> str:
    return " ".join(part.capitalize() for part in str(value).replace("-", "_").split("_") if part) or "Runtime Task"


def _model_dump(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, dict):
        return dict(value)
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if hasattr(value, "__dict__"):
        return dict(value.__dict__)
    return {}


def _dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return list(value)
    if isinstance(value, tuple):
        return list(value)
    return []


def _tool_envelopes(value: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in _list(value):
        if isinstance(item, dict):
            rows.append(item)
        elif hasattr(item, "model_dump"):
            rows.append(item.model_dump(mode="json"))
    return rows


def _stale_or_superseded_tool_refs_from_envelopes(envelopes: list[dict[str, Any]]) -> tuple[str, ...]:
    rows: list[str] = []
    for item in envelopes:
        freshness = str(item.get("freshness") or "").lower()
        if freshness in {"stale", "superseded", "expired"} and item.get("envelope_id"):
            rows.append(str(item["envelope_id"]))
    return tuple(_dedupe(rows)[:12])


def _tool_result_resource_refs(envelopes: list[dict[str, Any]]) -> list[str]:
    refs: list[str] = []
    for item in envelopes:
        for hint in _list(item.get("resource_hints")):
            row = _dict(hint)
            value = str(row.get("uri") or "").strip()
            if value:
                refs.append(value)
        for artifact in _list(item.get("artifact_refs")):
            row = _dict(artifact)
            value = str(row.get("artifact_uri") or "").strip()
            if value:
                refs.append(value)
        envelope_id = str(item.get("envelope_id") or "").strip()
        if envelope_id:
            refs.append(f"netsec://tool-result-envelope/{envelope_id}")
    return list(_dedupe(refs))


def _strings_from_context(
    context_payload: dict[str, Any],
    list_key: str,
    nested_key: str,
    value_key: str,
    *,
    limit: int,
) -> list[str]:
    rows: list[str] = []
    for item in _list(context_payload.get(list_key)):
        row = _dict(item)
        if nested_key:
            row = _dict(row.get(nested_key))
        value = row.get(value_key)
        if isinstance(value, str) and value.strip():
            rows.append(value.strip())
    return list(_dedupe(rows))[:limit]


def _compact_tool_envelope_summary(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "envelope_id": item.get("envelope_id") or "",
        "run_id": item.get("run_id") or "",
        "tool_id": item.get("tool_id") or "",
        "tool_family": item.get("tool_family") or "",
        "status": item.get("status") or "",
        "freshness": item.get("freshness") or "",
        "summary": _compact_text(item.get("summary"), 400),
        "failure_class": item.get("failure_class") or "",
        "evidence_level": item.get("evidence_level") or "",
        "resource_hints": [
            _dict(hint).get("uri") for hint in _list(item.get("resource_hints"))[:4] if _dict(hint).get("uri")
        ],
        "artifact_refs": [
            _dict(artifact).get("artifact_uri")
            for artifact in _list(item.get("artifact_refs"))[:4]
            if _dict(artifact).get("artifact_uri")
        ],
    }


def _framework_context_assembly_payload(assembly: dict[str, Any]) -> dict[str, Any]:
    if not assembly:
        return {}
    tool_contract = _dict(assembly.get("tool_contract"))
    compression = _dict(assembly.get("compression_policy"))
    sections = _dict(assembly.get("context_sections"))
    return {
        "available": True,
        "assembly_fingerprint": assembly.get("context_fingerprint") or "",
        "agent_role": assembly.get("agent_role") or "",
        "current_phase": assembly.get("current_phase") or "",
        "objective": _compact_text(assembly.get("objective"), 360),
        "system_prompt_preview": _compact_text(assembly.get("system_prompt"), 700),
        "task_prompt_preview": _compact_text(assembly.get("task_prompt"), 900),
        "context_section_keys": list(sections.keys())[:12],
        "tool_contract": {
            "bootstrap_tool_ids": _strings(tool_contract.get("bootstrap_tool_ids"), limit=12),
            "native_callable_tool_ids": _strings(tool_contract.get("native_callable_tool_ids"), limit=24),
            "external_mcp_tool_ids": _strings(tool_contract.get("external_mcp_tool_ids"), limit=12),
            "missing_required_tool_ids": _strings(tool_contract.get("missing_required_tool_ids"), limit=12),
            "gated_tool_ids": _strings(tool_contract.get("gated_tool_ids"), limit=12),
            "tool_call_policy": _compact_text(tool_contract.get("tool_call_policy"), 500),
        },
        "retrieval": {
            "document_count": len(_list(assembly.get("retrieval_documents"))),
            "citation_count": len(_list(assembly.get("citations"))),
        },
        "compression_policy": {
            "strategy": compression.get("strategy") or "",
            "pinned_budget_hint": compression.get("pinned_budget_hint"),
            "hot_budget_hint": compression.get("hot_budget_hint"),
            "retrieved_budget_hint": compression.get("retrieved_budget_hint"),
            "deferred_policy": _compact_text(compression.get("deferred_policy"), 360),
            "cache_keys": _strings(compression.get("cache_keys"), limit=12),
        },
        "warnings": _strings(assembly.get("warnings"), limit=12),
    }


def _reasoning_patterns(node_id: str) -> tuple[str, ...]:
    mapping = {
        "host_context_bootstrap": ("context_assembly", "plan_and_execute"),
        "web_attack_channel_review": ("plan_execute", "work_order_contract_check", "tool_result_summarization"),
        "web_existence_validation": ("react", "safe_validation", "hypothesis_test_loop", "evidence_calibration"),
        "web_access_validation": ("react", "request_pair_comparison", "hypothesis_test_loop", "reflection_on_failure", "evidence_calibration"),
        "l1_service_recheck": ("react", "plan_execute", "tool_result_summarization"),
        "l2_hypothesis_generation": ("rag_augmented_planning", "plan_execute", "multi_perspective_hypothesis_review"),
        "l3_safe_validation": ("react", "safe_validation", "reflection_on_failure", "evidence_calibration"),
        "poc_strategy_selection": ("plan_execute", "strategy_comparison", "risk_review"),
        "host_high_risk_gate": ("human_in_the_loop", "checkpoint_before_action"),
        "command_primitive_verification": ("react", "proof_loop", "reflection_on_failure", "evidence_judge_feedback"),
        "l4_control_validation": ("react", "feedback_control_validation", "evidence_judge_feedback"),
        "l5_impact_validation": ("plan_execute", "before_after_validation", "evidence_judge_feedback"),
        "host_evidence_judge": ("evidence_judge", "reflection_router", "failure_attribution"),
        "host_repair_reflection": ("reflection", "failure_attribution", "retry_planning", "multi_perspective_repair_review"),
        "host_checkpoint_resume": ("checkpoint_resume", "conversation_fork", "human_in_the_loop", "state_rehydration"),
        "host_report_recovery": ("report_recovery", "skill_distillation_signal", "checkpoint_resume"),
    }
    return mapping.get(node_id, ("react", "plan_execute"))


def _node_objective(node_id: str, state: Any) -> str:
    target = str(getattr(state, "target", "") or "approved target")
    objectives = {
        "host_context_bootstrap": f"Assemble compact Host Agent context for {target}.",
        "web_attack_channel_review": f"Bind every handed-off Web attack channel into a validation work order for {target}.",
        "web_existence_validation": f"Prove which handed-off Web channels exist and respond for {target} (nuclei-safe/ffuf/curl request pairs).",
        "web_access_validation": f"Validate authorization, sensitive-data, IDOR and injection conditions on existing Web channels for {target}.",
        "l1_service_recheck": f"Recheck exposed ports/services and bind observations for {target}.",
        "l2_hypothesis_generation": "Generate vulnerability hypotheses and AttackWorkOrder/TTP branches from current service facts.",
        "l3_safe_validation": "Run or request non-destructive validation and calibrate candidate evidence.",
        "poc_strategy_selection": "Compare mature tool, Metasploit, custom helper and Skill-backed PoC strategies without executing high-risk actions.",
        "host_high_risk_gate": "Present proposed high-risk action, evidence standard and rollback/fork context to the operator.",
        "command_primitive_verification": "Verify Command Primitive with target-side callback/readback/session proof.",
        "l4_control_validation": "Validate feedback-capable control when risk mode and operator approval allow it.",
        "l5_impact_validation": "Validate operator-selected impact with before/after evidence in open_mode or after manual_review approval.",
        "host_evidence_judge": "Judge evidence levels, reject attempted-only claims and route repair/reflection.",
        "host_repair_reflection": "Attribute the blocked proof-loop cause and choose a bounded repair, retry, or checkpoint fork plan.",
        "host_checkpoint_resume": "Prepare or review checkpoint-backed Host resume/fork state without starting target-facing execution.",
        "host_report_recovery": "Summarize report/recovery state and signal Skill distillation candidates.",
    }
    return objectives.get(node_id, f"Execute Host stage node {node_id} for {target}.")


_HOST_NODE_BASE_REF_FIELDS = (
    "evidence_refs",
    "tool_result_envelope_refs",
    "tool_result_resource_refs",
    "knowledge_refs",
    "skill_refs",
    "stale_or_superseded_tool_result_refs",
)

_HOST_NODE_STATE_REF_FIELDS: dict[str, tuple[str, ...]] = {
    "host_context_bootstrap": ("service_finding_refs",),
    "web_attack_channel_review": ("service_finding_refs", "hypothesis_refs", "work_order_refs"),
    "web_existence_validation": (
        "service_finding_refs",
        "hypothesis_refs",
        "work_order_refs",
        "web_existence_refs",
    ),
    "web_access_validation": (
        "service_finding_refs",
        "hypothesis_refs",
        "work_order_refs",
        "web_existence_refs",
        "web_access_refs",
        "credential_accepted_refs",
        "authenticated_surface_refs",
    ),
    "l1_service_recheck": ("service_finding_refs",),
    "l2_hypothesis_generation": (
        "service_finding_refs",
        "hypothesis_refs",
        "work_order_refs",
        "web_existence_refs",
        "web_access_refs",
        "credential_accepted_refs",
        "authenticated_surface_refs",
    ),
    "l3_safe_validation": (
        "hypothesis_refs",
        "work_order_refs",
        "web_existence_refs",
        "web_access_refs",
        "credential_accepted_refs",
        "authenticated_surface_refs",
        "l3_candidate_refs",
    ),
    "poc_strategy_selection": (
        "hypothesis_refs",
        "work_order_refs",
        "l3_candidate_refs",
        "poc_strategy_refs",
    ),
    "host_high_risk_gate": (
        "work_order_refs",
        "l3_candidate_refs",
        "poc_strategy_refs",
        "command_primitive_refs",
        "l4_control_refs",
        "l5_impact_refs",
        "pending_gate_ids",
    ),
    "command_primitive_verification": (
        "work_order_refs",
        "l3_candidate_refs",
        "poc_strategy_refs",
        "command_primitive_refs",
    ),
    "l4_control_validation": (
        "work_order_refs",
        "poc_strategy_refs",
        "command_primitive_refs",
        "l4_control_refs",
    ),
    "l5_impact_validation": (
        "command_primitive_refs",
        "l4_control_refs",
        "l5_impact_refs",
    ),
    "host_evidence_judge": (
        "l3_candidate_refs",
        "poc_strategy_refs",
        "command_primitive_refs",
        "l4_control_refs",
        "l5_impact_refs",
    ),
    "host_repair_reflection": (
        "failure_attribution_refs",
        "repair_actions",
    ),
    "host_checkpoint_resume": ("checkpoint_refs", "resume_plan_refs"),
    "host_report_recovery": (
        "service_finding_refs",
        "hypothesis_refs",
        "work_order_refs",
        "l3_candidate_refs",
        "poc_strategy_refs",
        "command_primitive_refs",
        "l4_control_refs",
        "l5_impact_refs",
    ),
}


def _host_node_state_ref_fields(node_id: str) -> tuple[str, ...]:
    specific = _HOST_NODE_STATE_REF_FIELDS.get(node_id, ())
    return (*_HOST_NODE_BASE_REF_FIELDS, *specific)


def _host_node_uses_attack_channels(node_id: str) -> bool:
    return node_id in {
        "web_attack_channel_review",
        "web_existence_validation",
        "web_access_validation",
        "l2_hypothesis_generation",
        "l3_safe_validation",
    }


_ATTACK_CHANNEL_CONTEXT_LIMIT = 48


def _compact_attack_channels(
    channels: tuple[dict[str, Any], ...],
    *,
    limit: int = _ATTACK_CHANNEL_CONTEXT_LIMIT,
) -> tuple[dict[str, Any], ...]:
    """Compact channel facts for the volatile node context.

    The full channel objects can carry long evidence lists and repeat Stage 1
    metadata.  The model needs identity and binding facts up front; exact bytes
    remain available through evidence refs and resource_read.
    """

    severity_rank = {"critical": 0, "high": 0, "medium": 1, "unknown": 2, "info": 3}
    source_rank = {"stage1_handoff": 0, "l2_work_order": 0, "l3_candidate": 1, "observed_surface": 2}
    ordered = tuple(
        sorted(
            channels,
            key=lambda channel: (
                severity_rank.get(str(channel.get("severity_signal") or "").lower(), 2),
                source_rank.get(str(channel.get("source") or "").lower(), 1),
                str(channel.get("channel_id") or channel.get("finding_id") or ""),
            ),
        )
    )

    rows: list[dict[str, Any]] = []
    for channel in ordered[:limit]:
        if not isinstance(channel, Mapping):
            continue
        row = {
            key: channel.get(key)
            for key in (
                "channel_id",
                "finding_id",
                "category",
                "channel_type",
                "url",
                "param",
                "method",
                "location",
            )
            if channel.get(key) not in (None, "")
        }
        evidence_refs = channel.get("evidence_refs")
        if isinstance(evidence_refs, (list, tuple)) and evidence_refs:
            row["evidence_refs"] = [
                str(item)
                for item in evidence_refs[:2]
                if str(item).strip()
            ]
        if row:
            rows.append(row)
    return tuple(rows)


def _context_refs(
    *,
    node_id: str,
    state: Any,
    context_plan_summary: dict[str, Any],
    framework_summary: dict[str, Any],
    task_metadata: dict[str, Any],
    input_evidence_records: tuple[dict[str, Any], ...],
    stale_refs: tuple[str, ...],
    available_skill_catalog: tuple[dict[str, Any], ...],
    forced_skill_contents: tuple[dict[str, Any], ...],
) -> dict[str, Any]:
    input_evidence_refs = _strings(task_metadata.get("input_evidence_refs"), limit=24)
    extra_context: dict[str, Any] = {}
    if input_evidence_refs:
        extra_context["input_evidence_refs"] = list(input_evidence_refs)
    if input_evidence_records:
        extra_context["input_evidence_records"] = [dict(item) for item in input_evidence_records]
    proof_candidates = task_metadata.get("proof_candidates")
    if isinstance(proof_candidates, list) and proof_candidates:
        extra_context["proof_candidates"] = [
            dict(item) for item in proof_candidates[:8] if isinstance(item, dict)
        ]
    classification_candidates = task_metadata.get("classification_candidates")
    if isinstance(classification_candidates, list) and classification_candidates:
        extra_context["classification_candidates"] = [
            dict(item)
            for item in classification_candidates[:24]
            if isinstance(item, dict)
        ]
    judgement_queue = task_metadata.get("judgement_queue")
    if isinstance(judgement_queue, list) and judgement_queue:
        extra_context["judgement_queue"] = [
            dict(item) for item in judgement_queue[:48] if isinstance(item, dict)
        ]
    state_ref_fields = _host_node_state_ref_fields(node_id)
    all_state_refs = {
        "service_finding_refs": _strings(getattr(state, "service_finding_refs", ()), limit=12),
        "hypothesis_refs": _strings(getattr(state, "hypothesis_refs", ()), limit=12),
        "work_order_refs": _strings(getattr(state, "work_order_refs", ()), limit=12),
        "web_existence_refs": _strings(getattr(state, "web_existence_refs", ()), limit=12),
        "web_access_refs": _strings(getattr(state, "web_access_refs", ()), limit=12),
        "credential_accepted_refs": _strings(getattr(state, "credential_accepted_refs", ()), limit=12),
        "authenticated_surface_refs": _strings(getattr(state, "authenticated_surface_refs", ()), limit=12),
        "l3_candidate_refs": _strings(getattr(state, "l3_candidate_refs", ()), limit=12),
        "poc_strategy_refs": _strings(getattr(state, "poc_strategy_refs", ()), limit=12),
        "command_primitive_refs": _strings(getattr(state, "command_primitive_refs", ()), limit=12),
        "l4_control_refs": _strings(getattr(state, "l4_control_refs", ()), limit=12),
        "l5_impact_refs": _strings(getattr(state, "l5_impact_refs", ()), limit=12),
        "evidence_refs": _strings(getattr(state, "evidence_refs", ()), limit=24),
        "checkpoint_refs": _strings(getattr(state, "checkpoint_refs", ()), limit=12),
        "resume_plan_refs": _strings(getattr(state, "resume_plan_refs", ()), limit=12),
        "failure_attribution_refs": _strings(getattr(state, "failure_attribution_refs", ()), limit=12),
        "tool_result_envelope_refs": _strings(getattr(state, "tool_result_envelope_refs", ()), limit=24),
        "tool_result_resource_refs": _strings(getattr(state, "tool_result_resource_refs", ()), limit=24),
        "knowledge_refs": _strings(getattr(state, "knowledge_refs", ()), limit=16),
        "skill_refs": _strings(getattr(state, "skill_refs", ()), limit=16),
        "pending_gate_ids": _strings(getattr(state, "pending_gate_ids", ()), limit=12),
        "repair_actions": _strings(getattr(state, "repair_actions", ()), limit=12),
        "stale_or_superseded_tool_result_refs": list(stale_refs),
    }
    return {
        "scope": {
            "engagement_id": getattr(state, "engagement_id", ""),
            "handoff_id": getattr(state, "handoff_id", ""),
            "target_asset_id": getattr(state, "target_asset_id", ""),
            "target": getattr(state, "target", ""),
            "objectives": str(
                (getattr(state, "metadata", {}) or {}).get("scope_objectives") or ""
            ),
        },
        "attack_channels": _compact_attack_channels(
            tuple(getattr(state, "attack_channels", ()) or ())
            if _host_node_uses_attack_channels(node_id)
            else ()
        ),
        "attack_channels_omitted_count": (
            max(0, len(tuple(getattr(state, "attack_channels", ()) or ())) - _ATTACK_CHANNEL_CONTEXT_LIMIT)
            if _host_node_uses_attack_channels(node_id)
            else 0
        ),
        "state_refs": {
            key: value
            for key, value in all_state_refs.items()
            if key in state_ref_fields
        },
        "context_plan": {
            "fingerprint": task_metadata.get("context_fingerprint") or getattr(state, "metadata", {}).get("context_fingerprint", ""),
            "planner_strategy": context_plan_summary.get("planner_strategy") or "",
            "query_focus": list(context_plan_summary.get("query_focus") or ())[:12],
            "recommended_actions": list(context_plan_summary.get("recommended_actions") or ())[:8],
            "warnings": list(context_plan_summary.get("warnings") or ())[:8],
        },
        "skill_context": {
            "available_catalog": [
                {
                    "name": str(item.get("name") or ""),
                    "description": _compact_text(item.get("description") or item.get("summary"), 800),
                    "kind": str(item.get("kind") or "plugin"),
                    "version": str(item.get("version") or ""),
                    "allowed_tools": _strings(item.get("allowed_tools"), limit=24),
                }
                for item in available_skill_catalog[:60]
                if isinstance(item, dict)
            ],
            "forced_skill_contents": [dict(item) for item in forced_skill_contents[:12] if isinstance(item, dict)],
            "policy": (
                "Use the enabled catalog for optional discovery. Read every forced Skill body before Host planning or "
                "tool calls, and load referenced bundled resources through resource_read only as needed."
            ),
        },
        "extra_context": extra_context,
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
        return "grep", "regex:success|session|callback|readback|proof|error|failed|timeout|denied"
    if node_id in {"host_repair_reflection", "host_checkpoint_resume"}:
        return "grep", "regex:checkpoint|resume|fork|repair|failure|error|failed|blocked|evidence|stale|superseded"
    if node_id in {"l3_safe_validation", "poc_strategy_selection"}:
        return "grep", "regex:vulnerable|not vulnerable|candidate|error|failed|timeout|missing|denied"
    if node_id == "l1_service_recheck":
        return "tail", ""
    return "head", ""


def _resource_read_reason(node_id: str) -> str:
    if node_id == "host_evidence_judge":
        return "Inspect exact observation lines needed to accept, downgrade or repair evidence claims."
    if node_id == "host_repair_reflection":
        return "Inspect exact blocker, failed observation or stale/superseded tool output before choosing repair."
    if node_id == "host_checkpoint_resume":
        return "Inspect checkpoint/recovery metadata before recommending or preparing resume/fork state."
    if node_id in {"command_primitive_verification", "l4_control_validation", "l5_impact_validation"}:
        return "Confirm proof details from raw tool output without loading the full artifact into the prompt."
    if node_id in {"l3_safe_validation", "poc_strategy_selection"}:
        return (
            "Read prior/input validation evidence only when compact facts are insufficient; "
            "evidence produced by this task is already open."
        )
    return "Load only the relevant slice of deferred tool output when compact facts are insufficient."


_HOST_VALIDATION_REQUIRED_TOOLS = frozenset(
    {
        "curl_http_probe",
        "http_state_change_workflow",
        "httpx_probe",
        "whatweb_fingerprint",
        "kali_bash_exec",
        "sqlmap_safe_probe",
        "ffuf_content_discovery",
        "gobuster_content_discovery",
        "nuclei_fingerprint",
        "nuclei_safe_templates",
        "zap_status",
        "zap_spider",
        "zap_active_scan",
        "zap_findings",
        "browser_verify",
        "browser_session_observe",
        "payload_generate",
        "secret_scan_run",
        "hydra_configured_credential_check",
        "hydra_wordlist_brute",
    }
)

# Nodes where the proof-loop must actively validate channels with the
# specialized toolset, not just probe with curl/bash.
_HOST_VALIDATION_TOOL_NODES = frozenset(
    {
        "web_existence_validation",
        "web_access_validation",
        "l2_hypothesis_generation",
        "l3_safe_validation",
        "command_primitive_verification",
        "l4_control_validation",
        "l5_impact_validation",
    }
)


def _rank_native_tools_for_node(
    tool_ids: list[str],
    *,
    node_id: str,
    obligations: tuple[tuple[str, str], ...],
) -> list[str]:
    """Keep the live catalog order; vulnerability labels are not tool selectors.

    Tool relevance depends on the model-declared mechanism and capability
    requirements, which are not represented by ``claim_class``.  Reordering by
    class here would make known labels privileged and silently push novel
    classes toward whichever generic tools happen to remain.
    """

    del node_id, obligations
    return _dedupe(tool_ids)


def _tool_intents(
    *,
    node_id: str,
    context_plan_summary: dict[str, Any],
    framework_summary: dict[str, Any],
    tool_catalog: dict[str, Any],
    resource_refs: list[str],
    obligations: tuple[tuple[str, str], ...] = (),
) -> tuple[AgentExecutionToolIntent, ...]:
    tool_preflight = context_plan_summary.get("tool_preflight") if isinstance(context_plan_summary.get("tool_preflight"), dict) else {}
    tool_contract = framework_summary.get("tool_contract") if isinstance(framework_summary.get("tool_contract"), dict) else {}
    bootstrap = _strings(
        tool_preflight.get("bootstrap_tool_ids")
        or tool_contract.get("bootstrap_tool_ids")
        or ("tool_search", "tool_detail", "resource_read", "prompt_get", "online_search", "tool_call"),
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
    native_window = _rank_native_tools_for_node(
        native,
        node_id=node_id,
        obligations=obligations,
    )[:24]
    for tool_id in native_window:
        intents.append(
            AgentExecutionToolIntent(
                tool_id=tool_id,
                source="native_tool_runtime",
                tool_interface="native_adapter",
                risk_level="node_scoped",
                phase=node_id,
                intent=_native_intent(node_id),
                # Validation nodes must actively use the specialized toolset;
                # "required" means address the tool (use it, or explicitly
                # justify why a channel does not warrant it) instead of
                # silently falling back to curl/bash probing.
                required=node_id in _HOST_VALIDATION_TOOL_NODES
                and tool_id in _HOST_VALIDATION_REQUIRED_TOOLS,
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
        "web_attack_channel_review": (
            AgentExecutionOutputContract(
                key="work_orders",
                refs_field="work_order_refs",
                description=(
                    "One validation work order per handed-off channel: hypothesis id, "
                    "evidence level/cap, evidence criteria, tool, mode, and evidence standard."
                ),
                required=True,
            ),
        ),
        "web_existence_validation": (
            AgentExecutionOutputContract(key="web_existence_refs", refs_field="web_existence_refs", description="Per-channel existence proof: reachable URL/method, response delta, matched probe.", required=True, evidence_level="observation"),
            AgentExecutionOutputContract(key="channel_verdicts", description="Per-channel verdict journal: confirmed/refuted/unresolved with evidence refs.", required=True),
        ),
        "web_access_validation": (
            AgentExecutionOutputContract(key="web_access_refs", refs_field="web_access_refs", description="Authorization/sensitive-data/injection validation proof per channel.", required=True, evidence_level="l3_candidate"),
            AgentExecutionOutputContract(key="l3_candidates", refs_field="l3_candidate_refs", description="Validated candidate refs that feed PoC strategy selection.", required=True),
            AgentExecutionOutputContract(key="channel_verdicts", description="Per-channel verdict journal: confirmed/refuted/unresolved with evidence refs.", required=True),
        ),
        "l1_service_recheck": (
            AgentExecutionOutputContract(key="service_findings", refs_field="service_finding_refs", description="Target-bound port/service observations.", required=True, evidence_level="observation"),
        ),
        "l2_hypothesis_generation": (
            AgentExecutionOutputContract(key="hypotheses", refs_field="hypothesis_refs", description="Candidate vulnerabilities/TTPs tied to services and work orders.", required=True),
            AgentExecutionOutputContract(key="attack_work_orders", refs_field="work_order_refs", description="Stateful test branches that prevent skipped lifecycle steps.", required=True),
        ),
        "l3_safe_validation": (
            AgentExecutionOutputContract(
                key="l3_candidates",
                refs_field="l3_candidate_refs",
                description=(
                    "Validated candidate refs as objects: id, work_order_ref or channel_ref, "
                    "a concrete vulnerability class, endpoint/url, method, parameter (empty for "
                    "endpoint-level findings), and an exact evidence_ref from this task."
                ),
                required=True,
                evidence_level="l3_candidate",
            ),
        ),
        "poc_strategy_selection": (
            AgentExecutionOutputContract(key="poc_strategy", refs_field="poc_strategy_refs", description="Selected PoC/tool/helper strategy with evidence standard and rollback/fork notes.", required=True),
        ),
        "command_primitive_verification": (
            AgentExecutionOutputContract(
                key="command_primitive",
                refs_field="command_primitive_refs",
                description=(
                    "Command primitive proof objects with id, channel_ref/candidate_ref, class, "
                    "endpoint/url, method, parameter, evidence_ref, proof_type, and note."
                ),
                required=True,
                evidence_level="command_primitive",
            ),
        ),
        "l4_control_validation": (
            AgentExecutionOutputContract(
                key="l4_control",
                refs_field="l4_control_refs",
                description=(
                    "Control proof objects with id, channel_ref/candidate_ref, class, endpoint/url, "
                    "method, parameter, evidence_ref, proof_type, and note."
                ),
                required=True,
                evidence_level="l4_control",
            ),
        ),
        "l5_impact_validation": (
            AgentExecutionOutputContract(
                key="l5_impact",
                refs_field="l5_impact_refs",
                description=(
                    "Impact proof objects with id, channel_ref/candidate_ref, class, endpoint/url, "
                    "method, parameter, evidence_ref, proof_type, and note."
                ),
                required=True,
                evidence_level="l5_impact",
            ),
        ),
        "host_evidence_judge": (
            AgentExecutionOutputContract(key="evidence_judgements", refs_field="evidence_refs", description="Strict level judgement and repair route.", required=True),
        ),
        "host_repair_reflection": (
            AgentExecutionOutputContract(key="failure_attribution", refs_field="failure_attribution_refs", description="Specific blocked/deferred cause tied to observations, tool output, checkpoint or gate state.", required=True),
            AgentExecutionOutputContract(key="repair_actions", refs_field="repair_actions", description="Concrete repair/retry/fork actions with prerequisites and evidence expectations.", required=True),
            AgentExecutionOutputContract(key="resume_plans", refs_field="resume_plan_refs", description="Checkpoint-backed resume/fork plan when retrying in-place would lose auditability.", required=False),
        ),
        "host_checkpoint_resume": (
            AgentExecutionOutputContract(key="checkpoint_refs", refs_field="checkpoint_refs", description="Concrete checkpoint ids or paths selected for resume/fork.", required=True),
            AgentExecutionOutputContract(key="resume_plans", refs_field="resume_plan_refs", description="Prepared resume/fork plan with source checkpoint, reason, gate status and next runtime action.", required=True),
        ),
    }
    return (*mapping.get(node_id, ()), *defaults)


def _evidence_requirements(node_id: str) -> tuple[str, ...]:
    common = (
        "Bind every claim to the approved target asset/host/port/run.",
        "Keep raw tool outputs as artifact refs; quote only focused slices when needed.",
    )
    specific = {
        "web_existence_validation": (
            "Existence proof requires a target-facing request pair: baseline vs probe with status/body delta, not a tool banner.",
            "A probe that returns the same response as baseline is negative evidence for that channel, not a finding.",
            "A 302/401/403 redirect to a login page is NOT refuted evidence: the channel exists but sits behind an authentication wall. "
            "A reachable channel MUST still emit a web_existence_ref (request pair proving the application answers at that URL/method, "
            "including the 302/401/403 response); verdict it unresolved and carry repair_actions describing the missing "
            "session capability for the access stage. Only a bounded probe that proves "
            "the URL/path does not exist (e.g. consistent 404/410 across methods and a matched negative baseline) may be refuted without "
            "a web_existence_ref, and it must include tool evidence + attempted_alternatives.",
        ),
        "web_access_validation": (
            "Validate EVERY handed-off channel and emit a verdict/ref for each one; do not stop after confirming a few channels.",
            "Access validation requires request pairs (unauthenticated vs authenticated, object A vs object B) with exact URL/method/params.",
            "Client-side hints are hypotheses; only target-side response deltas or browser-observed behavior upgrade evidence.",
            "Authentication wall first: search the live capability catalog for an evidence-appropriate way "
            "to establish and record a session before validating protected channels. Default/lab credentials "
            "are one possible bounded experiment on an authorized lab target, not a mandatory sequence.",
            "Do not map a vulnerability class or surface type to a fixed tool. Use the observed mechanism, "
            "required evidence shape and live tool catalog to choose the smallest capable instrument, and "
            "replace it when its evidence cannot distinguish the hypothesis.",
        ),
        "web_surface": (
            "Enumerate paths before closing: robots.txt, sitemap.xml, login, admin, api, upload, config backups and .env, "
            "plus links/forms/endpoints visible in returned pages.",
            "Record login/admin/upload/API endpoints as structured observations (login_interfaces, admin_interfaces, "
            "upload_endpoints, api_endpoints, observed_paths).",
            "Produce at least one candidate finding when a real exposure exists (default credentials, login wall, sensitive "
            "path, version disclosure, missing security headers). A zero-candidate assessment is only valid with explicit "
            "negative probes for each likely path.",
        ),
        "l1_service_recheck": (
            "Banner or open port is observation only; it is not vulnerability proof.",
            "Reachability: an open port is NOT reachability. Confirm with a target-facing request (curl/httpx) that "
            "returns a valid server answer (2xx/3xx/4xx).",
            "Only declare the target unreachable after at least two independent probes agree (e.g. nmap + curl/httpx + ping) "
            "with exact evidence; otherwise treat it as unresolved and retry with another tool or network view.",
        ),
        "l3_safe_validation": (
            "Positive L3 requires target-side output, matched template evidence, or explicit safe validation facts.",
            "Durable state changes require http_state_change_workflow with a rollback request in the same call; a one-shot change plus a promise to restore later is invalid.",
        ),
        "command_primitive_verification": ("Command Primitive requires callback, readback, session, or equivalent target-origin proof.",),
        "l4_control_validation": ("L4 requires feedback-capable control; blind attempted execution is insufficient.",),
        "l5_impact_validation": ("L5 requires operator-selected impact with before/after or externally observable proof.",),
        "host_evidence_judge": ("Downgrade attempted-only, stale, superseded, or unbound evidence instead of promoting it.",),
        "host_repair_reflection": (
            "Repair actions must cite the blocker, failed tool result, stale observation, missing evidence or checkpoint they address.",
            "Retry/fork plans preserve prior evidence and do not overwrite the original path.",
        ),
        "host_checkpoint_resume": (
            "Resume plans must bind to concrete checkpoint ids/paths and keep previous evidence immutable.",
            "Preparing resume is local state management; target-facing resumed execution remains a separate runtime action.",
        ),
    }
    return (*common, *specific.get(node_id, ()))


def _success_criteria(node_id: str) -> tuple[str, ...]:
    mapping = {
        "host_context_bootstrap": ("Context, Skill, Knowledge, Tool Runtime and deferred resource refs are assembled.",),
        "web_attack_channel_review": ("Every handed-off channel has a work order, or no-channel is explicitly justified before falling back to L1.",),
        "web_existence_validation": ("Each channel has a confirmed/refuted/unresolved verdict with request-pair evidence, or the node explicitly requests repair.",),
        "web_access_validation": ("Each existing channel has an access verdict with exact request pairs; validated candidates carry evidence refs.",),
        "l1_service_recheck": ("Fresh service observations are available or the node explicitly requests a bounded tool run.",),
        "l2_hypothesis_generation": ("At least one service-bound hypothesis/work order exists, or no viable hypothesis is explained.",),
        "l3_safe_validation": ("Validated/negative L3 evidence is separated from attempted execution.",),
        "poc_strategy_selection": ("A strategy is selected with evidence criteria and human-gate metadata, without high-risk execution.",),
        "host_high_risk_gate": ("Operator decision is recorded, or a pending gate remains visible with exact action context.",),
        "command_primitive_verification": ("Command Primitive proof ref exists; otherwise reflection proposes concrete repair/retry.",),
        "l4_control_validation": ("L4 feedback-control proof exists or a gated/negative result is explicit.",),
        "l5_impact_validation": ("L5 impact proof exists or the impact path is explicitly deferred/rejected.",),
        "host_evidence_judge": ("Accepted evidence, downgrade, blocker, or repair route is explicit and auditable.",),
        "host_repair_reflection": ("A concrete failure attribution maps to bounded repair actions or a checkpoint-backed fork/resume plan.",),
        "host_checkpoint_resume": ("A resumable checkpoint/fork plan is visible, or unrecoverable checkpoint absence is explicit.",),
        "host_report_recovery": ("Report/recovery refs are ready and Skill distillation signal is preserved.",),
    }
    return mapping.get(node_id, ("Node status, next action and evidence refs are explicit.",))


def _reflection_policy(node_id: str) -> dict[str, Any]:
    return {
        "enabled": node_id not in {"host_context_bootstrap", "host_high_risk_gate", "host_checkpoint_resume", "host_report_recovery"},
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
        "expected_output": "repair_actions with one concrete retry, alternate tool, narrower scope, evidence downgrade, or checkpoint resume/fork plan.",
    }


def _judge_policy(node_id: str) -> dict[str, Any]:
    return {
        "enabled": node_id
        in {
            "web_existence_validation",
            "web_access_validation",
            "l3_safe_validation",
            "command_primitive_verification",
            "l4_control_validation",
            "l5_impact_validation",
            "host_evidence_judge",
            "host_repair_reflection",
        },
        "judge_worker": "host_evidence_judge",
        "strict_levels": ["attempted", "l3_candidate", "command_primitive", "l4_control", "l5_impact"],
        "downgrade_policy": "Unbound, stale, superseded, banner-only or attempted-only observations remain candidates or failures.",
    }


def _tool_loop_policy(node_id: str, *, owns_attack_tools: bool) -> dict[str, Any]:
    policy: dict[str, Any] = {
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
    # Semi-autonomous routing (V2-D A1): only the declared Host branch points let
    # the model propose the next proof-loop transition.  Without this contract
    # in the envelope the switch was unreachable - the model was never asked for
    # ``model_next_proposal``, so every transition silently fell back to the
    # deterministic route and the declared model judgement never participated.
    legal_next = model_route_options(node_id)
    if legal_next:
        policy["next_transition_proposal"] = {
            "field": "model_next_proposal",
            "legal_values": list(legal_next),
            "requirement": (
                "When you have finished this node's work, add the optional top-level key "
                "model_next_proposal to the final JSON contract with exactly one of the legal values. The "
                "platform validates it and keeps the deterministic transition for any other value, so never "
                "invent a value outside the list."
            ),
            "guard": model_route_guidance(node_id),
            "enforced_by": "netsec_legacy_v2_runtime.host_target_loop",
        }
    return policy


def _host_node_task_prompt(
    *,
    node_id: str,
    state: Any,
    base_prompt: str = "",
    obligations: tuple[tuple[str, str], ...] = (),
) -> str:
    channels = tuple(getattr(state, "attack_channels", ()) or ())
    state_ref_fields = _host_node_state_ref_fields(node_id)
    state_ref_sources = {
        "service_finding_refs": getattr(state, "service_finding_refs", ()),
        "hypothesis_refs": getattr(state, "hypothesis_refs", ()),
        "work_order_refs": getattr(state, "work_order_refs", ()),
        "web_existence_refs": getattr(state, "web_existence_refs", ()),
        "web_access_refs": getattr(state, "web_access_refs", ()),
        "credential_accepted_refs": getattr(state, "credential_accepted_refs", ()),
        "authenticated_surface_refs": getattr(state, "authenticated_surface_refs", ()),
        "l3_candidate_refs": getattr(state, "l3_candidate_refs", ()),
        "poc_strategy_refs": getattr(state, "poc_strategy_refs", ()),
        "command_primitive_refs": getattr(state, "command_primitive_refs", ()),
        "l4_control_refs": getattr(state, "l4_control_refs", ()),
        "l5_impact_refs": getattr(state, "l5_impact_refs", ()),
        "evidence_refs": getattr(state, "evidence_refs", ()),
        "checkpoint_refs": getattr(state, "checkpoint_refs", ()),
        "resume_plan_refs": getattr(state, "resume_plan_refs", ()),
        "failure_attribution_refs": getattr(state, "failure_attribution_refs", ()),
        "tool_result_envelope_refs": getattr(state, "tool_result_envelope_refs", ()),
        "tool_result_resource_refs": getattr(state, "tool_result_resource_refs", ()),
        "knowledge_refs": getattr(state, "knowledge_refs", ()),
        "skill_refs": getattr(state, "skill_refs", ()),
    }
    state_ref_lines = [
        f"{field}: {', '.join(_strings(state_ref_sources.get(field, ()), limit=8)) or 'none'}"
        for field in state_ref_fields
        if field != "stale_or_superseded_tool_result_refs"
    ]
    facts = [
        f"Host node: {node_id}",
        f"Target: {getattr(state, 'target', '')}",
        f"Risk mode: {getattr(state, 'risk_mode', '')}; autonomy: {getattr(state, 'autonomy_mode', '')}",
        # What this lane owes, in the ledger's own terms.  The lane used to work only from
        # the channels the handoff carried and the work orders the model itself invented, so
        # an obligation the ledger had opened could go undecided even while the lane ran: the
        # denominator and the to-do list were different objects (measured on the fourth
        # acceptance run, 2026-09-21: 232 obligations, 155 left pending).
        (
            "Obligations this lane owes (unit|class): "
            + "; ".join(f"{unit}|{claim_class}" for unit, claim_class in obligations[:40])
            if obligations
            else "Obligations this lane owes (unit|class): none recorded for this target"
        ),
        (
            "Attack channels from Stage 1 (channel_id is the exact binding id): "
            + "; ".join(
                "channel_id="
                + str(ch.get("channel_id") or ch.get("finding_id") or "")
                + f"; category={str(ch.get('category') or '')}"
                + f"; method={str(ch.get('method') or '')}"
                + f"; url={str(ch.get('url') or '')}"
                + f"; param={str(ch.get('param') or '')}"
                for ch in channels[:8]
            )
            if channels
            else "Attack channels from Stage 1: none"
        )
        if _host_node_uses_attack_channels(node_id)
        else "Attack channels from Stage 1: not part of this node's input contract",
        *state_ref_lines,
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
    """Node-specific intent used to steer the model without hard-coding order."""
    intents = {
        "web_attack_channel_review": "Inspect registered adapters and schemas only; no target-facing execution until work orders are bound.",
        "web_existence_validation": (
            "Run bounded existence probes (nuclei-safe, ffuf, curl request pairs) and record response-delta evidence per channel. "
            "A redirect to a login wall is not refutation; mark the channel unresolved for access-stage authentication handling."
        ),
        "web_access_validation": (
            "Establish any required session first. Then inspect each work order's mechanism, preconditions "
            "and evidence_shapes, compare them with the live tool catalog's declared capabilities, and "
            "choose the smallest bounded tools that can produce the required evidence. Do not use a fixed "
            "tool recipe for a vulnerability class."
        ),
        "l1_service_recheck": "Collect service/fingerprint observations inside the approved target boundary.",
        "l2_hypothesis_generation": "Support hypothesis generation with targeted facts, not fixed exploit mappings.",
        "l3_safe_validation": (
            "Validate each work order from its declared mechanism, preconditions, expected effect and "
            "evidence_shapes, using the live tool catalog to select tools by declared capability and risk. "
            "There is no fixed tool chain per vulnerability class. Reuse a recorded session through "
            "session-aware tools, batch independent experiments, and emit a structured candidate only when "
            "the target-bound evidence matches the declared evidence shape. An unprobed order becomes an "
            "unresolved channel_verdict with missing evidence and a repair action -- never an l3_candidate. "
            "Batch independent probes in one turn when their risk, target state and evidence dependencies "
            "do not conflict."
        ),
        # lab-shape-ok: 英文单词 modules 指"成熟工具/组件"，不是目标路径
            "poc_strategy_selection": "Inspect the available mature tools and helper capabilities before proposing a gated strategy.",
        "command_primitive_verification": "Execute only after gate/risk conditions and capture target-origin proof as evidence.",
        "l4_control_validation": "Execute only after gate/risk conditions and capture target-origin proof as evidence.",
        "l5_impact_validation": "Execute only after gate/risk conditions and capture target-origin proof as evidence.",
        "host_repair_reflection": "Inspect failed observations, dependency state, prior attempts and checkpoint state before proposing repair.",
        "host_checkpoint_resume": "Prepare or inspect local checkpoint resume/fork state without starting target-facing execution.",
    }
    return intents.get(node_id, "Use only when relevant to the node objective and current context.")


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
    except (TypeError, ValueError):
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
