"""Agent guidance policy, transition evidence and prompt-brief projection."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal
from netsec_agent_framework import (
    canonical_context_fingerprint,
)
from netsec_knowledge_service import (
    KnowledgeSearchHit,
)
from netsec_v2_contracts import (
    Asset,
    HostRunRecord,
    RiskMode,
    ScopePolicySnapshot,
)
from .agent_context_text import _compact_event_text, _external_mcp_server_index
from .flow_state_projection import _dedupe_preserve_order
from .conversation_memory import (
    ConversationMemorySnapshot,
)
from .context_planner import (
    AgentContextPackPlan,
)
from .localization import response_language_instruction, response_language_label
from .operator_intake import (
    OperatorIntakePlan,
)
from .store import (
    WebAssessmentRecord,
)
from .tool_capabilities import (
    AgentToolCapabilityCatalog,
)
from .app_models import (
    AgentContextCacheSnapshot,
    AgentContextRequest,
    AgentForcedSkillContent,
    AgentGuidancePolicy,
    AgentPromptBrief,
    AgentSafetyPolicy,
    AgentSkillCatalogEntry,
    FlowStateResponse,
    OperatorConversationTurn,
)
from .skill_selection import (
    render_skill_recommendations,
)
from .obligation_workspace import (
    render_obligation_workspace,
)


def _build_agent_guidance_policy(
    *,
    agent_role: str,
    flow_state: FlowStateResponse,
    host_run: HostRunRecord | None,
    scope_snapshot: ScopePolicySnapshot,
    target_assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    autonomy_mode_override: Literal[
        "bounded_exploration",
        "balanced_verification",
        "lab_expansive",
        "operator_gated",
    ]
    | None = None,
) -> AgentGuidancePolicy:
    risk_mode = (
        host_run.handoff.risk_mode if host_run is not None else scope_snapshot.risk_mode
    )
    inferred_mode = _agent_autonomy_mode(
        agent_role=agent_role, risk_mode=risk_mode, flow_state=flow_state
    )
    autonomy_mode = autonomy_mode_override or inferred_mode
    expansive = autonomy_mode == "lab_expansive"
    operator_gated = autonomy_mode == "operator_gated"
    target_count = max(1, len(target_assets))
    hard_boundaries = (
        "Stay inside the immutable ScopePolicySnapshot, denied patterns, approved assets, and selected Host handoff.",
        "Do not convert newly observed domains, IPs, redirects, credentials, or SaaS tenants into executable targets without approval.",
        "Do not claim vulnerability, RCE, command primitive, L4, or L5 success without current target-bound evidence.",
        "Target-facing execution must still pass ScopeGuard, PolicyEngine, the selected risk mode, and audit/evidence handling.",
    )
    soft_constraints = (
        "Treat stage guidance as a compass, not a script: choose tools and parameters based on current evidence.",
        "Prefer progress-producing probes over repeating the same failed command or parser assumption.",
        "Keep two to four competing hypotheses alive when evidence is incomplete, then prune by tool feedback.",
        "When blocked by local tools, dependencies, quota, or policy, emit an action candidate instead of silently stopping.",
    )
    if expansive:
        soft_constraints = soft_constraints + (
            "In expansive autonomy, bias toward trying reasonable alternate tools, payload encodings, service probes, and proof paths inside approved scope.",
            "High-risk ideas may be proposed freely; execution follows the selected risk mode rather than hidden tool restrictions.",
        )
    elif operator_gated:
        soft_constraints = soft_constraints + (
            "The current state is operator-gated: keep reasoning useful, summarize choices, and avoid forcing a phase jump.",
        )

    return AgentGuidancePolicy(
        autonomy_mode=autonomy_mode,
        hard_boundaries=hard_boundaries,
        soft_constraints=soft_constraints,
        exploration_budget={
            "max_parallel_hypotheses": 6
            if expansive
            else (4 if autonomy_mode == "balanced_verification" else 3),
            "max_repair_attempts_before_action": 4 if expansive else 2,
            "allow_tool_substitution": not operator_gated,
            "allow_branching": expansive or agent_role == "host_pentest",
            "allow_high_risk_proposals": expansive
            or risk_mode in {RiskMode.MANUAL_REVIEW, RiskMode.OPEN_MODE},
            "target_batch_size_hint": min(target_count, 5 if expansive else 2),
        },
        allowed_state_transitions=_agent_allowed_state_transitions(
            agent_role, flow_state.current_phase
        ),
        transition_evidence=_agent_transition_evidence(
            agent_role=agent_role,
            host_run=host_run,
            assessment=assessment,
        ),
        drift_signals=(
            "Tool target does not match target_asset_ids, handoff target, or approved scope snapshot.",
            "The model is inferring exploitability from banner/title/string match without validation evidence.",
            "The same failed tool category repeats without parameter, tool, or hypothesis change.",
            "The next proposed phase skips required evidence or user confirmation.",
            "New infrastructure appears that has not been normalized, attributed, and approved.",
        ),
        stall_recovery_actions=(
            "Change tool or profile while preserving the same approved target and evidence objective.",
            "Narrow batch size and re-run readiness checks when output is truncated, rate-limited, or noisy.",
            "Create AgentActionCandidate for local dependency/tool repair, policy review, or checkpoint resume.",
            "Fork from the latest checkpoint when a valid alternate hypothesis would overwrite evidence trail.",
            "Ask the operator for a decision only when the next action changes scope, risk, credentials, or impact.",
        ),
        stop_conditions=(
            "No approved Stage2-ready target exists for the requested action.",
            "The next action requires scope expansion or off-target interaction.",
            "Evidence cannot distinguish attempted from successful after bounded alternate attempts.",
            "Required local tool/provider configuration is missing and cannot be repaired inside the current action envelope.",
        ),
        operator_escalation_points=(
            "Approve candidate assets, quota increases, target expansion, or third-party/SaaS ownership uncertainty.",
            "Approve Host resume/start when checkpoint recovery or high-risk proof path is selected.",
            "Approve high-risk execution when the active risk mode is manual_review.",
        ),
        operator_override=autonomy_mode_override,
        rationale=(
            (
                f"Operator requested {autonomy_mode_override} instead of inferred {inferred_mode}. "
                if autonomy_mode_override is not None
                and autonomy_mode_override != inferred_mode
                else ""
            )
            + "Use a wider autonomy envelope in lab modes to preserve LLM testing ability, while keeping hard gates limited "
            "to authorization scope, evidence discipline, and the selected risk mode."
        ),
    )


def _agent_autonomy_mode(
    *,
    agent_role: str,
    risk_mode: RiskMode,
    flow_state: FlowStateResponse,
) -> Literal[
    "bounded_exploration", "balanced_verification", "lab_expansive", "operator_gated"
]:
    if risk_mode is RiskMode.OPEN_MODE:
        return "lab_expansive"
    if risk_mode is RiskMode.MANUAL_REVIEW and agent_role == "host_pentest":
        return "balanced_verification"
    if agent_role == "web_asset_intelligence":
        return (
            "balanced_verification"
            if risk_mode is RiskMode.MANUAL_REVIEW
            else "bounded_exploration"
        )
    if (
        risk_mode is RiskMode.SAFE_MODE
        and flow_state.blockers
        and flow_state.current_phase in {"scope_confirmation", "stage2_handoff"}
    ):
        return "operator_gated"
    if risk_mode is RiskMode.MANUAL_REVIEW or agent_role == "host_pentest":
        return "balanced_verification"
    return "bounded_exploration"


def _agent_allowed_state_transitions(
    agent_role: str, current_phase: str
) -> tuple[str, ...]:
    if agent_role == "web_asset_intelligence":
        return (
            f"{current_phase} -> scope_confirmation when ownership/scope uncertainty appears",
            f"{current_phase} -> web_surface_assessment when assets are approved and probe quota is available",
            f"{current_phase} -> stage2_handoff when the Supervisor selects approved Stage2-ready assets: Web-covered domain targets or explicit IP/service targets",
            f"{current_phase} -> agent_action_queue when tools, quota, policy, or local dependencies block progress",
        )
    if agent_role == "host_pentest":
        return (
            f"{current_phase} -> host_pentest_running after explicit Host run Start",
            f"{current_phase} -> proof_loop when service facts and candidate hypotheses are evidence-backed",
            f"{current_phase} -> command_primitive only with callback/readback evidence",
            f"{current_phase} -> host_run_review when terminal status, evidence sync, or recovery action is available",
            f"{current_phase} -> agent_action_queue when checkpoint resume, tool repair, or user approval is required",
        )
    return (
        f"{current_phase} -> asset_discovery when no candidate assets exist",
        f"{current_phase} -> web_surface_assessment when approved assets need Stage 1 coverage",
        f"{current_phase} -> stage2_handoff when the LLM/Supervisor selects approved Stage2-ready targets",
        f"{current_phase} -> report when evidence and run state are sufficient for review",
    )


def _agent_transition_evidence(
    *,
    agent_role: str,
    host_run: HostRunRecord | None,
    assessment: WebAssessmentRecord | None,
) -> tuple[str, ...]:
    if agent_role == "web_asset_intelligence":
        return (
            "Approved asset ids are present in the latest Web assessment asset_ids.",
            "Web surface conclusions cite target-bound evidence refs or command artifacts.",
            "Web findings remain candidate/L3-prep unless safe validation output supports them.",
            "Stage 2 handoff includes approved scope snapshot, resolved target, Web surface, hypotheses, Skills, and evidence refs.",
        )
    if agent_role == "host_pentest":
        return (
            "Service facts are refreshed or linked to handoff evidence before PoC selection.",
            "PoC success requires callback, readback, or before/after target-side evidence.",
            "Command Primitive requires exact target-origin command output or session transcript.",
            "L4/L5 transitions require explicit gate approval and before/after evidence.",
            "Checkpoint resume references a concrete checkpoint id and keeps source run evidence immutable.",
        )
    return (
        "Flow phase is derived from LLM/Supervisor route metadata plus approved assets, Stage2-ready assets, Host runs, and evidence state.",
        "Recommended actions map to available UI/API actions and provide options for the LLM/Supervisor rather than forcing a scripted path.",
    )


def _build_agent_prompt_brief(
    *,
    engagement_id: str,
    request: AgentContextRequest,
    agent_role: str,
    flow_state: FlowStateResponse,
    target_assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_run: HostRunRecord | None,
    available_skill_catalog: tuple[AgentSkillCatalogEntry, ...],
    skill_catalog_total: int = 0,
    forced_skill_contents: tuple[AgentForcedSkillContent, ...],
    knowledge_hits: tuple[KnowledgeSearchHit, ...],
    safety_policy: AgentSafetyPolicy,
    guidance_policy: AgentGuidancePolicy,
    operator_intake: OperatorIntakePlan | None = None,
    conversation_tail: tuple[OperatorConversationTurn, ...] = (),
    context_cache: AgentContextCacheSnapshot | None = None,
    conversation_memory: ConversationMemorySnapshot | None = None,
    tool_catalog: AgentToolCapabilityCatalog | None = None,
    context_plan: AgentContextPackPlan | None = None,
    mcp_servers_path: str = "configs/shared/runtime.defaults.yaml",
    skill_selection: Any = None,
    obligation_workspace: Mapping[str, Any] | None = None,
) -> AgentPromptBrief:
    language_instruction = response_language_instruction(request.response_language)
    language_label = response_language_label(request.response_language)
    target_summary = (
        ", ".join(
            f"{asset.asset_type.value}:{asset.value}" for asset in target_assets[:4]
        )
        or "no explicit target"
    )
    skill_recommendation_lines, skill_tier_policy = (
        render_skill_recommendations(skill_selection)
        if skill_selection is not None
        else ([], "")
    )
    catalog_preview = (
        "; ".join(
            f"{item.name}: {item.description}" for item in available_skill_catalog[:12]
        )
        or "none"
    )
    forced_skill_names = (
        ", ".join(item.name for item in forced_skill_contents) or "none"
    )
    forced_skill_strategy = ""
    if forced_skill_contents:
        strategy_rows = []
        for _forced in forced_skill_contents[:4]:
            _name = str(getattr(_forced, "name", "") or "").strip()
            _body = str(getattr(_forced, "body", "") or "").strip()
            if _name:
                strategy_rows.append(f"[{_name}] {_body[:600]}")
        if strategy_rows:
            forced_skill_strategy = (
                "FORCED STRATEGY (mandatory - follow these first, do not treat as optional reference): "
                + " | ".join(strategy_rows)
            )
    top_knowledge_sources = (
        ", ".join(hit.source.source_id for hit in knowledge_hits[:3]) or "none"
    )
    top_tool_names = (
        ", ".join(
            tool.tool_id
            for tool in (tool_catalog.callable_tools[:6] if tool_catalog else ())
        )
        or "none"
    )
    has_auth_wall = bool(
        assessment is not None
        and (
            assessment.web_surface.login_interfaces
            or assessment.web_surface.admin_interfaces
            or any(
                str(getattr(finding, "category", "") or "").lower()
                in {
                    "auth",
                    "access-control",
                    "credential-leak",
                    "authorization",
                    "verification",
                }
                for finding in (assessment.candidate_findings if assessment else ())
            )
        )
    )
    access_strategy_guidance = (
        # F80 (r22, 2026-09-17): the old text ended at "request an operator gate
        # for any single login attempt" -- it named the wall and stopped, so an
        # agent that solved the wall had no instruction to *record* the session
        # and the crawler (which only reuses a recorded session) kept reporting
        # the login-walled surface as unprobed.  It also framed the attempt as an
        # approval request rather than the bounded, model-chosen action the
        # operator decision makes it.
        "Access strategy: this target currently has a login/auth/verification wall. If the forced Skills include "
        "credential-leak-search, captcha-challenge-handling or waf-challenge-bypass, follow their procedures before "
        "improvising: classify the wall, prefer legitimate non-interactive routes, and assemble candidate credentials "
        "from what is already in hand -- the engagement's registered test identities (`test_identity_read`), the "
        "platform's generic default/wordlist candidates (`credential_candidate_query`), and public intelligence "
        "(Knowledge; evidence_eligible=false, only target-facing results become observations). You choose which "
        "candidates to try and in what order; attempts are bounded (<=5 per origin) and stop immediately on any "
        "lockout/challenge signal, recording the stop reason. A successful login only counts once the session is "
        "*recorded*: capture the cookies and call `browser_session_create` for this origin so the surface crawler and "
        "later channels reuse it instead of re-authenticating. If no session can be established, say so explicitly -- "
        "the login-walled surface stays a coverage gap, it does not become covered."
        if has_auth_wall
        else ""
    )
    candidate_channel_count = sum(
        1
        for finding in (assessment.candidate_findings if assessment is not None else ())
        if getattr(finding, "channel_type", None) or getattr(finding, "url", None)
    )
    # The Host run agent is where the handed-over channels actually arrive: the
    # assessment that carries them is a Stage-1 *output*, so the supervisor's
    # count is still 0 when it plans.  Reading the handoff hypotheses keeps the
    # "fan out independent channels" rule reachable on the node that validates
    # them (r8/r9 never spawned a subagent at all).
    if agent_role == "host_pentest" and host_run is not None:
        handoff = getattr(host_run, "handoff", None)
        handed_over = len(tuple(getattr(handoff, "hypotheses", ()) or ()))
        candidate_channel_count = max(candidate_channel_count, handed_over)
    parallel_validation_guidance = (
        f"Parallel validation: {candidate_channel_count} independent attack channels were handed over. "
        "If they are truly independent, prefer agent_spawn per-channel validators (profiles: sql_injection_validator, "
        "xss_validator, web_access_control_validator, access_strategy_researcher), then agent_wait and synthesize "
        "the completion reports; do not validate every channel serially in this context. Keep live subagents <= 4."
        if agent_role in {"supervisor", "host_pentest"} and candidate_channel_count >= 2
        else ""
    )
    system_prompt = (
        f"You are NetSec Agent acting as {agent_role} for engagement {engagement_id}. "
        "You are the judgement layer: choose routes, hypotheses, tools, retrieval needs, and repair attempts from current evidence. "
        f"Use autonomy mode {guidance_policy.autonomy_mode}: explore freely inside the envelope, "
        f"while the platform supplies schemas, target-lock, audit, persistence, budgets and evidence transitions. "
        f"Hard boundaries: {'; '.join(guidance_policy.hard_boundaries[:3])}. "
        f"Stall recovery: {'; '.join(guidance_policy.stall_recovery_actions[:3])}. "
        "Enabled plugin Skills are exposed through a lightweight metadata index. Use skill_search/skill_suggest for discovery, "
        "skill_chain for related validation paths, skill_load for one selected body, and skill_unload when optional guidance is no longer needed. "
        "The catalog below is a curated subset: many Skills (MITRE techniques, CIS controls, NIST families, WSTG cases, "
        "attack and post-exploitation playbooks) are NOT listed but are searchable. When the current task involves a "
        "technology, CWE, framework or technique not clearly covered by the catalog, call skill_search FIRST to find the "
        "right Skill before improvising or writing custom tool calls. "
        "Skills explicitly attached to the current Mission are mandatory context: read their forced_skill_contents core-step previews before planning or calling tools, "
        "and state why a forced Skill is inapplicable if you intentionally do not follow it. Read bundled Skill resources only when SKILL.md references them "
        "and the current decision needs them. "
        f"Response language: {language_label}. {language_instruction} "
        f"{safety_policy.usage_policy}"
    )
    task_prompt_parts = [
        request.explicit_goal or "",
        f"Current phase: {flow_state.current_phase}.",
        f"Target assets: {target_summary}.",
        f"Skill library: {skill_catalog_total} approved Skills. The context envelope carries a curated "
        "metadata subset; the preview below shows only the first few entries. Any Skill - listed or not - "
        "is found through skill_search/skill_suggest (fuzzy metadata search across the whole library), "
        "then skill_load loads it by exact name.",
        f"Enabled Skill catalog: {catalog_preview}.",
        *skill_recommendation_lines,
        f"External MCP servers (approved+enabled): {_external_mcp_server_index(mcp_servers_path)}. "
        "Call their tools directly by external_mcp:<server>:<tool> when the task needs that external "
        "capability (CVE community intel, OSINT, GitHub security); tool_search also indexes them.",
        forced_skill_strategy
        or f"Forced Mission Skills: {forced_skill_names}; core-step previews are attached in forced_skill_contents - skill_load the exact name if a preview lacks a step you need.",
        access_strategy_guidance,
        parallel_validation_guidance,
        f"Relevant knowledge: {top_knowledge_sources}.",
        f"This phase's recommended tools: {top_tool_names}. That list is a curated subset of the "
        "registry, not the limit of your capability: use tool_search to find any other registered "
        "tool by intent, tool_detail for its schema, and tool_call to invoke it by name.",
        f"Autonomy envelope: {guidance_policy.autonomy_mode}.",
        f"Allowed transitions: {'; '.join(guidance_policy.allowed_state_transitions[:3])}.",
        f"Response language policy: {language_instruction}",
    ]
    if operator_intake is not None:
        intake_targets = (
            ", ".join(
                f"{target.target_type}:{target.value}"
                for target in operator_intake.targets[:4]
            )
            or "none"
        )
        task_prompt_parts.append(
            f"Original operator intake: {operator_intake.normalized_goal}; start_hint={operator_intake.start_phase}; "
            f"intent={operator_intake.inferred_intent}; targets={intake_targets}."
        )
        task_prompt_parts.append(
            "Runtime defaults from intake: "
            f"knowledge={operator_intake.runtime_config.knowledge_default}, "
            f"network_context={operator_intake.runtime_config.network_context_default}, "
            f"skills={operator_intake.runtime_config.skill_loading_default}."
        )
    if context_cache is not None:
        task_prompt_parts.append(
            f"Context cache: key={context_cache.cache_key}; enabled={context_cache.enabled}; "
            f"start_phase_hint={context_cache.start_phase_hint or 'unknown'}."
        )
    if conversation_tail:
        recent_turns = " | ".join(
            _compact_event_text(turn.summary, 140) for turn in conversation_tail[-3:]
        )
        task_prompt_parts.append(f"Recent conversation/state tail: {recent_turns}.")
    if conversation_memory is not None:
        retained_memory = " | ".join(
            _compact_event_text(item.summary, 150)
            for item in conversation_memory.retained_items[:5]
        )
        task_prompt_parts.append(
            f"Conversation memory: key={conversation_memory.cache.cache_key}; "
            f"retained={conversation_memory.metrics.get('retained_item_count', 0)}/"
            f"{conversation_memory.metrics.get('filtered_item_count', 0)} items; "
            f"tokens={conversation_memory.metrics.get('retained_tokens', 0)}/"
            f"{conversation_memory.query.max_memory_tokens}; summaries={retained_memory or 'none'}."
        )
        task_prompt_parts.extend(conversation_memory.cache.invalidation_signals[:2])
    if tool_catalog is not None:
        tool_groups = (
            ", ".join(
                f"{group.tool_group}:{group.callable}/{group.total}"
                for group in tool_catalog.group_summaries[:6]
            )
            or "none"
        )
        missing_tools = (
            ", ".join(tool.tool_id for tool in tool_catalog.unavailable_tools[:6])
            or "none"
        )
        task_prompt_parts.append(
            f"Tool catalog: strategy={tool_catalog.discovery_strategy}; groups={tool_groups}; missing={missing_tools}."
        )
        enabled_mcp_servers = tuple(
            server
            for server in tool_catalog.external_mcp_servers
            if server.enabled and server.approval_status == "approved"
        )
        if enabled_mcp_servers:
            callable_mcp_tools = tuple(
                tool.tool_id
                for tool in tool_catalog.external_mcp_tools
                if tool.callable
            )[:10]
            task_prompt_parts.append(
                "External intelligence channels (external_mcp): "
                f"servers={', '.join(server.server_id for server in enabled_mcp_servers[:6])}; "
                f"callable tools={', '.join(callable_mcp_tools) or 'none'}. "
                "Use them by purpose: cve -> component fingerprint to CVE mapping; github-security -> public "
                "code/credential/config leak search (credential-leak-search skill details the dorks); osint -> "
                "public exposure and leak clues. online_search is available for general web search. Treat their "
                "results as reference/Knowledge material, never as target observation evidence."
            )
        task_prompt_parts.extend(tool_catalog.prompt_instructions[:3])
    if context_plan is not None:
        lane_status = ", ".join(
            f"{lane.lane}:{lane.status}" for lane in context_plan.retrieval_lanes[:4]
        )
        missing_required = (
            ", ".join(context_plan.tool_preflight.missing_required_tool_ids[:6])
            or "none"
        )
        task_prompt_parts.append(
            f"Context plan: strategy={context_plan.planner_strategy}; lanes={lane_status}; "
            f"missing_required_tools={missing_required}."
        )
        task_prompt_parts.extend(context_plan.llm_contract.must_do[:3])
        task_prompt_parts.extend(context_plan.recommended_actions[:2])
    if assessment and assessment.web_surface.urls:
        task_prompt_parts.append(
            f"Latest Web surface URLs: {', '.join(assessment.web_surface.urls[:4])}."
        )
    if host_run is not None:
        task_prompt_parts.append(
            f"Host run {host_run.run_id} is {host_run.status.value} with risk mode {host_run.handoff.risk_mode.value}."
        )
    if obligation_workspace:
        # The middle two layers of the prompt (C18): the ledger digest and the obligation
        # under work, folded into lines a reader can check against the ledger itself.
        # This block is volatile by construction -- it changes as the ledger changes -- and
        # it must never reach the stable prefix, which the segment contract enforces.
        rendered = render_obligation_workspace(
            obligation_workspace, language=str(request.response_language or "en-US")
        )
        if rendered:
            task_prompt_parts.append(rendered)
    task_prompt_parts.append(
        "Use evidence-backed reasoning, keep citations attached, change tactics when stalled, preserve alternate hypotheses, "
        "and stop only for scope drift, evidence impossibility, missing local capability, or the selected risk-mode gate."
    )
    return AgentPromptBrief(
        system_prompt=system_prompt,
        task_prompt=" ".join(part for part in task_prompt_parts if part).strip(),
        response_language=request.response_language,
        response_language_instruction=language_instruction,
        phase_notes=tuple(
            _dedupe_preserve_order(
                [
                    flow_state.current_phase,
                    *flow_state.blockers[:3],
                    *flow_state.recommended_actions[:3],
                ]
            )
        ),
        recommended_actions=flow_state.recommended_actions,
        citations=knowledge_hits,
    )


def _agent_context_fingerprint(payload: dict[str, Any]) -> str:
    return canonical_context_fingerprint(payload)
