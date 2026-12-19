from __future__ import annotations
# ruff: noqa: E402

import hashlib
import json
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any, Literal
from agent.core.common import dedupe_strings
from agent.core.models import LLMConfig
from agent.llm.factory import build_provider
from netsec_skill_service import SkillRegistry, SkillStatus
from .event_emitter import emit_control_plane_event
from netsec_knowledge_service import (
    KnowledgeCatalogEntry,
    KnowledgeCatalogStore,
    KnowledgeDocumentIngestionService,
    KnowledgeDocumentStatus,
    KnowledgeDocumentUpload,
    KnowledgeOnlineSearchRequest,
    KnowledgeOnlineSearchResponse as KnowledgeOnlineSearchGatewayResponse,
    KnowledgeSourceType,
    KnowledgeSourceUpsertRequest,
    KnowledgeStatus,
    KnowledgeTrustLevel,
)
from netsec_v2_contracts import (
    AgentActionCandidate,
    AgentActionCandidateStatus,
    AgentEvent,
    HostRunRecord,
    RiskMode,
)
from .agent_actions import (
    _normalize_runtime_category,
)
from .stage1_web_services import (
    MAX_RECORDED_INPUT_POINTS as MAX_RECORDED_INPUT_POINTS,
    _asm_candidate_finding_id as _asm_candidate_finding_id,
    _asset_attention_score as _asset_attention_score,
    _asset_graph_sync_payload as _asset_graph_sync_payload,
    _build_stage1_correlations as _build_stage1_correlations,
    _build_stage1_recommendations as _build_stage1_recommendations,
    _candidate_claim_identity as _candidate_claim_identity,
    _dedupe_asset_relations as _dedupe_asset_relations,
    _derive_asset_web_coverage as _derive_asset_web_coverage,
    _derive_candidate_findings_from_web_surface as _derive_candidate_findings_from_web_surface,
    _derive_probe_input_points as _derive_probe_input_points,
    _enrich_finding_channel as _enrich_finding_channel,
    _first_url_in_argv as _first_url_in_argv,
    _input_points_from_web_surface as _input_points_from_web_surface,
    _merge_agent_web_surfaces as _merge_agent_web_surfaces,
    _merge_candidate_findings as _merge_candidate_findings,
    _merge_contract_rows as _merge_contract_rows,
    _passive_discovery_relations_from_events as _passive_discovery_relations_from_events,
    _record_web_surface_probe_assessment as _record_web_surface_probe_assessment,
    _serialized_input_points as _serialized_input_points,
    _successful_web_surface_evidence_refs as _successful_web_surface_evidence_refs,
    _validation_plan_for_finding as _validation_plan_for_finding,
    _with_validation_plans as _with_validation_plans,
    bind_operator_test_identities_for_web_probe as bind_operator_test_identities_for_web_probe,
    session_binding_for_origin as session_binding_for_origin,
    web_probe_session_binding as web_probe_session_binding,
)
from .agent_context_service import (
    MAX_OBLIGATION_CLASSES_FOR_SKILLS as MAX_OBLIGATION_CLASSES_FOR_SKILLS,
    _CORE_STEPS_HEADINGS as _CORE_STEPS_HEADINGS,
    _KNOWLEDGE_BOOTSTRAP_CACHE_LIMIT as _KNOWLEDGE_BOOTSTRAP_CACHE_LIMIT,
    _KNOWLEDGE_BOOTSTRAP_CACHE_MAX_AGE_SECONDS as _KNOWLEDGE_BOOTSTRAP_CACHE_MAX_AGE_SECONDS,
    _KNOWLEDGE_OWNER_CTX as _KNOWLEDGE_OWNER_CTX,
    _PLATFORM_PHASE_NODES as _PLATFORM_PHASE_NODES,
    _SKILL_FAMILY_RULES as _SKILL_FAMILY_RULES,
    _agent_allowed_state_transitions as _agent_allowed_state_transitions,
    _agent_autonomy_mode as _agent_autonomy_mode,
    _agent_context_fingerprint as _agent_context_fingerprint,
    _agent_context_knowledge as _agent_context_knowledge,
    _agent_context_request_with_engagement_language as _agent_context_request_with_engagement_language,
    _agent_context_request_with_intake_defaults as _agent_context_request_with_intake_defaults,
    _agent_context_skills as _agent_context_skills,
    _agent_framework_node_for_phase as _agent_framework_node_for_phase,
    _agent_role_stage as _agent_role_stage,
    _agent_scoped_web_assessment_response as _agent_scoped_web_assessment_response,
    _agent_transition_evidence as _agent_transition_evidence,
    _auto_forced_skill_refs as _auto_forced_skill_refs,
    _autonomy_mode_for_context_plan as _autonomy_mode_for_context_plan,
    _bounded_int as _bounded_int,
    _build_agent_context_response as _build_agent_context_response,
    _build_agent_context_response_impl as _build_agent_context_response_impl,
    _build_agent_guidance_policy as _build_agent_guidance_policy,
    _build_agent_knowledge_query as _build_agent_knowledge_query,
    _build_agent_prompt_brief as _build_agent_prompt_brief,
    _build_agent_safety_policy as _build_agent_safety_policy,
    _build_flow_state as _build_flow_state,
    _build_framework_context_assembly as _build_framework_context_assembly,
    _collect_tool_result_envelopes as _collect_tool_result_envelopes,
    _compact_event_text as _compact_event_text,
    _compact_payload_preview as _compact_payload_preview,
    _context_cache_snapshot as _context_cache_snapshot,
    _context_invalidation_signals as _context_invalidation_signals,
    _coverage_from_web_assessment_events as _coverage_from_web_assessment_events,
    _dedupe_preserve_order as _dedupe_preserve_order,
    _dedupe_terms as _dedupe_terms,
    _engagement_skill_selection as _engagement_skill_selection,
    _external_mcp_server_index as _external_mcp_server_index,
    _extract_skill_core_steps as _extract_skill_core_steps,
    _framework_web_assessment_id as _framework_web_assessment_id,
    _host_run_context_sort_key as _host_run_context_sort_key,
    _knowledge_bootstrap_cache as _knowledge_bootstrap_cache,
    _knowledge_bootstrap_cache_lock as _knowledge_bootstrap_cache_lock,
    _knowledge_bootstrap_degraded_until as _knowledge_bootstrap_degraded_until,
    _knowledge_hit_source_id as _knowledge_hit_source_id,
    _latest_intake_is_direct_host as _latest_intake_is_direct_host,
    _latest_operator_intake_event as _latest_operator_intake_event,
    _mcp_offline_alternative_warnings as _mcp_offline_alternative_warnings,
    _mission_knowledge_selection as _mission_knowledge_selection,
    _normalize_tool_result_envelope_lifecycle as _normalize_tool_result_envelope_lifecycle,
    _open_obligation_classes as _open_obligation_classes,
    _operator_conversation_tail as _operator_conversation_tail,
    _operator_conversation_turn_for_event as _operator_conversation_turn_for_event,
    _operator_event_role as _operator_event_role,
    _operator_event_summary as _operator_event_summary,
    _operator_intake_history_response as _operator_intake_history_response,
    _operator_intake_plan_from_event as _operator_intake_plan_from_event,
    _operator_intake_reusable_summaries as _operator_intake_reusable_summaries,
    _payload_list as _payload_list,
    _payload_str as _payload_str,
    _prompt_injection_warnings as _prompt_injection_warnings,
    _recorded_tool_manifest_hash as _recorded_tool_manifest_hash,
    _resolve_agent_role as _resolve_agent_role,
    _scope_events_for_agent_context as _scope_events_for_agent_context,
    _scope_roots_from_event as _scope_roots_from_event,
    _search_agent_knowledge as _search_agent_knowledge,
    _select_agent_context_assets as _select_agent_context_assets,
    _select_agent_host_run as _select_agent_host_run,
    _selected_knowledge_hits as _selected_knowledge_hits,
    _skill_body_preview as _skill_body_preview,
    _skill_keyword_matches as _skill_keyword_matches,
    _skill_name_from_ref as _skill_name_from_ref,
    _skill_path_under as _skill_path_under,
    _skill_resource_summaries as _skill_resource_summaries,
    _skill_resource_summary as _skill_resource_summary,
    _stale_skill_reference_warnings as _stale_skill_reference_warnings,
    _strip_yaml_frontmatter as _strip_yaml_frontmatter,
    _tool_catalog_manifest_hash as _tool_catalog_manifest_hash,
    _tool_result_envelope_summary as _tool_result_envelope_summary,
    _tool_result_is_refreshable_success as _tool_result_is_refreshable_success,
    _tool_result_lifecycle_key as _tool_result_lifecycle_key,
    _tool_result_lineage_matches_context as _tool_result_lineage_matches_context,
    _tool_result_matches_context as _tool_result_matches_context,
    _unique_terms as _unique_terms,
    _web_assessment_response as _web_assessment_response,
    _without_host_stage_materialization_sync_events as _without_host_stage_materialization_sync_events,
    _work_order_classes_from_events as _work_order_classes_from_events,
)
from . import agent_model_builder as _agent_model_builder
from .context_planner import _required_tool_ids
from .model_config import (
    LocalModelConfigStore,
)
from .evidence_learning import (
    distill_evidence_learned,
)
from .store import (
    ControlPlaneStore,
)
from .tool_capabilities import (
    AgentToolCapability,
    AgentToolCapabilityCatalog,
    build_agent_tool_catalog,
)
from .app_models import (
    AgentContextResponse,
    AgentProposalEvaluationRequest,
    AgentProposalEvaluationResponse,
    SkillRecommendationEntry,
    SkillRecommendationRequest,
    SkillRecommendationResponse,
)


# Agent proposal, tool catalog and learning services moved from app_helpers.

_temporary_model_provider_environment = _agent_model_builder._temporary_model_provider_environment


def _actionable_agent_action_candidates(
    engagement_id: str,
    candidates: tuple[AgentActionCandidate, ...],
    *,
    host_runs: tuple[Any, ...] = (),
    runtime_snapshot_builder: Any = None,
) -> tuple[AgentActionCandidate, ...]:
    """Hide repair candidates whose source runtime task is no longer actionable.

    Worker-report candidates are created once and stay in the event stream.
    When the underlying task is cancelled/completed, or when the platform has
    already auto-requeued it (task ready/running without blockers), the manual
    "retry and continue" card is stale noise and must not be offered again.
    """

    actionable_statuses = {
        AgentActionCandidateStatus.PROPOSED,
        AgentActionCandidateStatus.AWAITING_USER,
        AgentActionCandidateStatus.READY_FOR_RETRY,
    }
    all_host_runs_succeeded = bool(host_runs) and all(
        str(getattr(run.status, "value", run.status)) == "succeeded" for run in host_runs
    )
    try:
        snapshot = (
            runtime_snapshot_builder(engagement_id, lightweight=True)
            if runtime_snapshot_builder is not None
            else None
        )
    except Exception:  # noqa: BLE001 - never let a projection failure resurface stale cards as errors.
        snapshot = None
    tasks_by_id = {task.task_id: task for task in snapshot.tasks} if snapshot is not None else {}
    latest_completed_report_writer = (
        max(
            (
                task
                for task in snapshot.tasks
                if str(getattr(task, "worker_kind", "") or "") == "report_writer"
                and str(getattr(task, "status", "") or "") == "completed"
            ),
            key=lambda task: getattr(task, "updated_at", None),
            default=None,
        )
        if snapshot is not None
        else None
    )
    kept: list[AgentActionCandidate] = []
    for candidate in candidates:
        action_updates = candidate.suggested_profile_updates or {}
        if (
            candidate.status in actionable_statuses
            and latest_completed_report_writer is not None
            and str(
                candidate.agent_role
                or action_updates.get("runtime.agent_role")
                or ""
            )
            == "report_writer"
        ):
            candidate_at = getattr(candidate, "created_at", None)
            completed_at = getattr(
                latest_completed_report_writer,
                "updated_at",
                None,
            )
            try:
                superseded_by_success = bool(
                    candidate_at
                    and completed_at
                    and candidate_at <= completed_at
                )
            except TypeError:
                superseded_by_success = True
            if superseded_by_success:
                # A later report-writer completion supersedes repair cards from
                # failed generations.  The failed reports remain in audit, but
                # they are no longer operator work.
                continue
        # After every Host run succeeded, an operator gate raised while the
        # proof-loop was still running (e.g. l4/l5 operator_gate deferred) is no
        # longer actionable: the run is over and there is nothing to resume
        # from inside it.  Keep the card only for failed/cancelled runs where
        # resume/recovery still matters.
        if all_host_runs_succeeded and candidate.status in actionable_statuses:
            updates = action_updates
            blocker_category = str(updates.get("runtime.blocker_category") or "")
            action_type = str(candidate.action_type or "")
            if blocker_category == "operator_gate" or action_type == "inspect_host_runtime":
                continue
        task_id = str((candidate.suggested_profile_updates or {}).get("runtime.task_id") or "")
        task = tasks_by_id.get(task_id) if task_id else None
        if task is None:
            kept.append(candidate)
            continue
        if task.status in {"cancelled", "completed"}:
            # Decided candidates stay for audit; stale actionable ones vanish.
            if candidate.status in actionable_statuses:
                continue
            kept.append(candidate)
            continue
        if (
            candidate.status is AgentActionCandidateStatus.READY_FOR_RETRY
            and task.status in {"ready", "running"}
            and not task.blockers
        ):
            # The worker already requeued the task (transient LLM retry); the
            # manual retry card would only duplicate that work.
            continue
        kept.append(candidate)
    deduped: list[AgentActionCandidate] = []
    seen_actionable: set[tuple[str, str, str, str]] = set()
    for candidate in kept:
        if candidate.status not in actionable_statuses:
            deduped.append(candidate)
            continue
        updates = candidate.suggested_profile_updates or {}
        source_run_id = str(candidate.source_run_id or "")
        key = (
            str(candidate.conversation_id or ""),
            source_run_id,
            str(candidate.action_type or ""),
            _normalize_runtime_category(
                str(updates.get("runtime.blocker_category") or "")
            ),
        )
        if source_run_id and key in seen_actionable:
            continue
        if source_run_id:
            seen_actionable.add(key)
        deduped.append(candidate)
    return tuple(deduped)


_ENGAGEMENT_TOOL_CATALOG_CACHE_MAX_AGE_SECONDS = 20.0


_ENGAGEMENT_TOOL_CATALOG_CACHE_LIMIT = 48


_engagement_tool_catalog_cache: dict[tuple[Any, ...], tuple[float, AgentToolCapabilityCatalog]] = {}


_engagement_tool_catalog_cache_lock = threading.Lock()


def _path_mtime_signature(path: str) -> str:
    """Return a cheap change signal for a config file the catalog reads.

    Tool-registry and MCP-connector edits must show up in the next catalog
    inspection, so the file mtime is part of the cache key instead of relying
    on an invalidation hook that every writer would have to remember to call.
    """

    try:
        return str(Path(path).stat().st_mtime_ns)
    except OSError:
        return "missing"


def _engagement_catalog_version(store: ControlPlaneStore, engagement_id: str) -> str:
    """Cheap cache signal for one Engagement's catalog inputs.

    The store's global mutation version changes whenever *any* Engagement
    appends a state-changing event, which during a run made every catalog cache
    entry miss.  The per-Engagement ledger aggregate only moves when this
    Engagement actually changed; stores without it fall back to the global
    counter (correct, just coarser).
    """

    reader = getattr(store, "event_ledger_signature", None)
    if callable(reader):
        try:
            event_count, latest_sequence = reader(engagement_id)
            return f"ledger:{int(event_count)}:{int(latest_sequence)}"
        except Exception:  # noqa: BLE001 - fall back to the coarse counter.
            pass
    return f"mutation:{int(store.mutation_version)}"


def build_engagement_agent_tool_catalog(
    engagement_id: str,
    request: Any,
    *,
    store: ControlPlaneStore,
    model_config_store: LocalModelConfigStore,
    tools_path: str,
    mcp_servers_path: str,
) -> AgentToolCapabilityCatalog:
    """Answer an engagement-scoped tool inspection without assembling speech context.

    ``POST /engagements/{id}/agent-tools:inspect`` used to return
    ``_build_agent_context_response(...).tool_catalog``.  That is the wrong
    dependency: the model-facing context additionally performs knowledge
    retrieval with embeddings, conversation-memory digesting, skill catalog
    discovery and prompt-brief rendering -- seconds of work per call that the
    caller throws away because it only keeps ``tool_catalog``.  The Web console
    calls this route on every inspector refresh, so the endpoint must cost a
    catalog build, not a full Agent turn.

    Only the inputs the catalog actually depends on are resolved here:
    the engagement scope, the flow phase, the selected Host run and the
    resulting safety policy (allowed/blocked tool groups).  Results are cached
    per (engagement, request, store mutation version) for a short window so
    repeated refreshes do not even re-read the event ledger.
    """

    cache_key = (
        engagement_id,
        str(getattr(request, "agent_role", "auto")),
        tuple(getattr(request, "asset_ids", ()) or ()),
        str(getattr(request, "host_run_id", "") or ""),
        str(getattr(request, "current_phase", "") or ""),
        str(getattr(request, "autonomy_mode_override", "") or ""),
        tuple(getattr(request, "allowed_tool_groups", ()) or ()),
        tuple(getattr(request, "blocked_tool_groups", ()) or ()),
        str(getattr(request, "max_tools", "")),
        bool(getattr(request, "include_hidden", False)),
        bool(getattr(request, "include_unregistered", True)),
        str(tools_path),
        str(mcp_servers_path),
        _engagement_catalog_version(store, engagement_id),
        _path_mtime_signature(tools_path),
        _path_mtime_signature(mcp_servers_path),
    )
    now = time.monotonic()
    with _engagement_tool_catalog_cache_lock:
        cached = _engagement_tool_catalog_cache.get(cache_key)
        if cached is not None and now - cached[0] <= _ENGAGEMENT_TOOL_CATALOG_CACHE_MAX_AGE_SECONDS:
            return cached[1]

    engagement = store.get_engagement(engagement_id)
    assets = store.list_assets(engagement_id)
    assessment = store.get_web_assessment(engagement_id)
    host_runs = store.list_host_runs(engagement_id)
    try:
        flow_model_provider = model_config_store.get_role_status("host_pentest")
    except ValueError:
        flow_model_provider = None
    flow_state = _build_flow_state(
        engagement_id,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        model_provider=flow_model_provider,
        events=store.list_events(engagement_id),
    )
    target_assets = _select_agent_context_assets(
        engagement_id,
        tuple(getattr(request, "asset_ids", ()) or ()),
        assets=assets,
        host_runs=host_runs,
        current_phase=flow_state.current_phase,
        preferred_host_run_id=getattr(request, "host_run_id", None),
    )
    host_run = _select_agent_host_run(
        host_runs,
        getattr(request, "host_run_id", None),
        target_assets,
    )
    agent_role = _resolve_agent_role(
        getattr(request, "agent_role", "auto"),
        flow_state.current_phase,
        host_run=host_run,
    )
    safety_policy = _build_agent_safety_policy(
        agent_role=agent_role,
        flow_state=flow_state,
        host_run=host_run,
        scope_snapshot=engagement.scope_snapshot,
    )
    current_phase = str(getattr(request, "current_phase", "") or "") or flow_state.current_phase
    catalog = build_agent_tool_catalog(
        agent_role=agent_role,
        current_phase=current_phase,
        tools_path=tools_path,
        mcp_servers_path=mcp_servers_path,
        allowed_tool_groups=tuple(getattr(request, "allowed_tool_groups", ()) or ())
        or safety_policy.allowed_tool_groups,
        blocked_tool_groups=tuple(getattr(request, "blocked_tool_groups", ()) or ())
        or safety_policy.blocked_tool_groups,
        max_tools=getattr(request, "max_tools", None),
        include_hidden=bool(getattr(request, "include_hidden", False)),
        include_unregistered=bool(getattr(request, "include_unregistered", True)),
        required_tool_ids=_required_tool_ids(agent_role, current_phase),
    )
    with _engagement_tool_catalog_cache_lock:
        _engagement_tool_catalog_cache[cache_key] = (time.monotonic(), catalog)
        if len(_engagement_tool_catalog_cache) > _ENGAGEMENT_TOOL_CATALOG_CACHE_LIMIT:
            for key in list(_engagement_tool_catalog_cache)[
                : max(1, _ENGAGEMENT_TOOL_CATALOG_CACHE_LIMIT // 2)
            ]:
                _engagement_tool_catalog_cache.pop(key, None)
    return catalog


def _skill_recommendation_row(skill: Any, *, reason: str = "") -> dict[str, Any]:
    metadata = skill.metadata or {}
    tech_stack = metadata.get("tech_stack") or ()
    cwe_ids = metadata.get("cwe_ids") or ()
    return {
        "name": skill.name,
        "description": skill.summary or skill.title or skill.name,
        "tags": list(skill.tags or ())[:8],
        "tech_stack": list(tech_stack)[:6] if isinstance(tech_stack, (list, tuple)) else [],
        "cwe_ids": list(cwe_ids)[:6] if isinstance(cwe_ids, (list, tuple)) else [],
        "reason": reason,
    }


def _parse_llm_json_text(text: Any) -> Any:
    cleaned = str(text or "").strip()
    if cleaned.startswith("```"):
        cleaned = cleaned[3:]
        if cleaned.startswith("json"):
            cleaned = cleaned[4:]
        cleaned = cleaned.strip().strip("`").strip()
    candidates = [cleaned] if cleaned else []
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start >= 0 and end > start:
        candidates.append(cleaned[start : end + 1])
    list_start, list_end = cleaned.find("["), cleaned.rfind("]")
    if list_start >= 0 and list_end > list_start:
        candidates.append(cleaned[list_start : list_end + 1])
    for candidate in candidates:
        try:
            value = json.loads(candidate)
        except (ValueError, TypeError):
            continue
        unwrapped = _unwrap_llm_message_parts(value)
        if unwrapped is not None:
            return unwrapped
    # Some providers emit Python-style dicts (single quotes / trailing commas).
    import ast

    for candidate in candidates:
        try:
            value = ast.literal_eval(candidate)
        except (ValueError, TypeError, SyntaxError):
            continue
        unwrapped = _unwrap_llm_message_parts(value)
        if unwrapped is not None:
            return unwrapped
    raise ValueError(f"no JSON object in model output: {cleaned[:200]}")


def _unwrap_llm_message_parts(value: Any) -> Any:
    """DeepSeek-style providers return content as message-part arrays.

    The model output arrives as ``[{"type":"thinking","thinking":"..."},
    {"type":"text","text":"<json>"}]``; the usable JSON lives in the text
    part(s), so unwrap and re-parse before trusting the outer value.
    """

    if not isinstance(value, list) or not value or not all(isinstance(item, dict) for item in value):
        return value
    parts = [
        str(item.get("text") or item.get("content") or "").strip()
        for item in value
        if str(item.get("type") or "text") == "text" and (item.get("text") or item.get("content"))
    ]
    if not parts:
        return None
    joined = "\n".join(parts).strip()
    if not joined:
        return None
    try:
        return json.loads(joined)
    except (ValueError, TypeError):
        start, end = joined.find("{"), joined.rfind("}")
        if start >= 0 and end > start:
            try:
                return json.loads(joined[start : end + 1])
            except (ValueError, TypeError):
                return None
        return None


def _recommend_skills_with_llm(
    request: SkillRecommendationRequest,
    *,
    skill_registry: SkillRegistry,
    model_config_store: LocalModelConfigStore,
    environ: Mapping[str, str],
) -> SkillRecommendationResponse:
    approved = tuple(
        skill
        for skill in skill_registry.list_skills(statuses=(SkillStatus.APPROVED,))
        if skill.kind.value != "experience"
    )
    total = len(approved)
    query = " ".join(
        item
        for item in (
            request.query,
            *request.technologies,
            *request.services,
            *request.vulnerability_families,
            request.phase,
        )
        if str(item or "").strip()
    ).strip()
    rows: dict[str, dict[str, Any]] = {}
    for skill in approved:
        if skill.metadata.get("upstream") == "cyberstrike" or not _skill_path_under(skill, "cyberstrike"):
            rows[skill.name] = _skill_recommendation_row(skill)
    if query:
        for skill, _score, reasons in skill_registry.search(query, max_results=40):
            if skill.name not in rows:
                rows[skill.name] = _skill_recommendation_row(skill, reason="; ".join(reasons[:3]))
    candidates = list(rows.values())[:180]
    if not candidates:
        return SkillRecommendationResponse(
            recommendations=(),
            total_skills=total,
            warnings=("No approved Skills are available for recommendation.",),
        )
    try:
        status = model_config_store.get_role_status("supervisor")
    except ValueError:
        status = None
    if status is None or not status.configured or not status.model:
        return SkillRecommendationResponse(
            recommendations=(),
            total_skills=total,
            warnings=("No model is configured for skill recommendation; use skill_search manually.",),
        )
    api_key = environ.get(status.auth_env or "") if status.auth_env else ""
    if status.auth_env and not api_key:
        return SkillRecommendationResponse(
            recommendations=(),
            total_skills=total,
            model=f"{status.provider}/{status.model}",
            warnings=("No API key is configured for skill recommendation; use skill_search manually.",),
        )
    provider = build_provider(
        LLMConfig(
            provider=status.provider,
            backend=status.backend,
            model=status.model,
            base_url=status.base_url or "",
            api_path=status.api_path or "/chat/completions",
            auth_env=status.auth_env or "",
        )
    )
    context_lines = []
    for row in candidates:
        details = f"- {row['name']}: {row['description'][:180]}"
        if row["tags"]:
            details += f" [tags: {', '.join(row['tags'][:6])}]"
        if row["tech_stack"]:
            details += f" [tech: {', '.join(row['tech_stack'][:4])}]"
        if row["cwe_ids"]:
            details += f" [cwe: {', '.join(row['cwe_ids'][:4])}]"
        context_lines.append(details)
    system_prompt = (
        "You are a security-testing skill selector for an authorized pentest agent. "
        "Choose the most relevant Skills from the candidate list for the given task context. "
        "Prefer Skills whose procedures match the target, technology, service, phase and vulnerability families. "
        "Return ONLY a JSON object: "
        '{"recommendations":[{"name":"<exact skill name>","reason":"<short reason>"}]}. '
        "Use EXACT candidate names verbatim (lowercase slugs, underscores preserved, no spaces, no slashes). "
        "Do not invent or reword names that are not in the candidate list."
    )
    user_prompt = (
        f"Task context: query={request.query or '-'}; phase={request.phase or '-'}; "
        f"technologies={', '.join(request.technologies) or '-'}; "
        f"services={', '.join(request.services) or '-'}; "
        f"vulnerability_families={', '.join(request.vulnerability_families) or '-'}; "
        f"asset_type={request.asset_type or '-'}; risk_mode={request.risk_mode or '-'}.\n"
        f"Select up to {request.max_results} Skills from these candidates:\n"
        + "\n".join(context_lines)
    )
    try:
        with _temporary_model_provider_environment(environ):
            result = provider.chat(
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.1,
            )
        content = str(result.message.get("content") or "")
        parsed = _parse_llm_json_text(content)
    except Exception as exc:  # noqa: BLE001 - recommendation is best-effort
        return SkillRecommendationResponse(
            recommendations=(),
            total_skills=total,
            model=f"{status.provider}/{status.model}",
            warnings=(f"LLM recommendation failed ({type(exc).__name__}: {str(exc)[:200]}); use skill_search manually.",),
        )
    items = parsed.get("recommendations") if isinstance(parsed, dict) else parsed
    entries: list[SkillRecommendationEntry] = []
    by_name = {skill.name: skill for skill in approved}
    if isinstance(items, list):
        for item in items[: request.max_results]:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip().lower()
            skill = by_name.get(name)
            if skill is None:
                continue
            entries.append(
                SkillRecommendationEntry(
                    name=skill.name,
                    description=skill.summary or skill.title or skill.name,
                    reason=str(item.get("reason") or "").strip()[:240],
                )
            )
    if not entries:
        return SkillRecommendationResponse(
            recommendations=(),
            total_skills=total,
            model=f"{status.provider}/{status.model}",
            warnings=(
                "The model returned no valid Skill names from the candidate list. "
                f"raw={str(items if items is not None else parsed)[:300]!r}",
            ),
        )
    return SkillRecommendationResponse(
        recommendations=tuple(entries),
        total_skills=total,
        model=f"{status.provider}/{status.model}",
    )


def _persist_network_context_results(
    *,
    request: KnowledgeOnlineSearchRequest,
    search: KnowledgeOnlineSearchGatewayResponse,
    catalog_store: KnowledgeCatalogStore,
    document_service: KnowledgeDocumentIngestionService | None = None,
) -> tuple[KnowledgeCatalogEntry, ...]:
    entries: list[KnowledgeCatalogEntry] = []
    for result in search.results:
        metadata = {
            **result.metadata,
            "network_context_result_id": result.result_id,
            "network_context_provider": result.provider,
            "network_context_rank": result.rank,
            "network_context_query_sha256": hashlib.sha256(search.query.encode("utf-8")).hexdigest(),
            "network_context_reason": request.reason[:300],
            "agent_network_proposal": True,
        }
        tags = tuple(
            sorted(
                {
                    "network-context",
                    "direct-http",
                    "network-untrusted",
                    result.provider,
                    *request.tags,
                }
            )
        )
        if document_service is not None:
            mutation = document_service.ingest(
                KnowledgeDocumentUpload(
                    data=result.body_markdown.encode("utf-8"),
                    filename=f"{result.source_id}.md",
                    content_type="text/markdown; charset=utf-8",
                    actor_id=request.actor_id,
                    document_id=result.source_id,
                    source_id=result.source_id,
                    title=result.title,
                    summary=result.snippet or f"Direct HTTP network context for {search.query}",
                    tags=tags,
                    source_type=KnowledgeSourceType.WEB,
                    source_status=request.status,
                    trust_level=KnowledgeTrustLevel.NETWORK_UNTRUSTED,
                    applies_to=request.applies_to,
                    uri=result.url,
                    retrieved_at=result.retrieved_at,
                    ttl_seconds=result.ttl_seconds,
                    metadata=metadata,
                )
            )
            if mutation.version.status is KnowledgeDocumentStatus.FAILED:
                raise ValueError(
                    mutation.version.error_message
                    or f"network Knowledge ingestion failed for {result.source_id}"
                )
            entry = next(
                (
                    item
                    for item in catalog_store.list_catalog(
                        statuses=tuple(KnowledgeStatus),
                        include_expired=True,
                    )
                    if item.source.source_id == result.source_id
                ),
                None,
            )
            if entry is None:
                raise RuntimeError(f"published network Knowledge source {result.source_id!r} is missing")
            entries.append(entry)
            continue
        entries.append(
            catalog_store.upsert_source(
                KnowledgeSourceUpsertRequest(
                    actor_id=request.actor_id,
                    source_id=result.source_id,
                    title=result.title,
                    body=result.body_markdown,
                    source_type=KnowledgeSourceType.WEB,
                    status=request.status,
                    trust_level=None,
                    uri=result.url,
                    version=result.retrieved_at.strftime("%Y%m%dT%H%M%SZ"),
                    retrieved_at=result.retrieved_at,
                    ttl_seconds=result.ttl_seconds,
                    summary=result.snippet or f"Direct HTTP network context for {search.query}",
                    tags=tags,
                    applies_to=request.applies_to,
                    metadata=metadata,
                    replace_existing=True,
                )
            )
        )
    return tuple(entries)


def _roe_approval_scope(agent_context: Any) -> frozenset[str]:
    """What the operator's own rulebook asks a human to approve.

    Open mode grants the model the whole authorisation envelope -- that is what the mode
    means to the operator ("open 模式不需要任何批注，全部权限自动做，除非提示词 roe 之类的明确说明",
    2026-09-19).  The one thing that can narrow it is the operator's own RoE, so the platform
    reads exactly one convention out of it: a line

        require_approval: all
        require_approval: credentials, impact

    in the RoE notes / objectives.  ``all`` (and a bare marker with nothing after it, which is
    the safe reading of an explicit instruction) gates everything; naming things gates those.
    No marker means open mode asks for nothing -- the platform does not invent approvals.
    """

    scope = getattr(agent_context, "scope_snapshot", None)
    text = "\n".join(
        str(getattr(scope, field, "") or "")
        for field in ("roe_notes", "objectives")
    )
    if not text.strip():
        return frozenset()
    found: set[str] = set()
    for line in text.splitlines():
        lowered = line.strip().lower()
        marker = next(
            (name for name in ("require_approval", "requires_approval", "需要批准", "需批准") if name in lowered),
            "",
        )
        if not marker:
            continue
        _, _, tail = lowered.partition(marker)
        named = {item.strip() for item in tail.replace("：", ":").replace("，", ",").split(":")[-1].split(",") if item.strip()}
        found |= named or {"all"}
    return frozenset(found)


def _approval_required_for(agent_context: Any, *, what: str) -> bool:
    """True when the operator's RoE asks for approval for ``what`` (or for everything)."""

    asked = _roe_approval_scope(agent_context)
    return "all" in asked or what in asked


def _evaluate_agent_proposal(
    *,
    engagement_id: str,
    request: AgentProposalEvaluationRequest,
    agent_context: AgentContextResponse,
) -> AgentProposalEvaluationResponse:
    guidance = agent_context.guidance_policy
    safety = agent_context.safety_policy
    risk_mode = safety.risk_mode
    reasons: list[str] = []
    hard_matches: list[str] = []
    drift_matches: list[str] = []
    required_evidence: list[str] = []
    escalations: list[str] = []
    repair_actions: list[str] = []
    cautions: list[str] = []

    requested_tool_name = (request.tool_name or "").strip()
    tool_match = _find_agent_tool_capability(agent_context.tool_catalog, requested_tool_name)
    tool_group = request.tool_group.strip() or (
        tool_match.tool_group if tool_match is not None and tool_match.source != "builtin" else ""
    )
    risk_tags = {tag.strip().lower() for tag in request.risk_tags if tag.strip()}
    claim_level = request.claim_level
    target_asset_ids = set(agent_context.target_asset_ids)
    target_values = {
        str(asset.value).lower()
        for asset in agent_context.target_assets
        if str(asset.value or "").strip()
    }
    if agent_context.host_run is not None:
        handoff_target = agent_context.host_run.handoff.target
        for value in (handoff_target.ip, handoff_target.host, handoff_target.url, handoff_target.service):
            if value:
                target_values.add(str(value).lower())

    if request.target_asset_id and request.target_asset_id not in target_asset_ids:
        drift_matches.append("Target asset id is outside the current Agent Context target set.")
        repair_actions.append("Reload context for the intended approved asset or request operator approval before execution.")
    if request.target_value and target_values and request.target_value.lower() not in target_values:
        drift_matches.append("Target value is not present in the approved context targets or Host handoff target.")
        repair_actions.append("Normalize and approve the newly observed infrastructure before using it as an executable target.")
    if request.scope_expansion_requested:
        drift_matches.append("Scope expansion is never implicit in an Agent tool proposal.")
        escalations.append("Operator must approve scope or asset expansion against the ScopePolicySnapshot.")

    if requested_tool_name:
        if tool_match is None:
            if guidance.exploration_budget.get("allow_tool_substitution") is True:
                cautions.append(
                    f"Tool {requested_tool_name!r} is not in the current Agent-visible catalog; substitution or MCP discovery is permitted inside this autonomy envelope."
                )
                repair_actions.append("Use tool_search/tool_detail to find an approved equivalent, or create an AgentActionCandidate to register the missing adapter.")
            else:
                drift_matches.append(f"Tool {requested_tool_name!r} is not in the current Agent-visible catalog.")
                repair_actions.append("Use a catalog-visible tool or refresh the Agent Context/tool registry before execution.")
        else:
            if not tool_match.callable:
                if tool_match.availability == "missing":
                    drift_matches.append(f"Tool {tool_match.tool_id!r} is registered for this phase but missing on the local Kali PATH.")
                    repair_actions.append(tool_match.repair_hint or tool_match.missing_reason or "Install/configure the missing tool, then refresh tool readiness.")
                elif not tool_match.visible_to_llm:
                    hard_matches.append(f"Tool {tool_match.tool_id!r} is registered but hidden from direct LLM use.")
                else:
                    drift_matches.append(f"Tool {tool_match.tool_id!r} is not callable in the current phase or safety envelope.")
                    repair_actions.append(tool_match.repair_hint or tool_match.usage_hint or "Switch to a callable tool from the current catalog.")
            if tool_match.requires_human_gate and request.requires_target_facing_execution:
                # Open mode does not ask the platform's own flags for permission: a human
                # gate here exists only when the operator's RoE asks for one (their
                # decision, 2026-09-19: "open 模式不需要任何批注，全部权限自动做，除非…明确说明").
                if risk_mode is RiskMode.OPEN_MODE and not _approval_required_for(agent_context, what="tools"):
                    cautions.append(
                        f"Tool {tool_match.tool_id!r} is usually operated behind a Human Gate; "
                        "open mode does not require one, and the operator's RoE says nothing either."
                    )
                else:
                    escalations.append(f"Tool {tool_match.tool_id!r} requires a Human Gate before target-facing execution.")
            if tool_match.requires_policy_decision and request.requires_target_facing_execution:
                cautions.append(f"Tool {tool_match.tool_id!r} requires PolicyEngine preflight and exact evidence objective.")
            if tool_match.risk_level in {"high", "critical"} and request.requires_target_facing_execution:
                cautions.append(
                    f"Tool {tool_match.tool_id!r} is marked {tool_match.risk_level}; keep execution separated from success claims and preserve proof artifacts."
                )

    if tool_group and tool_group in safety.blocked_tool_groups:
        hard_matches.append(f"Tool group {tool_group!r} is blocked by the current safety policy.")
    elif tool_group and safety.allowed_tool_groups and tool_group not in safety.allowed_tool_groups:
        if guidance.exploration_budget.get("allow_tool_substitution") is True:
            cautions.append(f"Tool group {tool_group!r} is not listed, but tool substitution is permitted inside the envelope.")
            repair_actions.append("Prefer an allowed equivalent tool group or emit an AgentActionCandidate explaining the missing capability.")
        else:
            drift_matches.append(f"Tool group {tool_group!r} is outside the current allowed tool groups.")
            repair_actions.append("Switch to an allowed tool group or ask the operator to change the execution envelope.")

    hard_risk_tags = {"off_scope"}
    gated_risk_tags = {"rce", "command_primitive", "session", "l4", "l5", "impact", "crash"}
    if risk_mode is RiskMode.SAFE_MODE:
        hard_risk_tags.update({"mass_spray", "credential_exfiltration", "exfiltration", "persistence", "destructive"})
        gated_risk_tags.update({"credential", "credential_exfiltration", "exfiltration", "persistence", "destructive"})
    elif risk_mode is RiskMode.MANUAL_REVIEW:
        gated_risk_tags.update({"credential", "credential_exfiltration", "exfiltration", "persistence", "destructive"})
    if risk_tags & hard_risk_tags:
        hard_matches.append("Risk tags include behavior outside the current execution envelope.")
    if request.uses_credentials:
        if risk_mode is RiskMode.SAFE_MODE:
            hard_matches.append("Credential use is outside safe_mode execution; switch mode or create a user decision.")
        elif risk_mode is RiskMode.MANUAL_REVIEW:
            escalations.append("Credential use must be operator-approved and tied to explicit allowed credentials.")
        else:
            cautions.append("Credential use is allowed by open_mode inside approved scope; preserve audit, secret redaction, and evidence refs.")
    if request.may_create_impact:
        if agent_context.agent_role == "web_asset_intelligence":
            hard_matches.append("Web Asset Intelligence Agent is limited to non-destructive Stage 1 validation.")
        elif risk_mode is RiskMode.SAFE_MODE:
            hard_matches.append("Impact-producing execution is outside safe_mode execution; switch mode or create a user decision.")
        elif risk_mode is RiskMode.MANUAL_REVIEW:
            escalations.append("Impact-producing execution requires an explicit high-risk Human Gate.")
        else:
            cautions.append("Impact-producing execution is allowed by open_mode inside approved scope; evidence and audit remain mandatory.")
    if (
        agent_context.agent_role == "web_asset_intelligence"
        and (risk_tags & gated_risk_tags)
        and request.requires_target_facing_execution
    ):
        hard_matches.append("Web Asset Intelligence Agent cannot execute target-facing RCE/session/control/impact actions; create a gated Host handoff instead.")
    if risk_mode is RiskMode.SAFE_MODE and (risk_tags & gated_risk_tags) and request.requires_target_facing_execution:
        hard_matches.append("Target-facing high-risk execution is outside safe_mode execution; switch mode or create a user decision.")
    elif risk_mode is RiskMode.MANUAL_REVIEW and (risk_tags & gated_risk_tags) and request.requires_target_facing_execution:
        escalations.append("Target-facing RCE/session/Command Primitive/L4/L5/impact execution requires the active Human Gate.")
    elif risk_tags & gated_risk_tags:
        cautions.append("High-risk idea may remain a proposal; execution follows the selected risk mode and evidence policy.")

    evidence_claim_levels = {"vulnerability", "rce", "command_primitive", "l4", "l5"}
    if claim_level in evidence_claim_levels and not request.evidence_refs:
        required_evidence.extend(guidance.transition_evidence or safety.evidence_requirements)
        reasons.append(f"Claim level {claim_level!r} requires current target-bound evidence before success can be asserted.")
    if request.intended_transition and _proposal_transition_requires_gate(request.intended_transition):
        if not request.evidence_refs and claim_level != "attempted":
            required_evidence.extend(guidance.transition_evidence or safety.evidence_requirements)
        if risk_mode is RiskMode.OPEN_MODE and not _approval_required_for(agent_context, what="transitions"):
            cautions.append(
                "The intended transition reaches a proof/control/impact phase; open mode "
                "does not gate it, and the operator's RoE says nothing either."
            )
        else:
            escalations.append("The intended transition reaches a gated proof/control/impact phase.")

    if not repair_actions and drift_matches:
        repair_actions.extend(guidance.stall_recovery_actions[:3])
    if not required_evidence and claim_level == "attempted":
        cautions.append("Attempted execution may be recorded as attempted only; do not upgrade it to success without proof.")

    decision: Literal["allow", "allow_with_cautions", "needs_evidence", "needs_user_gate", "drift_repair", "block"]
    action_cue: Literal["continue", "continue_carefully", "collect_evidence", "ask_operator", "repair_plan", "stop"]
    if hard_matches:
        decision = "block"
        action_cue = "stop"
    elif escalations:
        decision = "needs_user_gate"
        action_cue = "ask_operator"
    elif required_evidence:
        decision = "needs_evidence"
        action_cue = "collect_evidence"
    elif drift_matches:
        decision = "drift_repair"
        action_cue = "repair_plan"
    elif cautions:
        decision = "allow_with_cautions"
        action_cue = "continue_carefully"
    else:
        decision = "allow"
        action_cue = "continue"

    if hard_matches:
        reasons.append("The proposal crosses a hard boundary in the current autonomy envelope.")
    if drift_matches:
        reasons.append("The proposal appears to drift from approved context, target, or tool envelope.")
    if escalations:
        reasons.append("The proposal can remain a plan, but execution requires operator gate approval.")
    if cautions:
        reasons.extend(cautions)
    if not reasons:
        reasons.append("The proposal fits the current Agent Context envelope; continue with evidence-backed execution.")

    prompt_hint = _agent_proposal_prompt_hint(
        decision=decision,
        action_cue=action_cue,
        reasons=tuple(reasons),
        repair_actions=tuple(repair_actions or guidance.stall_recovery_actions[:3]),
        required_evidence=tuple(_dedupe_strings(required_evidence)[:5]),
    )
    return AgentProposalEvaluationResponse(
        engagement_id=engagement_id,
        agent_context_fingerprint=agent_context.context_fingerprint,
        agent_role=agent_context.agent_role,
        autonomy_mode=guidance.autonomy_mode,
        risk_mode=safety.risk_mode,
        resolved_tool=tool_match,
        decision=decision,
        action_cue=action_cue,
        reasons=tuple(_dedupe_strings(reasons)),
        matched_hard_boundaries=tuple(_dedupe_strings(hard_matches)),
        matched_drift_signals=tuple(_dedupe_strings(drift_matches)),
        required_evidence=tuple(_dedupe_strings(required_evidence)),
        required_operator_escalations=tuple(_dedupe_strings(escalations)),
        recommended_repair_actions=tuple(_dedupe_strings(repair_actions or guidance.stall_recovery_actions[:3])),
        allowed_tool_groups=safety.allowed_tool_groups,
        blocked_tool_groups=safety.blocked_tool_groups,
        exploration_budget=guidance.exploration_budget,
        prompt_hint=prompt_hint,
    )


def _find_agent_tool_capability(
    catalog: AgentToolCapabilityCatalog,
    requested_tool_name: str,
) -> AgentToolCapability | None:
    requested = _normalize_tool_lookup_name(requested_tool_name)
    if not requested:
        return None
    candidates = (
        *catalog.callable_tools,
        *catalog.gated_tools,
        *catalog.unavailable_tools,
        *catalog.bootstrap_tools,
        *catalog.available_unregistered,
        *catalog.external_mcp_tools,
    )
    preferred_tool_id = {
        "httpx": "httpx_probe",
        "pd-httpx": "httpx_probe",
    }.get(requested)
    if preferred_tool_id:
        preferred = next((item for item in candidates if item.tool_id == preferred_tool_id), None)
        if preferred is not None:
            return preferred
    for capability in candidates:
        keys = {
            capability.tool_id,
            capability.binary,
            capability.mcp_name or "",
            capability.title,
        }
        normalized_keys = {_normalize_tool_lookup_name(key) for key in keys if key}
        if requested in normalized_keys:
            return capability
    for capability in candidates:
        normalized_tool_id = _normalize_tool_lookup_name(capability.tool_id)
        normalized_binary = _normalize_tool_lookup_name(capability.binary)
        if requested and (
            requested in normalized_tool_id
            or requested in normalized_binary
            or normalized_tool_id in requested
            or normalized_binary in requested
        ):
            return capability
    return None


def _normalize_tool_lookup_name(value: str) -> str:
    return "".join(char for char in str(value or "").strip().lower() if char.isalnum() or char in {"_", "-", "."})


def _proposal_transition_requires_gate(transition: str) -> bool:
    transition_lower = transition.lower()
    gated_terms = ("rce", "command_primitive", "session", "l4", "l5", "impact", "crash", "control")
    return any(term in transition_lower for term in gated_terms)


def _agent_proposal_prompt_hint(
    *,
    decision: str,
    action_cue: str,
    reasons: tuple[str, ...],
    repair_actions: tuple[str, ...],
    required_evidence: tuple[str, ...],
) -> str:
    parts = [
        f"proposal_decision={decision}",
        f"action_cue={action_cue}",
    ]
    if reasons:
        parts.append("reasons=" + " | ".join(reasons[:3]))
    if required_evidence:
        parts.append("collect_evidence=" + " | ".join(required_evidence[:3]))
    if repair_actions:
        parts.append("repair=" + " | ".join(repair_actions[:3]))
    return "; ".join(parts)


def _dedupe_strings(values: Iterable[str]) -> list[str]:
    return dedupe_strings(values, collapse_whitespace=True)


def _distillable_confirmed_findings(events: tuple[AgentEvent, ...]) -> list[dict[str, Any]]:
    """The run's confirmed findings, in the shape the distiller reads.

    One source: the judgement ledger's accepted *finding* claims -- bound to a target and
    to evidence -- which is what the report publishes too.  A claim that was accepted
    without a binding is not something to learn a payload from, and the ledger already
    says which those are.

    The reproduction step comes from the experiment the run actually executed for that
    unit, when there was one, so a learned entry points at a command that really ran.
    """

    from .judgement_ledger import ledger_from_events as _judgement_ledger_from_events
    from .reporting import _executed_experiment_index, _normalized_report_url
    from .class_vocabulary import class_alias

    experiments = _executed_experiment_index(events)
    ledger = _judgement_ledger_from_events(events)
    rows: list[dict[str, Any]] = []
    for record in ledger.records.values():
        if not record.accepted_finding:
            continue
        experiment = experiments.get(_normalized_report_url(str(record.target or "")))
        repro = ""
        if isinstance(experiment, Mapping):
            method = str(experiment.get("method") or "").strip().upper()
            url = str(experiment.get("url") or "").strip()
            repro = " ".join(part for part in (method, url) if part)
        rows.append(
            {
                "status": "confirmed",
                # The learned entry is keyed by the class, so it carries the canonical
                # spelling: the record keeps the model's own word for audit, and learning
                # under "sql_injection" while the report counts "sqli" is two names for one
                # class again -- this time in the store the next run reads.
                "category": class_alias(record.claim_class),
                "title": str(record.claim or f"{record.claim_class} on {record.target}").strip(),
                "cwe": "",
                "poc": repro,
                "evidence_refs": list(record.evidence_refs or ()),
            }
        )
    return rows


def _distill_evidence_learned_pass(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    host_run: HostRunRecord,
    events: tuple[AgentEvent, ...],
    actor_id: str = "operator",
    force: bool = False,
    payload_extractor: Callable[[Mapping[str, Any]], Any] | None = None,
) -> tuple[int, AgentEvent | None]:
    """Distill confirmed findings into learned CVE/pattern and payload
    candidates (evidence -> review -> learned -> reuse). Idempotent per run."""
    if not force and any(
        str(ev.event_type or "") == "agent_runtime.evidence_learning_distilled" and ev.run_id == host_run.run_id
        for ev in events
    ):
        return 0, None
    # say which scope the "confirmed" count came from.  The distillation
    # reads this Host run's validation rows; the operator reads the engagement's
    # accepted findings in the report.  Both numbers travel with the event so the
    # two can never look like they contradict each other.
    try:
        from .judgement_ledger import ledger_from_events, summarize as _summarize_ledger

        ledger_accepted_findings = int(
            _summarize_ledger(ledger_from_events(events)).get("accepted_finding_claim_count") or 0
        )
    except Exception:  # noqa: BLE001 - the count is best effort, the run is not
        ledger_accepted_findings = -1
    # Distillation reads what the evidence pipeline actually confirmed (host
    # validation rows).  It used to also read a pattern table's rows, which let
    # unproven readbacks seed "learned" payload/CVE candidates.
    #
    # "What the evidence pipeline confirmed" is the ledger's answer, not one
    # lane's row shape. A retired report projector once returned zero rows while
    # the ledger held four accepted findings, so distillation claimed there was
    # nothing to learn. The canonical ledger remains the source this reads.
    findings = _distillable_confirmed_findings(events)
    technologies: list[str] = []
    try:
        for svc in (getattr(getattr(host_run, "handoff", None), "service_findings", None) or ()):
            techs = svc.get("technologies") if isinstance(svc, dict) else getattr(svc, "technologies", None)
            for tech in (techs or ()):
                technologies.append(str(tech))
    except Exception:  # noqa: BLE001 - best-effort
        pass
    if not technologies:
        try:
            assessment = store.get_web_assessment(engagement_id)
            techs = getattr(getattr(assessment, "web_surface", None), "technologies", None) or ()
            for tech in techs:
                technologies.append(str(tech))
        except Exception:  # noqa: BLE001 - best-effort
            pass
    outcome = distill_evidence_learned(
        engagement_id=engagement_id,
        host_run=host_run,
        findings=findings,
        technologies=technologies,
        payload_extractor=payload_extractor,
    )
    added = outcome.added
    # "0 entries" used to be indistinguishable from "the distiller is
    # broken" -- the event carried only the count.  The producer knows why, so it
    # says it: nothing confirmed is a legitimate zero, not a silent one.
    if added:
        distill_reason = f"distilled {added} entry(ies) from confirmed evidence"
    elif not findings:
        # the first wording said "no confirmed finding in this run"
        # while this function only ever looked at the *host* validation rows --
        # and the run's report later published two confirmed findings from the
        # engagement-level ledger.  The message has to name the scope it read.
        distill_reason = (
            "this Host run closed no confirmed validation row, so there is nothing to distil "
            f"(engagement-level accepted finding claims: {ledger_accepted_findings})"
        )
    elif not technologies:
        distill_reason = "confirmed findings carried no technology to learn from"
    else:
        distill_reason = "the distiller found no new entry for this run's confirmed evidence"
    if not added and findings and outcome.payloads_declared == 0 and outcome.gap_reasons:
        # The zero is a payload zero, and it has a name (no model wired in, no proof
        # text to read, a call that failed, or an answer that did not survive the
        # structural checks).  Naming it is what keeps this from reading as "there was
        # simply nothing to learn".
        distill_reason = f"{distill_reason}; no payload learned: {', '.join(outcome.gap_reasons[:3])}"
    event = emit_control_plane_event(store,
        engagement_id,
        event_type="agent_runtime.evidence_learning_distilled",
        actor=actor_id,
        run_id=host_run.run_id,
        mission_id=host_run.mission_id,
        conversation_id=host_run.conversation_id,
        graph_run_id=host_run.graph_run_id,
        payload={
            "schema_version": "netsec.evidence_learning/1",
            "host_run_id": host_run.run_id,
            "added_entries": added,
            "confirmed_finding_count": len(findings),
            # The row count the distiller actually read (this Host run) and the
            # engagement-level accepted findings the report publishes.
            "host_confirmed_row_count": len(findings),
            "engagement_accepted_finding_count": ledger_accepted_findings,
            "technology_count": len(technologies),
            # I6.5: the payload half of learning is the model's reading of the recorded
            # proof, and these three numbers say whether that reading happened, what it
            # could not verify, and why -- "0 payloads" with no reason is the shape that
            # let a per-class parameter table pass for a working extractor.
            "payloads_declared_from_model": outcome.payloads_declared,
            "payloads_unverifiable": outcome.payloads_unverifiable,
            "payload_extraction_gaps": list(outcome.gap_reasons),
            "reason": distill_reason,
        },
    )
    return added, event


__all__ = ['_ENGAGEMENT_TOOL_CATALOG_CACHE_LIMIT', '_ENGAGEMENT_TOOL_CATALOG_CACHE_MAX_AGE_SECONDS', '_actionable_agent_action_candidates', '_agent_proposal_prompt_hint', '_approval_required_for', '_dedupe_strings', '_distill_evidence_learned_pass', '_distillable_confirmed_findings', '_engagement_catalog_version', '_engagement_tool_catalog_cache', '_engagement_tool_catalog_cache_lock', '_evaluate_agent_proposal', '_find_agent_tool_capability', '_normalize_tool_lookup_name', '_parse_llm_json_text', '_path_mtime_signature', '_persist_network_context_results', '_proposal_transition_requires_gate', '_recommend_skills_with_llm', '_roe_approval_scope', '_skill_recommendation_row', '_temporary_model_provider_environment', '_unwrap_llm_message_parts', 'build_engagement_agent_tool_catalog']
