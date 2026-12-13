"""Runtime dispatch and worker-pool read projections."""

from __future__ import annotations


from datetime import datetime, timezone


from typing import Any, Literal


#: The shapes a proof may be *stated* in, rendered from the one list the judge
#: checks (``shape_vocabulary`` via ``evidence_standard``).
#:
#: Both obligation prompts used to carry a hand-written set of their own -- the plan
#: hook offered ``readback | differential | error_signature | state_change |
#: counterexample`` and the verdict hook offered a near-copy with
#: ``version_association``.  ``error_signature`` is in neither the vocabulary nor the
#: judge's table, so a model that followed the prompt it was handed named a shape the
#: judge could not check: measured on r25 (2026-09-20), the model accepted SQL injection
#: because the response echoed the database's own parse error for its injected quote --
#: the class's own effect, read back from the unit -- wrote ``error_signature`` as the
#: shape, and the judge downgraded the acceptance to ``needs_evidence`` for the name
#: alone (``missing=[evidence_shape_unrecognized, insufficient_evidence_shape]``).  The
#: finding was real and the run still closed the run with zero accepted class
#: conclusions.  A contract the platform enforces has to be the contract it sends.


from netsec_v2_contracts import (
    AgentEvent,
)
from .app_models import (
    AgentRuntimeDispatchDecision,
    AgentRuntimeDispatchJobRecord,
    AgentRuntimeDispatchTaskResult,
    AgentRuntimeWorkerPoolRunnerRecord,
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
from .agent_proposal_services import (
    _ENGAGEMENT_TOOL_CATALOG_CACHE_LIMIT as _ENGAGEMENT_TOOL_CATALOG_CACHE_LIMIT,
    _ENGAGEMENT_TOOL_CATALOG_CACHE_MAX_AGE_SECONDS as _ENGAGEMENT_TOOL_CATALOG_CACHE_MAX_AGE_SECONDS,
    _actionable_agent_action_candidates as _actionable_agent_action_candidates,
    _agent_proposal_prompt_hint as _agent_proposal_prompt_hint,
    _approval_required_for as _approval_required_for,
    _dedupe_strings as _dedupe_strings,
    _distill_evidence_learned_pass as _distill_evidence_learned_pass,
    _distillable_confirmed_findings as _distillable_confirmed_findings,
    _engagement_catalog_version as _engagement_catalog_version,
    _engagement_tool_catalog_cache as _engagement_tool_catalog_cache,
    _engagement_tool_catalog_cache_lock as _engagement_tool_catalog_cache_lock,
    _evaluate_agent_proposal as _evaluate_agent_proposal,
    _find_agent_tool_capability as _find_agent_tool_capability,
    _normalize_tool_lookup_name as _normalize_tool_lookup_name,
    _parse_llm_json_text as _parse_llm_json_text,
    _path_mtime_signature as _path_mtime_signature,
    _persist_network_context_results as _persist_network_context_results,
    _proposal_transition_requires_gate as _proposal_transition_requires_gate,
    _recommend_skills_with_llm as _recommend_skills_with_llm,
    _roe_approval_scope as _roe_approval_scope,
    _skill_recommendation_row as _skill_recommendation_row,
    _temporary_model_provider_environment as _temporary_model_provider_environment,
    _unwrap_llm_message_parts as _unwrap_llm_message_parts,
    build_engagement_agent_tool_catalog as build_engagement_agent_tool_catalog,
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
from . import agent_history_projection as _agent_history_projection

_AGENT_HISTORY_EVENT_TYPES = _agent_history_projection._AGENT_HISTORY_EVENT_TYPES
_agent_history_rows = _agent_history_projection._agent_history_rows


def _runtime_dispatch_result_next_action(result: AgentRuntimeDispatchTaskResult) -> str:
    if result.context_recommended_actions:
        return result.context_recommended_actions[0]
    metadata_updates = (
        result.metadata.get("suggested_profile_updates")
        if isinstance(result.metadata, dict)
        else None
    )
    if isinstance(metadata_updates, dict) and metadata_updates:
        return "review_profile_updates_then_retry"
    if result.blockers:
        return result.blockers[0]
    return result.summary[:180]


def _runtime_dispatch_status_category(status: str) -> str:
    return {
        "waiting_user": "operator_gate",
        "deferred": "runtime_retry",
        "failed": "runtime_retry",
        "blocked": "runtime_retry",
    }.get(status, "runtime_retry")


def _runtime_dispatch_normalize_category(value: str) -> str:
    normalized = str(value or "").strip().lower().replace("-", "_")
    categories = (
        (
            {
                "missing_tool",
                "tool_missing",
                "local",
                "local_env",
                "dependency",
                "tooling",
                "environment",
                "timeout",
                "rate_limited",
            },
            "local_environment",
        ),
        (
            {"knowledge", "rag", "skill", "playbook", "knowledge_skill"},
            "knowledge_skill",
        ),
        (
            {"evidence", "proof", "citation", "evidence_gap", "evidence_judge"},
            "evidence_gap",
        ),
        ({"scope", "policy", "ownership", "boundary", "scope_policy"}, "scope_policy"),
        (
            {"human_gate", "approval", "operator", "user", "operator_gate"},
            "operator_gate",
        ),
        (
            {"provider", "llm", "model", "credential", "api_key", "model_provider"},
            "model_provider",
        ),
        (
            {"quota", "budget", "capacity", "rate_limit", "quota_capacity"},
            "quota_capacity",
        ),
        ({"host", "host_runtime", "v1"}, "host_runtime"),
    )
    for values, category in categories:
        if normalized in values:
            return category
    return normalized or "runtime_retry"


def _runtime_dispatch_next_action(
    *,
    severity: Literal["ok", "idle", "review", "action_required", "blocked"],
    blocker_categories: tuple[str, ...],
    missing_required_tool_ids: tuple[str, ...],
    gated_tool_ids: tuple[str, ...],
    deferred_lanes: tuple[str, ...],
) -> str:
    """What to do about this dispatch, as codes the console phrases.

    Nine English sentences used to be composed here, and three of them interpolated tool or gate
    ids into the sentence itself.  The console already names each of these steps for the
    operator, and the ids have their own fields on the same record, so the classification picks
    the step and the console says the words.
    """

    rules = (
        (
            lambda: severity == "idle",
            lambda: "materialize_plan_and_tick",
        ),
        (
            lambda: "local_environment" in blocker_categories
            or bool(missing_required_tool_ids),
            lambda: "repair_then_retry_task",
        ),
        (
            lambda: "knowledge_skill" in blocker_categories
            or any(
                lane.startswith(("knowledge:", "skill:")) for lane in deferred_lanes
            ),
            lambda: "import_knowledge_or_enable_online_search",
        ),
        (
            lambda: "evidence_gap" in blocker_categories,
            lambda: "collect_target_bound_evidence",
        ),
        (
            lambda: "scope_policy" in blocker_categories,
            lambda: "review_ownership_before_active_probes",
        ),
        (
            lambda: "operator_gate" in blocker_categories or bool(gated_tool_ids),
            lambda: "resolve_operator_gate",
        ),
        (
            lambda: severity == "review",
            lambda: "review_deferred_lanes_and_retry",
        ),
        (
            lambda: severity == "blocked",
            lambda: "repair_then_retry_task",
        ),
    )
    for condition, message in rules:
        if condition():
            return message()
    return "tick_worker_or_inspect_reports"


def _runtime_dispatch_decision_from_payload(
    payload: dict[str, Any],
) -> AgentRuntimeDispatchDecision:
    raw_decision = payload.get("decision")
    if isinstance(raw_decision, dict):
        try:
            return AgentRuntimeDispatchDecision.model_validate(raw_decision)
        except (TypeError, ValueError):
            pass
    stop_reason = str(payload.get("stop_reason") or "")
    task_result_count = int(payload.get("task_result_count") or 0)
    claimed_count = len(payload.get("claimed_task_ids") or ())
    executed_count = len(payload.get("executed_task_ids") or ())
    if stop_reason:
        severity: Literal["ok", "idle", "review", "action_required", "blocked"] = (
            "blocked"
            if stop_reason == "worker_blocker"
            else "action_required"
            if stop_reason == "waiting_user"
            else "review"
            if stop_reason == "deferred"
            else "idle"
            if stop_reason == "no_claimable_safe_worker"
            else "ok"
        )
        return AgentRuntimeDispatchDecision(
            severity=severity,
            summary=f"Historical dispatch-loop event stopped with stop_reason={stop_reason}.",
            next_action=_runtime_dispatch_next_action(
                severity=severity,
                blocker_categories=(),
                missing_required_tool_ids=(),
                gated_tool_ids=(),
                deferred_lanes=(),
            ),
            stop_reason_hint=stop_reason,
            requires_user_attention=severity in {"blocked", "action_required"},
            problem_count=1
            if severity in {"blocked", "action_required", "review"}
            else 0,
        )
    if task_result_count or claimed_count or executed_count:
        return AgentRuntimeDispatchDecision(
            severity="ok",
            summary=(
                f"Historical dispatch event reported {task_result_count} result(s), "
                f"claimed={claimed_count}, executed={executed_count}."
            ),
            next_action="tick_worker_or_inspect_reports",
            stop_reason_hint="historical_event",
        )
    return AgentRuntimeDispatchDecision(
        severity="idle",
        summary="Historical dispatch event did not include decision details.",
        next_action="run_new_dispatch",
        stop_reason_hint="historical_event_without_decision",
    )


def _collect_runtime_dispatch_jobs(
    events: tuple[AgentEvent, ...],
    *,
    limit: int,
) -> tuple[AgentRuntimeDispatchJobRecord, ...]:
    jobs: list[AgentRuntimeDispatchJobRecord] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.dispatch_completed":
            dispatch_id = str(payload.get("dispatch_id") or "").strip()
            if not dispatch_id:
                continue
            decision = _runtime_dispatch_decision_from_payload(payload)
            jobs.append(
                AgentRuntimeDispatchJobRecord(
                    job_id=dispatch_id,
                    job_type="dispatch",
                    actor=event.actor,
                    created_at=event.created_at,
                    updated_at=event.created_at,
                    dispatch_ids=(dispatch_id,),
                    claimed_task_count=len(payload.get("claimed_task_ids") or ()),
                    executed_task_count=len(payload.get("executed_task_ids") or ()),
                    skipped_task_count=len(payload.get("skipped_task_ids") or ()),
                    task_result_count=int(payload.get("task_result_count") or 0),
                    filtered_worker_kind_count=len(
                        payload.get("filtered_worker_kinds") or ()
                    ),
                    dry_run=bool(payload.get("dry_run", True)),
                    decision=decision,
                    event_ids=(event.event_id,),
                )
            )
        elif event.event_type == "agent_runtime.dispatch_loop_completed":
            loop_id = str(payload.get("loop_id") or "").strip()
            if not loop_id:
                continue
            dispatch_ids = tuple(
                str(item)
                for item in (payload.get("dispatch_ids") or ())
                if str(item).strip()
            )
            decision = _runtime_dispatch_decision_from_payload(payload)
            jobs.append(
                AgentRuntimeDispatchJobRecord(
                    job_id=loop_id,
                    job_type="dispatch_loop",
                    actor=event.actor,
                    created_at=event.created_at,
                    updated_at=event.created_at,
                    stop_reason=str(payload.get("stop_reason") or ""),
                    dispatch_ids=dispatch_ids,
                    claimed_task_count=int(payload.get("claimed_task_count") or 0),
                    executed_task_count=int(payload.get("executed_task_count") or 0),
                    round_count=int(payload.get("round_count") or 0),
                    dry_run=bool(payload.get("dry_run", True)),
                    decision=decision,
                    event_ids=(event.event_id,),
                )
            )
    return tuple(
        sorted(jobs, key=lambda item: (item.updated_at, item.job_id), reverse=True)[
            :limit
        ]
    )


def _collect_worker_pool_runners(
    events: tuple[AgentEvent, ...],
    *,
    stale_after_seconds: int,
    limit: int,
) -> tuple[AgentRuntimeWorkerPoolRunnerRecord, ...]:
    latest_by_runner: dict[str, AgentEvent] = {}
    for event in events:
        if event.event_type != "agent_runtime.worker_pool_runner_heartbeat":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        runner_id = str(payload.get("runner_id") or "").strip()
        if not runner_id:
            continue
        latest_by_runner[runner_id] = event
    records = tuple(
        _worker_pool_runner_record_from_event(
            event, stale_after_seconds=stale_after_seconds
        )
        for event in latest_by_runner.values()
    )
    return tuple(
        sorted(
            records,
            key=lambda runner: (runner.last_seen_at, runner.runner_id),
            reverse=True,
        )[:limit]
    )


def _worker_pool_runner_record_from_event(
    event: AgentEvent,
    *,
    stale_after_seconds: int,
) -> AgentRuntimeWorkerPoolRunnerRecord:
    payload = event.payload if isinstance(event.payload, dict) else {}
    status = str(payload.get("status") or "running")
    if status not in {"starting", "running", "idle", "stopping", "stopped", "error"}:
        status = "error"
    now = datetime.now(timezone.utc)
    heartbeat_age_seconds = max(0.0, (now - event.created_at).total_seconds())
    online = heartbeat_age_seconds <= stale_after_seconds and status not in {
        "stopped",
        "error",
    }
    metadata = (
        payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    )
    return AgentRuntimeWorkerPoolRunnerRecord(
        runner_id=str(payload.get("runner_id") or event.actor),
        actor=event.actor,
        status=status,  # type: ignore[arg-type]
        online=online,
        stale_after_seconds=stale_after_seconds,
        last_seen_at=event.created_at,
        heartbeat_age_seconds=round(heartbeat_age_seconds, 3),
        hostname=str(payload.get("hostname") or ""),
        process_id=int(payload["process_id"]) if payload.get("process_id") else None,
        started_at=payload.get("started_at"),
        tick_count=int(payload.get("tick_count") or 0),
        executed_count=int(payload.get("executed_count") or 0),
        skipped_count=int(payload.get("skipped_count") or 0),
        last_tick_id=str(payload.get("last_tick_id") or ""),
        last_loop_id=str(payload.get("last_loop_id") or ""),
        last_skipped_reason=str(payload.get("last_skipped_reason") or ""),
        interval_seconds=float(payload.get("interval_seconds") or 0.0),
        max_ticks=int(payload.get("max_ticks") or 0),
        force=bool(payload.get("force", False)),
        version=str(payload.get("version") or "v2-alpha"),
        message=str(payload.get("message") or ""),
        runner_kind=str(metadata.get("runner_kind") or "worker_pool_runner"),
        dry_run_llm=bool(metadata.get("dry_run_llm", False)),
        execute_tools=bool(metadata.get("execute_tools", False)),
        auto_reap_expired_leases=bool(metadata.get("auto_reap_expired_leases", False)),
        ttl_seconds=int(metadata.get("ttl_seconds") or 0),
        max_turns_per_task=int(metadata.get("max_turns_per_task") or 0),
        agent_roles=str(metadata.get("agent_roles") or ""),
        worker_kinds=str(metadata.get("worker_kinds") or ""),
        last_task_id=str(metadata.get("last_task_id") or ""),
        last_task_status=str(metadata.get("last_task_status") or ""),
        event_id=event.event_id,
    )


def _latest_event_of_type(
    events: tuple[AgentEvent, ...], event_type: str
) -> AgentEvent | None:
    return next(
        (event for event in reversed(events) if event.event_type == event_type), None
    )


def _latest_event_of_types(
    events: tuple[AgentEvent, ...], event_types: tuple[str, ...]
) -> AgentEvent | None:
    allowed = set(event_types)
    return next(
        (event for event in reversed(events) if event.event_type in allowed), None
    )
