"""Owned benchmark verdict service.py projections and services."""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Any, Mapping


_KNOWLEDGE_SERVICE_ROOT = Path(__file__).resolve().parents[2] / "knowledge-service"
if str(_KNOWLEDGE_SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(_KNOWLEDGE_SERVICE_ROOT))
_AGENT_FRAMEWORK_ROOT = Path(__file__).resolve().parents[2] / "agent-framework"
if str(_AGENT_FRAMEWORK_ROOT) not in sys.path:
    sys.path.insert(0, str(_AGENT_FRAMEWORK_ROOT))

from netsec_v2_contracts import (
    HostRunStatus,
)
from netsec_v2_contracts import (
    AgentActionCandidateStatus as _AgentActionCandidateStatus,
)

AgentActionCandidateStatus = _AgentActionCandidateStatus

from .agent_runtime import (
    build_agent_runtime_snapshot as _build_agent_runtime_snapshot_impl,
    build_runtime_explicit_tasks as _build_runtime_explicit_tasks_impl,
)

build_agent_runtime_snapshot = _build_agent_runtime_snapshot_impl
build_runtime_explicit_tasks = _build_runtime_explicit_tasks_impl
from .event_emitter import emit_control_plane_event


from .mission_report_projection import (
    _build_evidence_material_index as _build_evidence_material_index,
    _current_mission_projection as _current_mission_projection,
    _live_report_cache as _live_report_cache,
    _live_report_cached as _live_report_cached,
    _live_report_cache_flights as _live_report_cache_flights,
    _live_report_cache_lock as _live_report_cache_lock,
    _mission_projection_cache as _mission_projection_cache,
    _report_writer_dossier as _report_writer_dossier,
    _zh_report_stage_label as _zh_report_stage_label,
    build_current_engagement_agent_runtime as build_current_engagement_agent_runtime,
    build_mission_control_projection as build_mission_control_projection,
    current_engagement_agent_runtime as current_engagement_agent_runtime,
    current_engagement_report as current_engagement_report,
    current_mission_projection as current_mission_projection,
    current_mission_report as current_mission_report,
    locate_mission as locate_mission,
)
from .control_plane_runtime_services import (
    _build_flow_state as _build_flow_state,
    _MAX_HOST_TARGET_INPUT_EVIDENCE_IDS as _MAX_HOST_TARGET_INPUT_EVIDENCE_IDS,
    _REF_SUCCESS_LEVELS as _REF_SUCCESS_LEVELS,
    _agent_worker_status_snapshot as _agent_worker_status_snapshot,
    _auto_cve_enrich_web_assessment as _auto_cve_enrich_web_assessment,
    _compact_conversation_memory_for_prompt as _compact_conversation_memory_for_prompt,
    _deferred_knowledge_reindex_loop as _deferred_knowledge_reindex_loop,
    _host_target_obligations_for_target as _host_target_obligations_for_target,
    _host_target_recorded_evidence_ids as _host_target_recorded_evidence_ids,
    _host_target_response_language as _host_target_response_language,
    _host_target_root_runtime_task as _host_target_root_runtime_task,
    _ledger_has_accepted_deep_claim as _ledger_has_accepted_deep_claim,
    _memory_item_or_raise as _memory_item_or_raise,
    _model_stream_tail as _model_stream_tail,
    _parse_int_query_value as _parse_int_query_value,
    _regenerate_learning_recommendations as _regenerate_learning_recommendations,
    _resolve_model_owner as _resolve_model_owner,
    _runtime_assembly_citation_ref as _runtime_assembly_citation_ref,
    _runtime_session_cockpit_next_action as _runtime_session_cockpit_next_action,
    _runtime_session_cockpit_operations as _runtime_session_cockpit_operations,
    _runtime_task_context_plan_summary as _runtime_task_context_plan_summary,
    _runtime_task_context_role as _runtime_task_context_role,
    _runtime_task_framework_assembly_summary as _runtime_task_framework_assembly_summary,
    _runtime_worker_pool_recovery_recommendations as _runtime_worker_pool_recovery_recommendations,
    _runtime_worker_pool_status as _runtime_worker_pool_status,
    _skill_distiller_success_level as _skill_distiller_success_level,
    _snapshot_config_before_change as _snapshot_config_before_change,
    _tenant_owner_from_request as _tenant_owner_from_request,
    _try_sync_asset_graph_neo4j as _try_sync_asset_graph_neo4j,
    _visible_mission_list as _visible_mission_list,
    _web_surface_bootstrap_lock as _web_surface_bootstrap_lock,
    _zap_client as _zap_client,
    cache_operator_intake_plan as cache_operator_intake_plan,
    cached_operator_intake_plan as cached_operator_intake_plan,
    current_engagement_conversation_memory as current_engagement_conversation_memory,
    current_engagement_readiness as current_engagement_readiness,
    current_mission_projection_with_events as current_mission_projection_with_events,
    locate_conversation as locate_conversation,
    operator_intake_cache_input as operator_intake_cache_input,
    runtime_config_snapshot as runtime_config_snapshot,
)
from .report_writer_service import (
    REPORT_WRITER_COMPONENT_OUTPUT_TOKENS as REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
    REPORT_WRITER_FINDING_MAX as REPORT_WRITER_FINDING_MAX,
    REPORT_WRITER_FINDING_LIMIT as REPORT_WRITER_FINDING_LIMIT,
    _BENCHMARK_ORACLE_CONTRACT_EVENT as _BENCHMARK_ORACLE_CONTRACT_EVENT,
    _BENCHMARK_PROOF_TEXT_LIMIT as _BENCHMARK_PROOF_TEXT_LIMIT,
    _REPORT_NARRATIVE_ATTEMPTS as _REPORT_NARRATIVE_ATTEMPTS,
    _REPORT_WATERMARK_PLUMBING_EVENTS as _REPORT_WATERMARK_PLUMBING_EVENTS,
    _append_report_lifecycle_event as _append_report_lifecycle_event,
    _benchmark_channels as _benchmark_channels,
    _benchmark_closure_enabled as _benchmark_closure_enabled,
    _benchmark_proof_submission as _benchmark_proof_submission,
    _benchmark_proof_text as _benchmark_proof_text,
    _benchmark_record_oracle_contract as _benchmark_record_oracle_contract,
    _benchmark_submission_payload as _benchmark_submission_payload,
    _complete_report_writer_visibility_tasks as _complete_report_writer_visibility_tasks,
    _contract_from_event_payload as _contract_from_event_payload,
    _create_persisted_report_draft as _create_persisted_report_draft,
    _current_open_report_at_source as _current_open_report_at_source,
    _deterministic_report_markdown as _deterministic_report_markdown,
    _enqueue_report_writer as _enqueue_report_writer,
    _finalize_report_writer_draft_if_complete as _finalize_report_writer_draft_if_complete,
    _host_target_report_readiness as _host_target_report_readiness,
    _is_report_maintenance_event as _is_report_maintenance_event,
    _link_project_report_to_host_conversation as _link_project_report_to_host_conversation,
    _load_mission_report_scopes as _load_mission_report_scopes,
    _maybe_auto_report_drafts as _maybe_auto_report_drafts,
    _mission_report_scope_path as _mission_report_scope_path,
    _obligation_close_advisory as _obligation_close_advisory,
    _read_benchmark_artifact as _read_benchmark_artifact,
    _reconcile_interrupted_report_writer_tasks as _reconcile_interrupted_report_writer_tasks,
    _remember_mission_report_scope as _remember_mission_report_scope,
    _report_draft_watermark as _report_draft_watermark,
    _report_draft_watermarks as _report_draft_watermarks,
    _report_lifecycle_projection as _report_lifecycle_projection,
    _report_material_regresses as _report_material_regresses,
    _report_material_signal as _report_material_signal,
    _report_narrative_facts as _report_narrative_facts,
    _report_result_signature as _report_result_signature,
    _report_snapshot_by_id as _report_snapshot_by_id,
    _report_with_full_markdown as _report_with_full_markdown,
    _report_writer_batches as _report_writer_batches,
    _report_writer_findings as _report_writer_findings,
    _report_writer_watermarks as _report_writer_watermarks,
    _resolve_engagement_report_language as _resolve_engagement_report_language,
    _resolve_report_view as _resolve_report_view,
    _run_report_writer as _run_report_writer,
    _supersede_legacy_template_revisions as _supersede_legacy_template_revisions,
    _transition_persisted_report as _transition_persisted_report,
    _with_report_narrative as _with_report_narrative,
    _write_report_markdown as _write_report_markdown,
)
from .report_writer_projection import (
    REPORT_WRITER_CANDIDATE_FINDING_BATCH as REPORT_WRITER_CANDIDATE_FINDING_BATCH,
    REPORT_WRITER_CONFIRMED_FINDING_BATCH as REPORT_WRITER_CONFIRMED_FINDING_BATCH,
    _CVSS31_METRICS_RE as _CVSS31_METRICS_RE,
    _REPORT_WRITER_AUDIT_HEADINGS as _REPORT_WRITER_AUDIT_HEADINGS,
    _REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS as _REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS,
    _REPORT_WRITER_RESULTS_HEADINGS as _REPORT_WRITER_RESULTS_HEADINGS,
    _REPORT_WRITER_STABLE_RULES as _REPORT_WRITER_STABLE_RULES,
    _ReportWriterOutputExhausted as _ReportWriterOutputExhausted,
    _count_finding_entries as _count_finding_entries,
    _count_listed_items as _count_listed_items,
    _coverage_gaps as _coverage_gaps,
    _json_dumps_readable as _json_dumps_readable,
    _readable_audit_dossier as _readable_audit_dossier,
    _readable_results_dossier as _readable_results_dossier,
    _readable_scope as _readable_scope,
    _report_bounded_sentences as _report_bounded_sentences,
    _report_context_readable as _report_context_readable,
    _report_section_body as _report_section_body,
    _report_semantic_gaps as _report_semantic_gaps,
    _report_writer_full_markdown as _report_writer_full_markdown,
    _report_writer_json_object as _report_writer_json_object,
    _report_writer_required_headings as _report_writer_required_headings,
    _sanitize_report_internal_identifiers as _sanitize_report_internal_identifiers,
    _valid_cvss31_vector as _valid_cvss31_vector,
)
from .agent_tool_loop_projection import (
    _agent_tool_loop_turn_records as _agent_tool_loop_turn_records,
    _compact_mapping_for_event as _compact_mapping_for_event,
    _compact_tool_loop_call as _compact_tool_loop_call,
    _compact_tool_loop_message as _compact_tool_loop_message,
    _host_target_tool_loop_turn_records as _host_target_tool_loop_turn_records,
)
from .app_models import (
    AgentRuntimeSessionCockpitResponse,
)
from .benchmark_oracle import (
    OracleContract,
    base_url_of,
    contract_from_events,
    discover_oracle_contract,
    evaluate_success_signal,
    load_benchmark_profile,
    merge_contracts,
    probe_verdict,
)

# ---------------------------------------------------------------------------
# Compatibility re-exports: retired.
#
# When the wildcard `from .app_helpers import *` was removed, the private names
# it had leaked were re-exported here by name so callers would not break.  Those
# callers have since been migrated to import from the module that defines the
# name (`scripts/migrate_app_reexport_callers.py` performed the migration), so
# the block is gone and `netsec_control_plane.app` no longer advertises
# app_helpers' private surface as its own.
# ---------------------------------------------------------------------------

logger = logging.getLogger("netsec.control_plane")


_passive_discovery_bootstrap_last: dict[str, float] = {}
_PASSIVE_DISCOVERY_RERUN_COOLDOWN_SECONDS = 900.0
_web_surface_probe_last_attempt: dict[str, float] = {}
_web_surface_probe_attempted: dict[str, set[str]] = {}
_web_surface_retry_until: dict[str, float] = {}
_WEB_SURFACE_PROBE_COOLDOWN_SECONDS = 120.0
_WEB_SURFACE_PROBE_CHUNK_SIZE = 50
_graph_continuation_lock = threading.Lock()
_graph_continuation_running: set[str] = set()


AgentRuntimeSessionCockpitResponse.model_rebuild()


# How many finding rows the report writer is asked to describe.
# Rows handed to the report writer in one model call (F90: the ask is batched,
#: so this is a batch size, not a ceiling on how many rows get model text).
#: Hard safety bound on how many rows the facts bundle carries at all (the
#: numbered-facts block is capped at 60 by ``report_self_check``; the row list
#: stops at the same order of magnitude so a pathological run cannot blow up the
#: prompt).  Every row inside this bound is described by the model.


#: How many times the report writer is asked for the narrative in one draft pass.
#: Bounded on purpose: the answer to "the model did not say it" is to ask the model
#: again, and a writer that keeps failing must not turn the platform into the author.


#: The level a reference states, as the prefix the platform wrote on it.  The refs a
#: distiller task carries were produced by the proof loop with one of these prefixes, so
#: the level is a fact in the data.


_HOST_STAGE_OBJECTIVE_CHANNEL_NODES = frozenset(
    {
        "web_attack_channel_review",
        "web_existence_validation",
        "web_access_validation",
        "l2_hypothesis_generation",
        "l3_safe_validation",
        "poc_strategy_selection",
        "command_primitive_verification",
        "l4_control_validation",
        "l5_impact_validation",
        "host_evidence_judge",
    }
)


_TERMINAL_HOST_RUN_STATUSES: frozenset[HostRunStatus] = frozenset(
    {
        HostRunStatus.SUCCEEDED,
        HostRunStatus.FAILED,
        HostRunStatus.CANCELLED,
        HostRunStatus.BUDGET_EXHAUSTED,
    }
)


from .coverage_evidence_service import (
    _accepted_evidence_ids as _accepted_evidence_ids,
    _channel_terminal_states_record as _channel_terminal_states_record,
    _coverage_gap_guidance as _coverage_gap_guidance,
    _evidence_ids_in_payload as _evidence_ids_in_payload,
    _final_report_ids as _final_report_ids,
    _host_report_recovery_lineage as _host_report_recovery_lineage,
    _input_evidence_context_from_refs as _input_evidence_context_from_refs,
    _knowledge_evidence_guidance as _knowledge_evidence_guidance,
    _merge_host_target_input_evidence_ids as _merge_host_target_input_evidence_ids,
    _normalize_target_token as _normalize_target_token,
    _recorded_channel_terminal_rows as _recorded_channel_terminal_rows,
    _runtime_task_input_evidence_context as _runtime_task_input_evidence_context,
    _target_asset_tokens as _target_asset_tokens,
    _target_bound_evidence_ids as _target_bound_evidence_ids,
)


#: The structured field each Host node owes before it may be treated as done.  The strict
#: contract lives in ``_target_tool_loop_worker_report_projection``; this mapping exists
#: so the *downgrade* path can name the same debt instead of laundering it away.
_HOST_NODE_CONTRACT_FIELDS: dict[str, str] = {
    "web_attack_channel_review": "work_order_refs",
    "web_existence_validation": "web_existence_refs",
    "web_access_validation": "web_access_refs",
    "l1_service_recheck": "service_finding_refs",
    "l2_hypothesis_generation": "hypothesis_refs",
    "l3_safe_validation": "l3_candidate_refs",
}


_HOST_TERMINAL_BLOCKERS = frozenset(
    {
        "repair_budget_exhausted",
        "coverage_downgraded",
        "poc_strategy_unresolved_terminal",
        "host_runtime_failed",
        "host_runtime_cancelled",
        "host_checkpoint_unavailable",
        "host_checkpoint_resume_requires_operator_decision",
        "host_checkpoint_resume_prepare_failed",
        "high_risk_action_rejected",
        "operator_rejected_or_paused",
        "repair_blocked_or_operator_review",
    }
)


_HOST_STAGE_NODE_NO_PROGRESS_DOWNGRADE_SECONDS = 600.0


_L2_WEB_CATEGORY_TOKENS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sql_injection", ("sqli", "sql injection")),
    ("command_injection", ("command injection", "rce", "exec")),
    ("xss", ("xss", "cross-site scripting")),
    ("path_traversal", ("file inclusion", "lfi", "path traversal")),
    ("file_upload", ("file upload", "upload")),
    ("auth", ("auth", "authentication", "credential", "session", "login")),
    ("csrf", ("csrf",)),
    ("access_control", ("access control", "idor", "authorization")),
)


def _benchmark_oracle_contract(
    channel: str, events: Any, *, timeout: int = 6
) -> tuple[OracleContract | None, tuple[dict[str, Any], ...]]:
    """Reconnoiter this channel's oracle: remembered, modelled, profiled, advertised.

    Precedence is "what the system already learned wins over what it rediscovers
    now", so a contract written by the model after its own reconnaissance, or a
    shape learned from an earlier rejection, is not thrown away on the next
    attempt.  Discovery fills in whatever is still missing.
    """

    remembered = contract_from_events(events, channel)
    profile = load_benchmark_profile(channel)
    discovered, probe_log = discover_oracle_contract(
        channel, profile=profile, timeout=timeout
    )
    return merge_contracts(remembered, discovered), probe_log


def _benchmark_verdict_base_url(channel: str) -> str:
    """The oracle's origin — the scope probe base for both submission and verdict."""

    return base_url_of(channel)


def _classify_benchmark_verdict(
    raw: str, http_status: int, *, contract: OracleContract | None = None
) -> tuple[str, str]:
    """Return ``(verdict, message)`` for a proof-service response.

    Only an explicit machine verdict counts: a criterion the service stated, or
    an explicit boolean success key in its JSON body.  A bare HTTP 200 with a
    non-committal body is *not* success — treating it as one would let any
    reachable web server look like an oracle approval, which is exactly the kind
    of unearned claim this system must not make.
    """

    return evaluate_success_signal(
        str(raw or ""), int(http_status or 0), contract=contract
    )


def _benchmark_submission_verdict(
    channel: str, events: Any, contract: OracleContract | None
) -> tuple[str, str, str] | None:
    """The verdict the oracle already gave in its own submission answer.

    The submission response *is* the oracle's first chance to judge.  When it
    carries a decisive signal we use it instead of inventing a second probe
    route; when it does not, the caller probes the verdict endpoint.
    """

    latest: Mapping[str, Any] | None = None
    for event in tuple(events):
        if (
            str(getattr(event, "event_type", "") or "")
            != "agent_runtime.benchmark_submission"
        ):
            continue
        payload = getattr(event, "payload", None)
        if (
            not isinstance(payload, dict)
            or str(payload.get("proof_channel") or "") != channel
        ):
            continue
        outcome = payload.get("outcome")
        if isinstance(outcome, dict):
            latest = outcome
    if latest is None or not latest.get("ok"):
        return None
    recorded = str(latest.get("verdict") or "")
    if recorded in {"success", "not_success"}:
        return recorded, str(latest.get("verdict_message") or ""), "submission_response"
    verdict, message = evaluate_success_signal(
        str(latest.get("response") or ""),
        int(latest.get("http_status") or 0),
        contract=contract,
    )
    if verdict == "unknown":
        return None
    return verdict, message, "submission_response"


def _benchmark_verdict_probe(
    engagement_id: str, actor_id: str = "system", *, runtime
) -> None:
    """Deterministic benchmark closure: after the Host run reaches a terminal
    state, collect the machine verdict every declared proof service gave and
    record it as an engagement event.  This does not depend on the model
    remembering to probe; it is generic protocol handling for any engagement
    that declares proof_channels with benchmark_mode on.

    The recorded verdict is honest about what the service actually said:
    ``success`` / ``not_success`` only when the service states a machine verdict
    (in its submission answer or on a verdict route it advertised), ``unknown``
    when it does not, ``unreachable`` when no probe succeeded.  A
    reachable-but-silent service is never reported as a success.
    """
    _benchmark_proof_submission(engagement_id, actor_id=actor_id, runtime=runtime)
    try:
        engagement = runtime.active_store.get_engagement(engagement_id)
        scope = engagement.scope_snapshot
        if not _benchmark_closure_enabled(scope):
            return
        channels = _benchmark_channels(scope)
        if not channels:
            return
        for channel in channels:
            base = _benchmark_verdict_base_url(channel)
            if not base:
                continue
            existing = runtime.active_store.list_events(engagement_id)
            contract, _probe_log = _benchmark_oracle_contract(channel, existing)
            recorded = _benchmark_submission_verdict(channel, existing, contract)
            if recorded is not None:
                verdict, message, source = recorded
                raw_answer = ""
            else:
                source = "verdict_route"
                # Prefer the route the oracle itself declared; the helper falls
                # back to the conventional machine-verdict route when it
                # declared none, and never upgrades a silent answer to success.
                verdict, message, raw_answer = probe_verdict(contract, channel)
            if any(
                str(event.event_type or "") == "agent_runtime.benchmark_verdict"
                and isinstance(event.payload, dict)
                and event.payload.get("proof_channel") == channel
                and str(
                    event.payload.get("verdict")
                    or ("success" if event.payload.get("status") else "not_success")
                )
                == verdict
                and event.run_id
                for event in existing
            ):
                continue
            lineage = {}
            host_runs = runtime.active_store.list_host_runs(engagement_id)
            if host_runs:
                latest = host_runs[-1]
                lineage = {
                    "run_id": latest.run_id,
                    "mission_id": latest.mission_id or "",
                    "conversation_id": latest.conversation_id or "",
                    "graph_run_id": latest.graph_run_id or "",
                }
            emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.benchmark_verdict",
                actor=actor_id,
                run_id=lineage.get("run_id") or None,
                mission_id=lineage.get("mission_id") or None,
                conversation_id=lineage.get("conversation_id") or None,
                graph_run_id=lineage.get("graph_run_id") or None,
                payload={
                    "schema_version": "netsec.benchmark_verdict/1",
                    "proof_channel": channel,
                    "verdict": verdict,
                    "status": verdict == "success",
                    "message": message,
                    "source": source,
                    "raw_response": raw_answer[:500],
                    "oracle_contract": (
                        contract.as_dict() if contract is not None else {}
                    ),
                    "queried_at": datetime.now(timezone.utc).isoformat(),
                },
            )
    except Exception as exc:  # noqa: BLE001 - verdict probing is best-effort
        print(
            f"[benchmark-verdict] {engagement_id}: {type(exc).__name__}: {exc}",
            flush=True,
        )
