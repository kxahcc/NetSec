"""Owned coverage evidence service.py projections and services."""

from __future__ import annotations

import logging
import threading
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
    AgentEvent,
)
from netsec_v2_contracts import (
    AgentActionCandidateStatus as _AgentActionCandidateStatus,
)

AgentActionCandidateStatus = _AgentActionCandidateStatus

from .agent_runtime import (
    AgentRuntimeTask,
    build_agent_runtime_snapshot as _build_agent_runtime_snapshot_impl,
    build_runtime_explicit_tasks as _build_runtime_explicit_tasks_impl,
)

build_agent_runtime_snapshot = _build_agent_runtime_snapshot_impl
build_runtime_explicit_tasks = _build_runtime_explicit_tasks_impl
from .coverage_guidance import coverage_gap_guidance


from .host_evidence import (
    collect_evidence_refs,
)
from .report_lifecycle import (
    REPORT_LIFECYCLE_EVENT_TYPES,
    lifecycle_report_payload,
)
from .app_helpers import (
    _accepted_evidence_ids_from_judgements,
    _dedupe_preserve_order,
)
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


def _input_evidence_context_from_refs(
    engagement_id: str,
    input_ids: tuple[str, ...],
    *,
    active_store,
) -> dict[str, Any]:
    if not input_ids:
        return {"input_evidence_refs": [], "input_evidence_records": []}
    assessment = active_store.get_web_assessment(engagement_id)
    all_refs = collect_evidence_refs(
        assessment_refs=assessment.evidence_refs if assessment else (),
        host_events=active_store.list_events(engagement_id),
    )
    by_id = {ref.evidence_id: ref for ref in all_refs}
    events = active_store.list_events(engagement_id)
    tool_metadata: dict[str, dict[str, Any]] = {}
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        holders = [payload]
        metadata = payload.get("metadata")
        if isinstance(metadata, dict):
            holders.append(metadata)
        for holder in holders:
            envelopes = holder.get("tool_result_envelopes")
            if not isinstance(envelopes, list):
                continue
            for envelope in envelopes:
                if not isinstance(envelope, dict):
                    continue
                for evidence_ref in envelope.get("evidence_refs") or ():
                    if not isinstance(evidence_ref, dict):
                        continue
                    evidence_id = str(evidence_ref.get("evidence_id") or "").strip()
                    if evidence_id:
                        tool_metadata[evidence_id] = {
                            "tool_id": str(envelope.get("tool_id") or ""),
                            "tool_status": str(envelope.get("status") or ""),
                            "tool_summary": str(envelope.get("summary") or ""),
                            "evidence_level": str(envelope.get("evidence_level") or ""),
                            "key_facts": list(envelope.get("key_facts") or ())[:8],
                        }
    records = []
    for evidence_id in input_ids:
        ref = by_id.get(evidence_id)
        if ref is None:
            records.append({"evidence_id": evidence_id, "status": "unresolved"})
            continue
        record = ref.model_dump(
            mode="json",
            include={
                "evidence_id",
                "stage",
                "evidence_type",
                "artifact_uri",
                "artifact_hash",
                "observed_at",
                "target_binding",
            },
        )
        record.update(tool_metadata.get(evidence_id, {}))
        records.append(record)
    return {
        "input_evidence_refs": list(input_ids),
        "input_evidence_records": records,
    }


def _merge_host_target_input_evidence_ids(
    existing: tuple[str, ...],
    recorded: tuple[str, ...],
) -> tuple[str, ...]:
    """Keep Host-run evidence first, then fill with the handoff index.

    Stage 1 can already carry dozens of observations.  Appending Host evidence
    behind them and truncating made the run's own exploitation artifacts
    unreachable at replay time, even though the tool loop had just produced
    them.  The prompt still bounds how many refs it shows; this list is the full
    replay index.
    """

    return tuple(
        dict.fromkeys(
            item for item in (*recorded, *existing) if str(item or "").strip()
        )
    )[:_MAX_HOST_TARGET_INPUT_EVIDENCE_IDS]


def _runtime_task_input_evidence_context(
    engagement_id: str,
    task: AgentRuntimeTask,
    *,
    active_store,
) -> dict[str, Any]:
    input_ids = tuple(
        _dedupe_preserve_order(
            str(item).strip()
            for item in task.metadata.get("input_evidence_refs", ())
            if str(item).strip()
        )
    )[:24]
    return _input_evidence_context_from_refs(
        engagement_id,
        input_ids,
        active_store=active_store,
    )


def _coverage_gap_guidance(events: list[Any]) -> dict[str, Any]:
    """Model-facing view of the coverage gaps.

    Delegates to the one shared builder shared with Stage 1 -- both stages need
    "which classes still have no claim, which units nobody judged", and two
    descriptions of that would drift apart.
    """

    return coverage_gap_guidance(events)


def _recorded_channel_terminal_rows(
    terminal_states: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Rows for the ``channel_terminal_states_recorded`` event, class included.

    The projection already knows each channel's class; the event used to drop it
    and keep only id/state/reason/evidence, so every downstream reader -- audit,
    report, console -- saw channels with no declared class (r12, 2026-09-16:
    ``channel_without_class 7/7``) and repair routing had nothing to route on.
    """

    rows = (
        terminal_states.get("channels")
        if isinstance(terminal_states, Mapping)
        else None
    )
    recorded: list[dict[str, Any]] = []
    for row in list(rows or ())[:20]:
        if not isinstance(row, Mapping):
            continue
        recorded.append(
            {
                "channel_id": str(row.get("channel_id") or ""),
                "category": str(row.get("category") or ""),
                "target": str(row.get("target") or "")[:300],
                "terminal_state": str(row.get("terminal_state") or ""),
                "terminal_reason": str(row.get("terminal_reason") or "")[:200],
                "validation_depth": str(row.get("validation_depth") or ""),
                "required_depth": str(row.get("required_depth") or ""),
                "ledger_status": str(row.get("ledger_status") or ""),
                "ledger_record_missing": bool(row.get("ledger_record_missing")),
                "evidence_ref": str(row.get("evidence_ref") or ""),
            }
        )
    return recorded


def _channel_terminal_states_record(
    terminal_states: Mapping[str, Any], *, node_id: str
) -> dict[str, Any]:
    """The durable record of one channel terminal-state reading.

    One builder, so the counters and the capped row list cannot drift apart -- and so the
    record says how many rows it carries and how many it left out.  It used to carry at most
    twenty rows beside a ``channel_count`` of thirty-five with nothing saying so (measured on
    r30, 2026-09-22), and it dropped the two counters the projection computes: how many
    channels nobody adjudicated, and how many carry no class at all.  Those two are the
    difference between "35 channels, all handled" and what actually happened.
    """

    recorded_rows = _recorded_channel_terminal_rows(terminal_states)
    channel_total = int(terminal_states.get("channel_count") or 0)
    return {
        "schema_version": "netsec.host_channel_terminal_states/1",
        "node_id": node_id,
        "channel_count": channel_total,
        "confirmed": int(terminal_states.get("confirmed") or 0),
        "refuted": int(terminal_states.get("refuted") or 0),
        "unresolved": int(terminal_states.get("unresolved") or 0),
        "missing_terminal_state_count": int(
            terminal_states.get("missing_terminal_state_count") or 0
        ),
        "coverage_depth": str(terminal_states.get("coverage_depth") or ""),
        "channels": recorded_rows,
        "channels_recorded": len(recorded_rows),
        "channels_omitted": max(0, channel_total - len(recorded_rows)),
        "channels_registered_unjudged": int(
            terminal_states.get("channels_registered_unjudged") or 0
        ),
        "channels_without_class": int(
            terminal_states.get("channels_without_class") or 0
        ),
    }


def _knowledge_evidence_guidance(events: list[Any]) -> dict[str, Any]:
    """Knowledge the run already retrieved, and what found nothing.

    Review 06 §4.2: retrieval results must reach the contract, and a search that
    returned nothing must be stated instead of being an invisible zero.  The
    guidance is built from recorded facts (the same read model the report uses),
    so the model sees exactly what the deliverables will show.
    """

    try:
        from .knowledge_usage import build_knowledge_usage
    except Exception:  # noqa: BLE001 - guidance must never block a node
        return {}
    usage = build_knowledge_usage(tuple(events))
    if not usage.get("knowledge_tool_call_count"):
        return {}
    return {
        "hit_count": int(usage.get("matched_count") or 0),
        "refs": [str(item) for item in (usage.get("source_ids") or ())][:10],
        "queries": [str(item) for item in (usage.get("queries") or ())][:5],
        "misses": [str(item) for item in (usage.get("misses") or ())][:5],
        "unknown_result_shape": [
            str(item) for item in (usage.get("unknown_result_shape") or ())
        ][:3],
        "reason": str(usage.get("reason") or ""),
    }


def _target_bound_evidence_ids(
    assessment: Any,
    *,
    target_asset_ids: set[str],
    target_tokens: set[str],
    host_run_ids: set[str],
) -> tuple[str, ...]:
    """Evidence ids that are bound to an approved target asset or a Host run.

    Unbound or unrelated-target observations must not be able to qualify a
    whole-target Experience Skill.
    """
    if assessment is None:
        return ()
    ids: list[str] = []

    def _collect(refs: Any) -> None:
        for ref in refs or ():
            evidence_id = str(getattr(ref, "evidence_id", "") or "")
            if not evidence_id:
                continue
            binding = getattr(ref, "target_binding", None)
            asset_id = str(getattr(binding, "asset_id", "") or "")
            run_id = str(getattr(binding, "run_id", "") or "")
            domain = str(getattr(binding, "domain", "") or "")
            url = str(getattr(binding, "url", "") or "")
            ip = str(getattr(binding, "ip", "") or "")
            bound = (
                (bool(asset_id) and asset_id in target_asset_ids)
                or (bool(run_id) and run_id in host_run_ids)
                or any(
                    token in target_tokens
                    for token in (
                        _normalize_target_token(domain),
                        _normalize_target_token(url),
                        _normalize_target_token(ip),
                    )
                    if token
                )
            )
            if not bound:
                continue
            if evidence_id not in ids:
                ids.append(evidence_id)

    _collect(getattr(assessment, "evidence_refs", ()))
    for finding in getattr(assessment, "candidate_findings", ()) or ():
        _collect(getattr(finding, "evidence_refs", ()))
    return tuple(ids)


def _normalize_target_token(value: str) -> str:
    """Reduce an asset value or evidence binding to a comparable host token."""
    normalized = str(value or "").strip().lower()
    if not normalized:
        return ""
    if "://" in normalized:
        normalized = normalized.split("://", 1)[1]
    normalized = normalized.split("?", 1)[0].split("#", 1)[0]
    if "@" in normalized:
        normalized = normalized.rsplit("@", 1)[-1]
    normalized = normalized.split("/", 1)[0]
    if normalized.startswith("[") and "]" in normalized:
        return normalized[1 : normalized.index("]")]
    return normalized.split(":", 1)[0]


def _target_asset_tokens(assets: tuple[Any, ...]) -> set[str]:
    tokens: set[str] = set()
    for asset in assets:
        for candidate in (
            getattr(asset, "value", ""),
            getattr(asset, "normalized_value", ""),
        ):
            token = _normalize_target_token(str(candidate or ""))
            if token:
                tokens.add(token)
    return tokens


def _final_report_ids(
    events: tuple[AgentEvent, ...], engagement_id: str
) -> tuple[str, ...]:
    """Report ids that reached the ``final`` lifecycle state for this Engagement."""
    ids: list[str] = []
    for event in events:
        if event.event_type not in REPORT_LIFECYCLE_EVENT_TYPES:
            continue
        lifecycle = (
            event.payload.get("lifecycle") if isinstance(event.payload, dict) else None
        )
        if not isinstance(lifecycle, dict):
            continue
        if str(lifecycle.get("engagement_id") or "") != engagement_id:
            continue
        if str(lifecycle.get("status") or "") != "final":
            continue
        report_id = str(lifecycle.get("report_id") or "")
        if report_id and report_id not in ids:
            ids.append(report_id)
    return tuple(ids)


def _accepted_evidence_ids(
    events: tuple[AgentEvent, ...],
    engagement_id: str,
) -> set[str]:
    """Evidence ids the Evidence Judge accepted, plus ids cited by final reports.

    A whole-target Experience Skill must be distilled from *accepted* evidence,
    not from raw observations.  Judgements arrive on worker reports; the final
    report is the other authoritative promotion surface.
    """
    judgements: list[dict[str, Any]] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        metadata = (
            payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        )
        raw = metadata.get("evidence_judgements") or payload.get("evidence_judgements")
        if isinstance(raw, list):
            judgements.extend(item for item in raw if isinstance(item, dict))
    accepted = set(_accepted_evidence_ids_from_judgements(tuple(judgements)))
    for report_id in _final_report_ids(events, engagement_id):
        report = lifecycle_report_payload(events, report_id)
        accepted |= _evidence_ids_in_payload(report)
    return accepted


def _evidence_ids_in_payload(node: Any) -> set[str]:
    """Collect evidence ids referenced anywhere inside a report snapshot."""
    ids: set[str] = set()

    def _walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if (
                    key in {"evidence_id", "evidence_ref_id"}
                    and isinstance(item, str)
                    and item.strip()
                ):
                    ids.add(item.strip())
                elif key == "evidence_refs" and isinstance(item, (list, tuple)):
                    for ref in item:
                        if isinstance(ref, str) and ref.strip():
                            ids.add(ref.strip())
                        elif (
                            isinstance(ref, dict)
                            and str(ref.get("evidence_id") or "").strip()
                        ):
                            ids.add(str(ref["evidence_id"]).strip())
                else:
                    _walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                _walk(item)

    _walk(node)
    return ids


def _host_report_recovery_lineage(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    """Host runs that executed the report-recovery node."""
    lineage: list[str] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        node_id = str(
            payload.get("target_phase")
            or payload.get("node_id")
            or payload.get("current_node")
            or ""
        )
        if node_id != "host_report_recovery":
            continue
        run_id = str(event.run_id or payload.get("run_id") or "")
        if run_id and run_id not in lineage:
            lineage.append(run_id)
    return tuple(lineage)
