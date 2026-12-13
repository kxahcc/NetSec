from __future__ import annotations
# ruff: noqa: E402

import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote
from fastapi import Request
from agent.core.config import load_app_config
from netsec_skill_service import SkillStatus
from netsec_knowledge_service import (
    KnowledgeStatus,
    KnowledgeIndexRunRecord,
)
from netsec_v2_contracts import (
    AgentActionCandidate,
    AgentActionCandidateStatus,
    ContractViolation,
    AgentGraphRunRecord,
)
from netsec_web_intel_agent import (
    LocalPassiveCommandRunner,
    LocalWebSurfaceCommandRunner,
)
from .agent_runtime import (
    AgentRuntimeSession,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    _task_is_projection_only,
)
from .conversation_memory import (
    ConversationMemoryQuery,
    ConversationMemorySnapshot,
    build_conversation_memory_snapshot,
)
from .context_planner import _required_tool_ids
from .event_emitter import emit_control_plane_event
from .localization import (
    ResponseLanguage,
    normalize_response_language,
)
from .operator_intake import (
    OperatorIntakePlan,
    OperatorIntakeRequest,
)
from .readiness import ReadinessResponse, build_readiness_summary
from .runtime_status import (
    database_runtime_status,
)
from .zap_bridge import (
    ZapApiClient,
)
from .learning_loop import (
    build_learning_recommendations,
)
from .tool_capabilities import (
    build_agent_tool_catalog,
)
from .app_helpers import (
    _READINESS_CACHE_MAX_AGE_SECONDS,
    _readiness_cache,
    _asset_graph_sync_payload,
    _build_agent_safety_policy,
    _build_flow_state,
    _collect_runtime_dispatch_jobs,
    _collect_worker_pool_runners,
    _compact_event_text,
    _latest_event_of_type,
   _latest_graph_run_status,
    _latest_event_of_types,
    _post_json_urllib,
    _readiness_cache_lock,
    _runtime_secret_fingerprint,
    _stateful_event_signature,
    _write_cve_enrichment_artifact,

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
    AgentContextResponse,
    AgentRuntimeDispatchDecision,
    AgentRuntimeSessionCockpitOperation,
    AgentRuntimeWorkerPoolPolicy,
    AgentRuntimeWorkerPoolStatusResponse,
    AgentToolLoopTurnRecord,
)


# Runtime status, cockpit and readiness services moved from app.py.

_web_surface_bootstrap_lock = threading.Lock()


def _compat_hook(name: str, default):
    app_module = sys.modules.get("netsec_control_plane.app")
    candidate = getattr(app_module, name, None) if app_module is not None else None
    return candidate if callable(candidate) else default


def operator_intake_cache_input(
    request: OperatorIntakeRequest,
    *,
    plan: OperatorIntakePlan | None = None,
    confirmation: bool = False,
) -> dict[str, Any]:
    payload = {
        name: getattr(request, name)
        for name in OperatorIntakeRequest.model_fields
    }
    # ``stream_id`` identifies where live model output is tailed; it is not an
    # input to the plan.  The Web creates it for the planner request and may
    # omit it on confirmation, which made the cache input differ and silently
    # replanned the operator's already-confirmed card.
    payload.pop("stream_id", None)
    payload["message"] = " ".join(str(payload.get("message") or "").split())
    if plan is not None:
        # The Web planner deliberately replaces the editable target chips
        # with the canonical targets it showed to the operator and commits
        # the generated engagement id.  Those are confirmations of the
        # same plan, not new planning inputs.
        canonical_targets = tuple(target.value for target in plan.targets)
        submitted_targets = tuple(payload.get("explicit_targets") or ())
        payload["explicit_targets"] = (
            submitted_targets if confirmation and submitted_targets else canonical_targets
        )
        submitted_engagement_id = str(payload.get("engagement_id") or "")
        payload["engagement_id"] = (
            submitted_engagement_id
            if confirmation
            and submitted_engagement_id
            and submitted_engagement_id != plan.engagement_request.engagement_id
            else plan.engagement_request.engagement_id
        )
    else:
        payload["explicit_targets"] = tuple(payload.get("explicit_targets") or ())
    return payload


def _parse_int_query_value(
    values: list[str] | None,
    *,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    if not values:
        return default
    try:
        value = int(values[0])
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))


def _runtime_worker_pool_recovery_recommendations(
    *,
    snapshot: AgentRuntimeSnapshot,
    stale_runner_count: int,
    policy: AgentRuntimeWorkerPoolPolicy,
) -> tuple[str, ...]:
    recommendations: list[str] = []
    expired_tasks = tuple(task for task in snapshot.tasks if task.lease is not None and task.lease.status == "expired")
    if expired_tasks:
        recommendations.append(
            f"回收 {len(expired_tasks)} 个过期运行租约，并在任务会话里选择重试、继续或分叉。"
        )
    if stale_runner_count:
        recommendations.append(
            f"{stale_runner_count} 个后台执行器心跳已过期；重启守护进程或切换为 Web 手动触发。"
        )
    if policy.enabled and policy.paused:
        recommendations.append("工作池已暂停；确认当前任务后从会话驾驶舱继续。")
    blocked_or_deferred = tuple(
        task
        for task in snapshot.tasks
        if task.status in {"blocked", "deferred", "failed"}
        and not _task_is_projection_only(task)
    )
    if blocked_or_deferred:
        recommendations.append(
            f"{len(blocked_or_deferred)} 个任务需要查看阻塞项、证据与修复动作后恢复。"
        )
    return tuple(recommendations[:4])


def _runtime_session_cockpit_operations(
    engagement_id: str,
    *,
    session: AgentRuntimeSession,
    tasks: tuple[AgentRuntimeTask, ...],
    focus_task: AgentRuntimeTask,
    worker_pool_status: AgentRuntimeWorkerPoolStatusResponse,
    action_candidates: tuple[AgentActionCandidate, ...],
    graph_run: AgentGraphRunRecord | None,
) -> tuple[AgentRuntimeSessionCockpitOperation, ...]:
    session_path = f"/engagements/{engagement_id}/agent-runtime/sessions/{session.session_id}"
    task_path = f"/engagements/{engagement_id}/agent-runtime/tasks/{focus_task.task_id}"
    terminal = focus_task.status in {"completed", "cancelled"}
    actionable = focus_task.status in {"waiting_user", "blocked", "deferred", "failed", "cancelled"}
    session_complete = session.status in {"completed", "failed"}
    has_live_execution = any(
        task.lease is not None
        and task.lease.status == "active"
        and task.status in {"leased", "running"}
        for task in tasks
    )
    is_host_target_session = bool(
        focus_task.metadata.get("host_target_loop")
        and focus_task.host_run_id
    )
    return (
        AgentRuntimeSessionCockpitOperation(
            operation_id="refresh_cockpit",
            label="Refresh cockpit",
            method="GET",
            endpoint=f"{session_path}/cockpit?task_id={focus_task.task_id}",
            tone="neutral",
            reason="Reload the session aggregate without mutating runtime state.",
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="load_agent_envelope",
            label="Load Agent envelope",
            method="GET",
            endpoint=f"{task_path}/execution-envelope?actor_id=web_console",
            task_id=focus_task.task_id,
            tone="primary",
            reason="Inspect the LLM execution package, context sections, tool intents and evidence requirements.",
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="load_tool_loop",
            label="Load tool-loop",
            method="GET",
            endpoint=f"{task_path}/tool-loop?limit=50",
            task_id=focus_task.task_id,
            tone="neutral",
            reason="Review the append-only LLM/tool observation ledger for the focus task.",
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="pause_session",
            label="Pause session",
            endpoint=f"{session_path}:pause",
            enabled=not session_complete and session.status != "paused",
            tone="warn",
            reason="Cooperatively pause open tasks in this long-running Agent session.",
            request_template={
                "actor_id": "operator",
                "reason": "operator_paused_runtime_session",
                "include_child_tasks": True,
                "worker_pool_control": "pause",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="continue_session",
            label="Continue session",
            endpoint=f"{session_path}:continue",
            enabled=(
                not session_complete
                and not has_live_execution
                and (session.status == "paused" or focus_task.status in {"waiting_user", "blocked", "deferred"})
            ),
            tone="primary",
            reason="Return paused or waiting tasks to the runnable queue.",
            request_template={
                "actor_id": "operator",
                "reason": "operator_continued_runtime_session",
                "include_child_tasks": True,
                "worker_pool_control": "resume",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="fork_session",
            label="Fork from focus task",
            endpoint=f"/conversations/{session.conversation_id or session.session_id}:fork",
            enabled=bool(
                is_host_target_session
                or (
                    graph_run is not None
                    and graph_run.backend == "langgraph"
                    and graph_run.checkpoint_durable
                    and graph_run.checkpoint_id
                )
            ),
            tone="neutral",
            task_id=focus_task.task_id,
            reason=(
                "Clone this Host target session from its durable target state "
                "into an independent run and conversation."
                if is_host_target_session
                else "Create an independent Conversation and LangGraph thread from a durable checkpoint."
            ),
            request_template={
                "actor_id": "operator",
                "reason": "operator_forked_runtime_session",
                "include_child_tasks": True,
                "source_task_id": focus_task.task_id,
                "worker_pool_control": "unchanged",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="cancel_focus_task",
            label="Cancel focus task",
            endpoint=f"{task_path}:cancel",
            enabled=not terminal,
            tone="danger",
            task_id=focus_task.task_id,
            reason="Stop this task without mutating sibling tasks in the same session.",
            request_template={
                "actor_id": "operator",
                "reason": "operator_cancelled_focus_task",
                "metadata": {"controlled_from": "session_cockpit"},
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="retry_focus_task",
            label="Retry / resume focus",
            endpoint=f"{task_path}:retry",
            enabled=actionable,
            tone="primary" if actionable else "neutral",
            task_id=focus_task.task_id,
            reason="Create a retry/resume task after reviewing failure attribution and evidence gaps.",
            request_template={
                "actor_id": "operator",
                "branch_mode": "retry" if focus_task.status == "failed" else "resume",
                "status": "ready",
                "reason": "operator_retried_focus_task",
                "metadata": {"controlled_from": "session_cockpit"},
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="resume_worker_pool",
            label="Resume maintenance workers",
            method="PUT",
            endpoint=f"/engagements/{engagement_id}/agent-runtime/worker-pool",
            enabled=worker_pool_status.desired_state != "running",
            tone="primary",
            reason="Enable the advanced maintenance worker policy for explicitly selected runtime tasks.",
            request_template={
                "actor_id": "operator",
                "enabled": True,
                "paused": False,
                "reason": "operator_resumed_worker_pool",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="tick_worker_pool",
            label="Tick maintenance workers",
            endpoint=f"/engagements/{engagement_id}/agent-runtime/worker-pool:tick",
            enabled=worker_pool_status.desired_state in {"running", "paused"},
            tone="primary" if worker_pool_status.desired_state == "running" else "warn",
            reason="Run one bounded worker-pool iteration and refresh the cockpit.",
            request_template={
                "actor_id": "worker_pool",
                "force": worker_pool_status.desired_state == "paused",
                "reason": "operator_ticked_worker_pool",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="review_action_queue",
            label="Review Action Queue",
            method="GET",
            endpoint=f"/engagements/{engagement_id}/agent-actions",
            enabled=bool(action_candidates),
            tone="warn" if action_candidates else "neutral",
            action_id=action_candidates[0].action_id if action_candidates else "",
            reason="Review pending human decisions, retries, failures or evidence-gap recovery actions.",
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="open_report",
            label="Open report",
            method="GET",
            endpoint=f"/engagements/{engagement_id}/report",
            enabled=True,
            tone="neutral",
            reason="Open the unified evidence/report view for the current engagement.",
        ),
    )


def _runtime_session_cockpit_next_action(
    *,
    session: AgentRuntimeSession,
    focus_task: AgentRuntimeTask,
    latest_turn: AgentToolLoopTurnRecord | None,
    worker_pool_status: AgentRuntimeWorkerPoolStatusResponse,
    action_candidates: tuple[AgentActionCandidate, ...],
) -> str:
    """What the cockpit tells the operator to do next, as a code the console phrases.

    This helper used to compose the sentence itself, and one of its branches pasted the model's
    own action text after "Review Action Queue item <id>:".  The console cannot tell a platform
    sentence from the model's words in this field, so it guessed; the platform publishes codes
    now, and the model's words stay where they belong -- on the action item the phrase points at.
    """

    if session.status == "paused":
        return "continue_or_fork_paused_session"
    awaiting = next(
        (action for action in action_candidates if action.status is AgentActionCandidateStatus.AWAITING_USER),
        None,
    )
    if awaiting is not None:
        return f"review_pending_action:{awaiting.action_id}"
    if latest_turn is not None and latest_turn.next_action:
        return latest_turn.next_action
    if focus_task.next_action:
        return focus_task.next_action
    if focus_task.status in {"ready", "planned"}:
        return "tick_pool_after_materialize"
    if focus_task.status == "running":
        return "inspect_leases_and_heartbeat"
    return worker_pool_status.next_action


def _compact_conversation_memory_for_prompt(memory: Any) -> list[dict[str, Any]]:
    if memory is None:
        return []
    retained = getattr(memory, "retained_items", ()) or ()
    rows: list[dict[str, Any]] = []
    for item in retained[:12]:
        rows.append(
            {
                "memory_id": str(getattr(item, "memory_id", "") or ""),
                "channel": str(getattr(item, "channel", "") or ""),
                "priority": str(getattr(item, "priority", "") or ""),
                "summary": _compact_event_text(str(getattr(item, "summary", "") or ""), 500),
                "tags": list(getattr(item, "tags", ()) or ())[:6],
                "refs": list(getattr(item, "refs", ()) or ())[:8],
            }
        )
    return rows


def _runtime_task_context_plan_summary(context: AgentContextResponse) -> dict[str, Any]:
    plan = context.context_plan
    tool_preflight = plan.tool_preflight
    return {
        "schema_version": plan.schema_version,
        "agent_role": plan.agent_role,
        "current_phase": plan.current_phase,
        "objective": plan.objective,
        "query_focus": list(plan.query_focus[:12]),
        "retrieval_lanes": [
            {
                "lane": lane.lane,
                "status": lane.status,
                "selected_refs": list(lane.selected_refs[:6]),
                "next_action": lane.next_action,
            }
            for lane in plan.retrieval_lanes[:6]
        ],
        "tool_preflight": {
            "bootstrap_tool_count": len(tool_preflight.bootstrap_tool_ids),
            "native_callable_tool_count": len(tool_preflight.native_callable_tool_ids),
            "external_mcp_tool_count": len(tool_preflight.external_mcp_tool_ids),
            "bootstrap_tool_ids": list(tool_preflight.bootstrap_tool_ids[:12]),
            "native_callable_tool_ids": list(tool_preflight.native_callable_tool_ids[:24]),
            "external_mcp_tool_ids": list(tool_preflight.external_mcp_tool_ids[:12]),
            "missing_required_tool_ids": list(tool_preflight.missing_required_tool_ids),
            "gated_tool_ids": list(tool_preflight.gated_tool_ids),
        },
        "llm_contract": {
            "model_route": plan.llm_contract.model_route,
            "must_do": list(plan.llm_contract.must_do[:4]),
            "must_not_do": list(plan.llm_contract.must_not_do[:4]),
            "tool_call_policy": plan.llm_contract.tool_call_policy,
        },
        "warnings": list(plan.warnings[:8]),
        "recommended_actions": list(plan.recommended_actions[:8]),
    }


def _runtime_assembly_citation_ref(value: Any) -> str:
    if not isinstance(value, dict):
        return ""
    for key in ("source_id", "url", "title", "chunk_id"):
        raw = value.get(key)
        if raw:
            return _compact_event_text(raw, 180)
    return ""


_REF_SUCCESS_LEVELS: tuple[tuple[str, str], ...] = (
    ("l5_impact", "l5_impact"),
    ("l4_control", "l4_control"),
    ("command_primitive", "command_primitive"),
    ("l3_candidate", "l3_candidate"),
    ("stage1_candidate", "stage1_candidate"),
)


def _skill_distiller_success_level(
    task: AgentRuntimeTask,
) -> Literal["stage1_candidate", "l3_candidate", "command_primitive", "l4_control", "l5_impact"]:
    metadata = task.metadata if isinstance(task.metadata, dict) else {}
    requested = str(metadata.get("success_level") or "").strip()
    if requested in {"stage1_candidate", "l3_candidate", "command_primitive", "l4_control", "l5_impact"}:
        return requested  # type: ignore[return-value]
    # The level comes from the references this task was handed, not from the words in its
    # title or objective.  Matching prose decided the level before: an objective that
    # merely said "session" or "control" -- ordinary English in a description of almost
    # any web test -- filed the distilled skill at the command-primitive level.  A ref
    # carries the level as the prefix the platform wrote on it, so it is read, not guessed.
    refs = [str(item).strip().lower() for item in metadata.get("input_evidence_refs", ()) if str(item).strip()]
    for prefix, level in _REF_SUCCESS_LEVELS:
        if any(ref == prefix or ref.startswith(f"{prefix}:") for ref in refs):
            return level  # type: ignore[return-value]
    return "l3_candidate"


def _host_target_root_runtime_task(snapshot: AgentRuntimeSnapshot, run_id: str) -> AgentRuntimeTask | None:
    target_candidates = [
        task
        for task in snapshot.tasks
        if task.host_run_id == run_id
        and task.worker_kind == "host_pentest"
        and bool(task.metadata.get("host_target_loop"))
        and str(task.metadata.get("source") or "") != "derived_projection"
    ]
    if target_candidates:
        return sorted(
            target_candidates,
            key=lambda task: (-task.priority, task.created_at, task.task_id),
        )[0]
    candidates = [
        task
        for task in snapshot.tasks
        if task.host_run_id == run_id
        and task.worker_kind == "host_pentest"
        and task.metadata.get("source") != "host_stage_langgraph_materializer"
        and str(task.metadata.get("source") or "") != "derived_projection"
    ]
    if not candidates:
        return None
    return sorted(candidates, key=lambda task: (-task.priority, task.created_at, task.task_id))[0]


def _ledger_has_accepted_deep_claim(engagement_id: str, *, runtime: Any) -> bool:
    """True when the judgement ledger holds an accepted claim at Command-Primitive
    depth or deeper.

    Design review 01 §4.2: routing to the high-risk gate follows *accepted
    evidence*, not a model-declared reference, so the coordinator asks the
    ledger instead of trusting ``command_primitive_refs``.
    """

    try:
        from .judgement_ledger import (
            DEPTH_COMMAND,
            DEPTH_ORDER,
            JUDGEMENT_LEDGER_EVENT_TYPE,
            ledger_from_events,
        )
    except Exception:  # noqa: BLE001 - a missing module must not block the gate
        return False
    store = getattr(runtime, "active_store", None) or globals().get("active_store")
    if store is None:
        return False
    # Read the *whole* stream when the store can provide it: a recent-events
    # window silently drops an accepted claim made early in a long run, which
    # would ask the operator for a gate the ledger had already satisfied
    # (self-audit A-6).  The recent-events path stays as a bounded fallback and
    # says so when it truncates.
    events: Any = None
    truncated_window = False
    try:
        events = store.list_events(engagement_id)
    except Exception:  # noqa: BLE001 - fall through to the bounded window
        events = None
    if not events:
        try:
            events = store.list_recent_events(engagement_id, limit=5000)
            truncated_window = len(events) >= 5000
        except Exception:  # noqa: BLE001 - reading the ledger is best effort
            return False
    if truncated_window:
        print(
            f"[gate] ledger event window truncated for {engagement_id}: "
            "only the most recent 5000 events were read",
            flush=True,
        )
    # Progress and worker-report projections can carry a copy of the raw model
    # response. The gate reads only the authoritative turn (or an explicit
    # judgement event), so a projection can never resurrect a downgraded claim.
    authoritative_event_types = {
        JUDGEMENT_LEDGER_EVENT_TYPE,
        "agent_runtime.tool_loop_turn_recorded",
    }
    payloads: tuple[dict[str, Any], ...] = tuple(
        (
            event.model_dump(mode="json")
            if hasattr(event, "model_dump")
            else dict(event)
        )
        for event in events
        if str(
            getattr(event, "event_type", None)
            or (event.get("event_type") if isinstance(event, dict) else "")
            or ""
        )
        in authoritative_event_types
    )
    ledger = ledger_from_events(payloads)
    floor = DEPTH_ORDER.get(DEPTH_COMMAND, 0)
    return any(
        record.accepted_finding and DEPTH_ORDER.get(record.depth, 0) >= floor
        for record in ledger.records.values()
    )


_MAX_HOST_TARGET_INPUT_EVIDENCE_IDS = 256


def _snapshot_config_before_change(*, active_config_snapshot_store) -> None:
    for path in (
        Path.cwd() / "configs" / "runtime.defaults.yaml",
        Path.cwd() / "configs" / "tool-registry.yaml",
        Path.cwd() / "runtime" / "config" / "model-provider.json",
        Path.cwd() / "runtime" / "config" / "mcp-connectors.yaml",
        Path.cwd() / "runtime" / "config" / "system.json",
        Path.cwd() / "runtime" / "config" / "agent-runtime.json",
        Path.cwd() / "runtime" / "config" / "subagent-profiles.json",
    ):
        try:
            active_config_snapshot_store.snapshot(path)
        except FileNotFoundError:
            continue


def _regenerate_learning_recommendations(engagement_id: str, actor_id: str, *, active_channel_journal_store, active_learning_loop_store, active_store) -> tuple[Any, ...]:
    """Rebuild learning recommendations from the current channel journal."""

    entries = active_channel_journal_store.list(engagement_id)
    recommendations = build_learning_recommendations(
        entries,
        engagement_id=engagement_id,
    )
    stored = active_learning_loop_store.replace_recommendations(
        engagement_id,
        recommendations,
    )
    emit_control_plane_event(active_store,
        engagement_id,
        event_type="learning_loop.generated",
        actor=actor_id,
        payload={
            "schema_version": "netsec.learning_loop_event/1",
            "recommendation_count": len(stored),
        },
    )
    return stored


def _zap_client(*, active_settings) -> tuple[ZapApiClient | None, str]:
    app_config = load_app_config(active_settings.runtime_config_path)
    zap = app_config.integrations.zap
    if not zap.enabled:
        return None, "ZAP integration is disabled (integrations.zap.enabled=false)"
    client = ZapApiClient(
        base_url=zap.base_url,
        api_key=zap.api_key or os.environ.get(zap.api_key_env, ""),
        timeout_seconds=zap.request_timeout_seconds,
    )
    return client, ""


def runtime_config_snapshot(*, active_embedding_secret_fingerprint, active_knowledge_document_service, active_knowledge_embedding_provider, active_knowledge_graph_secret_fingerprint, active_knowledge_reranker, active_knowledge_sql_store, active_object_storage_access_key_fingerprint, active_object_storage_secret_key_fingerprint, active_reranker_secret_fingerprint, active_search_index_secret_fingerprint, active_settings, active_store, active_system_config_store, active_system_environment) -> dict[str, Any]:
    saved_document = active_system_config_store.get_document()
    saved_status = active_system_config_store.safe_status(saved_document)
    saved_database_url = active_system_config_store.effective_database_url(saved_document)
    knowledge_schema_status = (
        active_knowledge_sql_store.schema_status()
        if active_knowledge_sql_store is not None
        else {}
    )
    saved_environment = active_system_config_store.effective_environment()
    active_database = database_runtime_status(
        active_settings.database_url,
        engine=getattr(active_store, "engine", None),
        embedding_enabled=active_settings.knowledge_embedding.provider != "disabled",
        pgvector_retrieval_enabled=bool(
            active_knowledge_sql_store
            and knowledge_schema_status.get("retrieval_backend") == "pgvector_ann"
        ),
        pgvector_retrieval_backend=(
            str(knowledge_schema_status.get("retrieval_backend") or "")
            if active_knowledge_sql_store is not None
            else ""
        ),
    )
    active_embedding = active_settings.knowledge_embedding.model_dump(mode="json")
    saved_embedding = saved_document.embedding.to_runtime_config().model_dump(mode="json")
    active_vector_index = active_settings.knowledge_vector_index.model_dump(mode="json")
    saved_vector_index = saved_document.vector_index.model_dump(mode="json")
    active_reranker = active_settings.knowledge_reranker.model_dump(mode="json")
    saved_reranker = saved_document.reranker.model_dump(mode="json")
    active_search_index = active_settings.knowledge_search_index.model_dump(mode="json")
    saved_search_index = saved_document.search_index.model_dump(mode="json")
    active_knowledge_graph = active_settings.knowledge_graph.model_dump(mode="json")
    saved_knowledge_graph = saved_document.knowledge_graph.model_dump(mode="json")
    active_object_storage = active_settings.knowledge_object_storage.model_dump(mode="json")
    saved_object_storage = saved_document.object_storage.model_dump(mode="json")
    database_pending = saved_database_url != active_settings.database_url
    saved_embedding_secret_fingerprint = _runtime_secret_fingerprint(
        saved_environment.get(saved_document.embedding.auth_env or "")
    )
    embedding_pending = (
        saved_embedding != active_embedding
        or saved_embedding_secret_fingerprint != active_embedding_secret_fingerprint
    )
    vector_index_pending = saved_vector_index != active_vector_index
    reranker_pending = (
        saved_reranker != active_reranker
        or _runtime_secret_fingerprint(saved_environment.get(saved_document.reranker.auth_env or ""))
        != active_reranker_secret_fingerprint
    )
    search_index_pending = (
        saved_search_index != active_search_index
        or _runtime_secret_fingerprint(saved_environment.get(saved_document.search_index.password_env))
        != active_search_index_secret_fingerprint
    )
    knowledge_graph_pending = (
        saved_knowledge_graph != active_knowledge_graph
        or _runtime_secret_fingerprint(saved_environment.get(saved_document.knowledge_graph.password_env))
        != active_knowledge_graph_secret_fingerprint
    )
    object_storage_pending = (
        saved_object_storage != active_object_storage
        or _runtime_secret_fingerprint(saved_environment.get(saved_document.object_storage.access_key_env))
        != active_object_storage_access_key_fingerprint
        or _runtime_secret_fingerprint(saved_environment.get(saved_document.object_storage.secret_key_env))
        != active_object_storage_secret_key_fingerprint
    )
    index_runs: tuple[KnowledgeIndexRunRecord, ...] = ()
    index_error = ""
    if active_knowledge_sql_store is not None:
        try:
            index_runs = active_knowledge_sql_store.list_index_runs()
        except Exception as exc:
            index_error = f"{type(exc).__name__}: {exc}"
    latest_index = index_runs[0] if index_runs else None
    active_embedding_enabled = active_settings.knowledge_embedding.provider != "disabled"
    active_index_stale = bool(
        active_embedding_enabled
        and (
            latest_index is None
            or latest_index.embedding_count <= 0
            or latest_index.embedding_provider != active_settings.knowledge_embedding.provider
            or latest_index.embedding_model != active_settings.knowledge_embedding.model
        )
    )
    active_embedding_status = {
        **active_embedding,
        "enabled": active_embedding_enabled,
        "provider_available": active_knowledge_embedding_provider is not None,
        "index_run_count": len(index_runs),
        "latest_index": latest_index.model_dump(mode="json") if latest_index is not None else None,
        "index_error": index_error or None,
        "index_stale": active_index_stale,
    }
    active_vector_index_status = {
        **active_vector_index,
        "schema": (
            knowledge_schema_status
            if active_knowledge_sql_store is not None
            else {"ann_algorithm": "exact", "ann_index_available": False, "retrieval_backend": "disabled"}
        ),
    }
    active_reranker_status = {
        **active_reranker,
        "enabled": active_settings.knowledge_reranker.provider != "disabled",
        "provider_available": active_knowledge_reranker is not None,
        "api_key_configured": bool(
            active_system_environment.get(active_settings.knowledge_reranker.auth_env or "")
        ),
    }
    active_search_index_status = {
        **active_search_index,
        "enabled": active_settings.knowledge_search_index.provider != "disabled",
        "password_configured": bool(
            saved_environment.get(
                active_settings.knowledge_search_index.password_env
            )
        ),
    }
    active_knowledge_graph_status = {
        **active_knowledge_graph,
        "enabled": True,
        "password_configured": bool(
            saved_environment.get(
                active_settings.knowledge_graph.password_env
            )
        ),
        "sql_graph": (
            knowledge_schema_status.get("knowledge_graph")
            if active_knowledge_sql_store is not None
            else {"entity_count": 0, "mention_count": 0, "relation_count": 0}
        ),
    }
    active_object_storage_status = {
        **active_object_storage,
        "enabled": True,
        "initialized": active_knowledge_document_service is not None,
        "access_key_configured": bool(
            active_system_environment.get(active_settings.knowledge_object_storage.access_key_env)
        ),
        "secret_key_configured": bool(
            active_system_environment.get(active_settings.knowledge_object_storage.secret_key_env)
        ),
    }
    return {
        "schema_version": "netsec.runtime_config_status/1",
        "saved": saved_status,
        "active": {
            "database": active_database.model_dump(mode="json"),
            "embedding": active_embedding_status,
            "vector_index": active_vector_index_status,
            "reranker": active_reranker_status,
            "search_index": active_search_index_status,
            "knowledge_graph": active_knowledge_graph_status,
            "object_storage": active_object_storage_status,
            "system_config_path": str(active_system_config_store.config_path),
            "system_secret_path": str(active_system_config_store.secret_path),
        },
        "pending_restart": (
            database_pending
            or embedding_pending
            or vector_index_pending
            or reranker_pending
            or search_index_pending
            or knowledge_graph_pending
            or object_storage_pending
        ),
        "pending_sections": [
            section
            for section, pending in (
                ("database", database_pending),
                ("embedding", embedding_pending),
                ("vector_index", vector_index_pending),
                ("reranker", reranker_pending),
                ("search_index", search_index_pending),
                ("knowledge_graph", knowledge_graph_pending),
                ("object_storage", object_storage_pending),
            )
            if pending
        ],
        "reindex_required": (
            embedding_pending
            or vector_index_pending
            or reranker_pending
            or search_index_pending
            or knowledge_graph_pending
            or active_index_stale
        ),
        "migration_required": (
            (database_pending and saved_document.database.backend == "postgresql")
            or (active_database.mode == "postgresql" and not active_database.pgvector_available)
        ),
    }


def current_engagement_conversation_memory(
    engagement_id: str,
    request: ConversationMemoryQuery | None = None,
 *, active_knowledge_embedding_provider, active_store) -> ConversationMemorySnapshot:
    active_store.get_engagement(engagement_id)
    return build_conversation_memory_snapshot(
        engagement_id=engagement_id,
        events=active_store.list_events(engagement_id),
        query=request or ConversationMemoryQuery(),
        embedding_provider=active_knowledge_embedding_provider,
    )


def current_engagement_readiness(engagement_id: str, *, active_knowledge_catalog_store, active_knowledge_sql_store, active_mcp_connector_store, active_model_config_store, active_settings, active_skill_draft_store, active_skill_registry, active_store) -> ReadinessResponse:
    engagement = active_store.get_engagement(engagement_id)
    assets = active_store.list_assets(engagement_id)
    assessment = active_store.get_web_assessment(engagement_id)
    host_runs = active_store.list_host_runs(engagement_id)
    events = active_store.list_events(engagement_id)
    signature = _stateful_event_signature(events)
    with _readiness_cache_lock:
        cached = _readiness_cache.get(engagement_id)
        if cached is not None and cached[1] == signature and time.monotonic() - cached[0] <= _READINESS_CACHE_MAX_AGE_SECONDS:
            return cached[2]
    model_provider_error = None
    try:
        model_provider = active_model_config_store.get_role_status("host_pentest")
        role_profiles = active_model_config_store.list_role_statuses()
    except ValueError as exc:
        model_provider = None
        role_profiles = ()
        model_provider_error = str(exc)
    flow_state = _compat_hook("_build_flow_state", _build_flow_state)(
        engagement_id,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        model_provider=model_provider,
        events=events,
    )
    knowledge_entries = active_knowledge_catalog_store.list_catalog(
        statuses=tuple(KnowledgeStatus),
        include_expired=True,
    )
    knowledge_schema = (
        active_knowledge_sql_store.schema_status()
        if active_knowledge_sql_store is not None
        else None
    )
    web_tool_safety = _build_agent_safety_policy(
        agent_role="web_asset_intelligence",
        flow_state=flow_state,
        host_run=None,
        scope_snapshot=engagement.scope_snapshot,
    )
    host_tool_safety = _build_agent_safety_policy(
        agent_role="host_pentest",
        flow_state=flow_state,
        host_run=host_runs[-1] if host_runs else None,
        scope_snapshot=engagement.scope_snapshot,
    )
    agent_tool_catalogs = (
        build_agent_tool_catalog(
            agent_role="web_asset_intelligence",
            current_phase=flow_state.current_phase,
            tools_path=active_settings.tools_path,
            mcp_servers_path=active_mcp_connector_store.catalog_path(),
            allowed_tool_groups=web_tool_safety.allowed_tool_groups,
            blocked_tool_groups=web_tool_safety.blocked_tool_groups,
            include_hidden=False,
            include_unregistered=True,
            required_tool_ids=_required_tool_ids("web_asset_intelligence", flow_state.current_phase),
        ),
        build_agent_tool_catalog(
            agent_role="host_pentest",
            current_phase=flow_state.current_phase,
            tools_path=active_settings.tools_path,
            mcp_servers_path=active_mcp_connector_store.catalog_path(),
            allowed_tool_groups=host_tool_safety.allowed_tool_groups,
            blocked_tool_groups=host_tool_safety.blocked_tool_groups,
            include_hidden=False,
            include_unregistered=True,
            required_tool_ids=_required_tool_ids("host_pentest", flow_state.current_phase),
        ),
    )
    result = build_readiness_summary(
        settings=active_settings,
        engagement=engagement,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        events=events,
        flow_state=flow_state,
        model_provider=model_provider,
        model_provider_error=model_provider_error,
        role_profiles=role_profiles,
        passive_tools=LocalPassiveCommandRunner().inspect_tools(),
        web_surface_tools=LocalWebSurfaceCommandRunner().inspect_tools(),
        approved_skill_count=len(active_skill_registry.list_skills(statuses=(SkillStatus.APPROVED,))),
        skill_draft_count=len(active_skill_draft_store.list_draft_records()),
        knowledge_source_count=len(knowledge_entries),
        knowledge_schema_status=knowledge_schema,
        agent_tool_catalogs=agent_tool_catalogs,
    )
    with _readiness_cache_lock:
        _readiness_cache[engagement_id] = (time.monotonic(), signature, result)
        if len(_readiness_cache) > 64:
            for key in list(_readiness_cache)[:32]:
                _readiness_cache.pop(key, None)
    return result


def _tenant_owner_from_request(request: Request, *, active_auth_backend, active_settings) -> tuple[str | None, bool]:
    """Resolve the acting tenant from the request.

    auth_enabled=False (legacy/tests) -> system mode, no filtering.
    auth_enabled=True -> admin sees everything (None filter); regular
    users only see engagements they own (owner_user_id filter).
    """
    if not active_settings.auth_enabled:
        return None, True
    try:
        current = active_auth_backend.resolve_bearer(request.headers.get("authorization"))
    except Exception:
        current = None
    if current is None:
        return None, False
    is_admin = str(getattr(current, "role", "") or "") == "admin"
    if is_admin:
        return None, True
    return str(getattr(current, "user_id", "") or ""), False


def _runtime_task_framework_assembly_summary(context: AgentContextResponse) -> dict[str, Any]:
    assembly = context.framework_context_assembly
    if assembly is None:
        return {
            "schema_version": "netsec.agent_context_assembly_summary/1",
            "available": False,
            "agent_context_fingerprint": context.context_fingerprint,
            "warnings": ["LangChain/LCEL framework context assembly is not available for this runtime context."],
        }
    section_keys = list(assembly.context_sections.keys())
    tool_contract = dict(assembly.tool_contract or {})
    compression = dict(assembly.compression_policy or {})
    citations = tuple(_runtime_assembly_citation_ref(item) for item in assembly.citations)
    retrieval_documents = tuple(dict(item) for item in assembly.retrieval_documents[:8])
    return {
        "schema_version": "netsec.agent_context_assembly_summary/1",
        "available": True,
        "agent_context_fingerprint": context.context_fingerprint,
        "assembly_fingerprint": assembly.context_fingerprint,
        "agent_role": assembly.agent_role,
        "current_phase": assembly.current_phase,
        "objective": _compact_event_text(assembly.objective, 360),
        "system_prompt_preview": _compact_event_text(assembly.system_prompt, 700),
        "task_prompt_preview": _compact_event_text(assembly.task_prompt, 900),
        "context_section_keys": section_keys[:12],
        "tool_contract": {
            "bootstrap_tool_ids": list(tool_contract.get("bootstrap_tool_ids") or ())[:12],
            "native_callable_tool_ids": list(tool_contract.get("native_callable_tool_ids") or ())[:24],
            "external_mcp_tool_ids": list(tool_contract.get("external_mcp_tool_ids") or ())[:12],
            "missing_required_tool_ids": list(tool_contract.get("missing_required_tool_ids") or ())[:12],
            "gated_tool_ids": list(tool_contract.get("gated_tool_ids") or ())[:12],
            "tool_call_policy": _compact_event_text(tool_contract.get("tool_call_policy"), 500),
        },
        "retrieval": {
            "document_count": len(assembly.retrieval_documents),
            "citation_count": len(assembly.citations),
            "citation_refs": [ref for ref in citations if ref][:12],
            "source_ids": [
                str(item.get("source_id") or item.get("metadata", {}).get("source_id") or "")
                for item in retrieval_documents
                if isinstance(item, dict)
            ][:12],
        },
        "compression_policy": {
            "strategy": compression.get("strategy") or "",
            "pinned_budget_hint": compression.get("pinned_budget_hint"),
            "hot_budget_hint": compression.get("hot_budget_hint"),
            "retrieved_budget_hint": compression.get("retrieved_budget_hint"),
            "deferred_policy": _compact_event_text(compression.get("deferred_policy"), 360),
            "cache_keys": list(compression.get("cache_keys") or ())[:12],
        },
        "retrieval_guard": assembly.retrieval_guard.model_dump(mode="json"),
        "warnings": list(assembly.warnings[:12]),
    }


def _resolve_model_owner(request: Request, explicit_owner: str | None = None, *, active_auth_backend, active_settings) -> str | None:
    """Resolve which tenant scope owns a model-provider read/write.

    Admin/system principals operate on the global scope (None) unless they
    explicitly pass a tenant owner (used by embedded workers to resolve
    the task owner's model routing); regular users always resolve to their
    own scope and cannot read or write another tenant's model config.
    """
    owner, is_admin = _tenant_owner_from_request(request, active_auth_backend=active_auth_backend, active_settings=active_settings)
    if explicit_owner and is_admin:
        return str(explicit_owner).strip() or None
    return None if is_admin else owner


def _memory_item_or_raise(engagement_id: str, memory_id: str, *, active_knowledge_embedding_provider, active_store) -> Any:
    snapshot = current_engagement_conversation_memory(
        engagement_id,
        ConversationMemoryQuery(max_items=200, include_deferred=True),
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_store=active_store,
    )
    source = next((item for item in snapshot.items if item.memory_id == memory_id), None)
    if source is None:
        raise ContractViolation(f"unknown conversation memory item {memory_id}")
    return source


def _host_target_obligations_for_target(
    *,
    engagement_id: str,
    target: str,
    active_store: Any,
    limit: int = 40,
) -> tuple[tuple[str, str], ...]:
    """The open obligations whose unit is this Host run's target, as (unit, class) pairs.

    The lane works a target; the ledger counts units x classes across the engagement.  Without
    this list the lane could only work what the handoff happened to carry, and the units the
    ledger opened for it stayed `pending` (measured on the fourth acceptance run, 2026-09-21:
    232 obligations, 155 undecided, and the host node prompt never mentioned a single one).
    Filtering by the run's own target keeps the prompt about this run.
    """

    target_text = str(target or "").strip().rstrip("/")
    if not target_text:
        return ()
    try:
        from .obligation_runtime import obligation_ledger_from_events

        events = tuple(active_store.list_recent_events(engagement_id, limit=5000))
        ledger = obligation_ledger_from_events(events)
    except Exception:  # noqa: BLE001 - an unreadable ledger must not block the lane.
        return ()
    pairs: list[tuple[str, str]] = []
    for record in ledger.open_records():
        unit = str(getattr(record.key, "unit_id", "") or "").strip().rstrip("/")
        if not unit or not (unit == target_text or unit.startswith(target_text)):
            continue
        pairs.append((unit, str(getattr(record.key, "claim_class", "") or "")))
    return tuple(dict.fromkeys(pairs))[:limit]


def _host_target_response_language(
    engagement_id: str,
    *,
    active_store: Any,
    fallback: ResponseLanguage = "en-US",
) -> ResponseLanguage:
    """Resolve the operator language recorded on the engagement itself."""

    events: tuple[Any, ...] = ()
    read_by_types = getattr(active_store, "list_events_by_types", None)
    if callable(read_by_types):
        events = tuple(read_by_types(engagement_id, ("engagement.created",)))
    else:
        list_events = getattr(active_store, "list_events", None)
        if callable(list_events):
            events = tuple(list_events(engagement_id))
    for event in reversed(events):
        event_type = (
            str(event.get("event_type") or "")
            if isinstance(event, dict)
            else str(getattr(event, "event_type", "") or "")
        )
        if event_type != "engagement.created":
            continue
        payload = (
            event.get("payload")
            if isinstance(event, dict)
            else getattr(event, "payload", None)
        )
        if isinstance(payload, dict) and str(payload.get("response_language") or "").strip():
            return normalize_response_language(
                str(payload.get("response_language") or ""),
                default=fallback,
            )
    return fallback


def _runtime_task_context_role(
    engagement_id: str,
    task: AgentRuntimeTask, *, active_model_config_store, active_store
) -> Literal["auto", "supervisor", "web_asset_intelligence", "host_pentest"]:
    if task.agent_role in {"supervisor", "web_asset_intelligence", "host_pentest"}:
        return task.agent_role  # type: ignore[return-value]
    if task.host_run_id:
        return "host_pentest"
    current_phase = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store).current_phase
    if current_phase in {"stage2_handoff", "host_run_start", "host_pentest_running", "host_run_review"}:
        return "host_pentest"
    if task.worker_kind in {"knowledge_retriever", "skill_loader", "evidence_judge"}:
        return "web_asset_intelligence"
    return "auto"


def _runtime_worker_pool_status(
    engagement_id: str,
    *,
    active_model_config_store,
    active_store,
    lightweight: bool = False,
) -> AgentRuntimeWorkerPoolStatusResponse:
    events = active_store.list_events(engagement_id)
    latest_config_event = _latest_event_of_type(events, "agent_runtime.worker_pool_configured")
    latest_tick_event = _latest_event_of_types(
        events,
        ("agent_runtime.worker_pool_tick_completed", "agent_runtime.worker_pool_tick_skipped"),
    )
    policy = AgentRuntimeWorkerPoolPolicy()
    if latest_config_event is not None:
        payload = latest_config_event.payload if isinstance(latest_config_event.payload, dict) else {}
        raw_policy = payload.get("policy")
        if isinstance(raw_policy, dict):
            policy = AgentRuntimeWorkerPoolPolicy.model_validate(raw_policy)
    else:
        # Pre-existing engagements created before pool auto-enable keep
        # running: a production engagement with no explicit policy is
        # enabled by default; demo engagements stay disabled/paused.
        try:
            engagement = active_store.get_engagement(engagement_id)
            if not engagement.demo_mode:
                policy = AgentRuntimeWorkerPoolPolicy(enabled=True, paused=False)
        except Exception:  # noqa: BLE001 - best-effort default resolution.
            pass
    snapshot = current_engagement_agent_runtime(
        engagement_id,
        active_model_config_store=active_model_config_store,
        active_store=active_store,
        lightweight=lightweight,
    )
    runners = _collect_worker_pool_runners(events, stale_after_seconds=120, limit=100)
    latest_job = next(iter(_collect_runtime_dispatch_jobs(events, limit=1)), None)
    active_lease_count = int(snapshot.metrics.get("active_lease_count") or 0)
    expired_lease_count = int(snapshot.metrics.get("expired_lease_count") or 0)
    stale_runner_count = sum(1 for runner in runners if not runner.online)
    # Projection-only rows are supervisor-plan read models: nothing claims them,
    # so counting them as open work made a finished run read as parked with
    # pending tasks and no executor (r9 acceptance run).
    open_tasks = tuple(
        task
        for task in snapshot.tasks
        if task.status in {"ready", "running", "waiting_agent", "waiting_user"}
        and not _task_is_projection_only(task)
    )
    # Blockers belong to work that can still move: a blocker left on a
    # completed/cancelled task is history, not something an operator can act on.
    # r10 kept reporting blocker_count=2 from two finished tasks.
    blocker_count = sum(
        len(task.blockers)
        for task in snapshot.tasks
        if str(getattr(task, "status", "")) not in {"completed", "cancelled", "failed"}
    )
    recovery_recommendations = _runtime_worker_pool_recovery_recommendations(
        snapshot=snapshot,
        stale_runner_count=stale_runner_count,
        policy=policy,
    )
    desired_state: Literal["disabled", "paused", "running"]
    if not policy.enabled:
        desired_state = "disabled"
        next_action = "enable_worker_pool"
    elif policy.paused:
        desired_state = "paused"
        # Name the pending work: "paused" with tasks queued is a different
        # operator situation from "paused and empty", and the old sentence made
        # both read the same.  Measured r13 (2026-09-16): a paused pool holding a
        # deferred closure task looked like an idle project.
        waiting_tasks = len(open_tasks) if open_tasks else 0
        next_action = (
            f"paused_tasks_waiting_for_driver:{waiting_tasks}"
            if waiting_tasks
            else "resume_pool_after_blockers"
        )
    elif expired_lease_count:
        desired_state = "running"
        next_action = "tick_pool_to_reap_leases"
    elif stale_runner_count and not active_lease_count:
        desired_state = "running"
        next_action = "restart_background_runner"
    elif not active_lease_count and not open_tasks:
        # Enabled, unpaused, and yet nothing a worker could take.  Telling the
        # operator to "run the next worker-pool tick" here is what made a
        # finished run read as a stalled one (r9/r10 acceptance runs): the pool
        # is idle, not blocked, and the run is not waiting on an executor.
        desired_state = "running"
        graph_status = _latest_graph_run_status(events)
        if graph_status == "completed":
            # C69: the daemon settles a finished run once per process, so a pool that was
            # re-enabled *after* that settle is never picked up again.  Saying so is the
            # difference between "the console is lying" and "the console is telling you it
            # is your turn".
            next_action = (
                "pool_idle_run_closed"
            )
        else:
            next_action = (
                "pool_idle_nothing_to_claim"
            )
    else:
        desired_state = "running"
        next_action = (
            "tick_pool_or_wait_for_runner"
            if not active_lease_count
            else "wait_for_leases_before_concurrency"
        )
    # "no dispatch job recorded yet" used to be printed for an idle pool, which
    # read as "something is waiting and nobody ran it" (r9: a finished run with
    # no claimable work looked stalled).  Say what is true instead, and give the
    # idle case its own stop hint so a console can tell it apart from a real
    # unclaimed backlog.
    if desired_state == "disabled" and not open_tasks and not active_lease_count:
        decision_summary = "Worker Pool disabled; no open tasks and no leases (run finished)."
        decision_stop_hint = "pool_disabled_no_open_tasks"
    elif not open_tasks and not active_lease_count:
        decision_summary = (
            f"Worker Pool {desired_state} and idle: no claimable task and no lease, "
            "so nothing is waiting on an executor."
        )
        decision_stop_hint = "pool_idle_nothing_to_claim"
    else:
        decision_summary = (
            f"Worker Pool desired_state={desired_state}; "
            f"{len(open_tasks)} open task(s), no dispatch job recorded yet."
        )
        decision_stop_hint = "no_dispatch_job"
    return AgentRuntimeWorkerPoolStatusResponse(
        engagement_id=engagement_id,
        desired_state=desired_state,
        policy=policy,
        latest_config_event=latest_config_event,
        latest_tick_event=latest_tick_event,
        latest_job=latest_job,
        latest_decision=(
            latest_job.decision
            if latest_job is not None
            else AgentRuntimeDispatchDecision(
                severity="idle" if desired_state != "running" else "ok",
                # Say what is actually true: a finished engagement with nothing
                # open is not "a dispatch job that never ran".
                summary=decision_summary,
                next_action=next_action,
                stop_reason_hint=decision_stop_hint,
            )
        ),
        active_lease_count=active_lease_count,
        expired_lease_count=expired_lease_count,
        stale_runner_count=stale_runner_count,
        open_task_count=len(open_tasks),
        blocker_count=blocker_count,
        next_action=next_action,
        recovery_recommendations=recovery_recommendations,
        snapshot=None if lightweight else snapshot,
    )


def _host_target_recorded_evidence_ids(
    *, engagement_id: str, active_store: Any, run_id: str = ""
) -> tuple[str, ...]:
    """The evidence ids this engagement's host work has recorded, newest first.

    A judging node has to be able to cite what the run observed, and the platform has to
    be able to replay the citation.  Both need the same list, and the platform already
    keeps it: the Host proof package (``host_run.evidence_synced``) carries every
    Tool-Runtime-signed observation with its artifact uri and digest.  Materializing the
    judging tasks with no ids at all is what turned recorded acceptances into
    ``record_missing``.
    """

    from .host_evidence import collect_evidence_refs

    try:
        events = tuple(active_store.list_events(engagement_id))
        assessment = active_store.get_web_assessment(engagement_id)
        assessment_refs = tuple(getattr(assessment, "evidence_refs", ()) or ())
    except Exception:  # noqa: BLE001 - a reading that cannot be built must not fail the advance
        return ()
    refs = collect_evidence_refs(assessment_refs=assessment_refs, host_events=events)
    target_asset_id = ""
    if run_id:
        try:
            target_asset_id = str(
                active_store.get_host_run(engagement_id, run_id).handoff.target.asset_id
            )
        except Exception:  # noqa: BLE001 - an unreadable run must not block evidence replay
            target_asset_id = ""
        if target_asset_id:

            def _belongs_to_this_host_run(ref: Any) -> bool:
                bound_run = str(getattr(ref.target_binding, "run_id", "") or "").strip()
                bound_asset = str(getattr(ref.target_binding, "asset_id", "") or "").strip()
                if bound_run:
                    return bound_run == run_id
                return not bound_asset or bound_asset == target_asset_id

            refs = tuple(
                ref
                for ref in refs
                if _belongs_to_this_host_run(ref)
            )
    ids = [str(getattr(ref, "evidence_id", "") or "").strip() for ref in refs]
    # ``collect_evidence_refs`` sorts newest first. Keep enough records for a long
    # Host run that earlier critical evidence (for example its authentication chain)
    # is not displaced by later negative probes; the prompt itself still carries only
    # a compact subset, while the full record list seeds evidence replay.
    return tuple(dict.fromkeys(item for item in ids if item))[
        :_MAX_HOST_TARGET_INPUT_EVIDENCE_IDS
    ]


def _model_stream_tail(key: str, after: int, *, model_stream_lock, model_stream_store) -> dict[str, Any]:
    with model_stream_lock:
        entries = list(model_stream_store.get(key, ()))
    tail_entries = [entry for entry in entries if entry["seq"] > after]
    seq = entries[-1]["seq"] if entries else 0
    turn_index = entries[-1]["turn_index"] if entries else 0
    return {
        "seq": seq,
        "turn_index": turn_index,
        "text": "".join(str(entry.get("text") or "") for entry in tail_entries),
        "done": bool(entries and entries[-1].get("done")),
    }


def cache_operator_intake_plan(request: OperatorIntakeRequest, plan: OperatorIntakePlan, *, operator_intake_plan_cache, operator_intake_plan_cache_lock) -> None:
    now = time.monotonic()
    with operator_intake_plan_cache_lock:
        operator_intake_plan_cache[plan.plan_id] = (
            now,
            plan,
            operator_intake_cache_input(request, plan=plan),
        )
        expired = [
            key
            for key, (created, _plan, _cache_input) in operator_intake_plan_cache.items()
            if now - created > 900
        ]
        for key in expired:
            operator_intake_plan_cache.pop(key, None)
        while len(operator_intake_plan_cache) > 32:
            oldest = min(operator_intake_plan_cache, key=lambda key: operator_intake_plan_cache[key][0])
            operator_intake_plan_cache.pop(oldest, None)


def cached_operator_intake_plan(
    plan_id: str | None,
    request: OperatorIntakeRequest, *, operator_intake_plan_cache, operator_intake_plan_cache_lock
) -> OperatorIntakePlan | None:
    if not plan_id:
        return None
    with operator_intake_plan_cache_lock:
        cached = operator_intake_plan_cache.get(plan_id)
        if cached is None:
            return None
        created, plan, planned_input = cached
        if time.monotonic() - created > 900:
            operator_intake_plan_cache.pop(plan_id, None)
            return None
        submitted_input = operator_intake_cache_input(request, plan=plan, confirmation=True)
        if submitted_input != planned_input:
            operator_intake_plan_cache.pop(plan_id, None)
            return None
        return plan


def _agent_worker_status_snapshot(*, active_model_config_store) -> dict[str, Any]:
    status = {
        "mode": "disabled",
        "status": "retired",
        "online": False,
        # Runtime V3 does not run the legacy daemon. Keep a stable observability
        # shape for older status clients without pretending a worker is active.
        "poll_count": 0,
        "active_run_count": 0,
        "active_lane_count": 0,
        "free_slots": 0,
        "has_ready": False,
        "claimed_task_ids": (),
        "overdue_worker_ids": (),
        "last_error": "",
        "last_poll_at": "",
    }
    parsed_model_secrets = active_model_config_store.secret_environment()
    model_provider_status = active_model_config_store.get_status()
    status.update(
        {
            "model_secret_path": str(active_model_config_store.secret_path),
            "model_secret_source": (
                "runtime_secret_file"
                if parsed_model_secrets
                else (
                    "process_environment"
                    if model_provider_status.secret_configured_by == "process_environment"
                    else "not_configured"
                )
            ),
            "model_secret_configured": bool(parsed_model_secrets)
            or model_provider_status.secret_configured_by == "process_environment",
            "model_secret_configured_by": model_provider_status.secret_configured_by,
        }
    )
    return status


def _deferred_knowledge_reindex_loop(*, active_knowledge_catalog_store, knowledge_reindex_lock, knowledge_reindex_pending) -> None:
    while True:
        knowledge_reindex_pending.wait()
        knowledge_reindex_pending.clear()
        try:
            with knowledge_reindex_lock:
                active_knowledge_catalog_store.reindex()
        except Exception:  # noqa: BLE001 - replica rebuild must never kill the loop.
            pass
        time.sleep(2)


def _try_sync_asset_graph_neo4j(engagement_id: str, *, active_knowledge_graph_replica, active_store, _asset_graph_sync_cooldown) -> None:
    """Best-effort background sync of the asset/attack-surface graph to Neo4j."""

    if active_knowledge_graph_replica is None:
        return
    now = time.monotonic()
    with _web_surface_bootstrap_lock:
        if now - _asset_graph_sync_cooldown.get(engagement_id, 0.0) < 15.0:
            return
        _asset_graph_sync_cooldown[engagement_id] = now

    def _run() -> None:
        try:
            counts = active_knowledge_graph_replica.replace_asset_graph(
                _asset_graph_sync_payload(active_store, engagement_id)
            )
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="asset_graph.neo4j_synced",
                actor="asset_graph_syncer",
                payload={"counts": counts},
            )
        except Exception as exc:  # noqa: BLE001 - best-effort sync.
            try:
                emit_control_plane_event(active_store,
                    engagement_id,
                    event_type="asset_graph.neo4j_sync_failed",
                    actor="asset_graph_syncer",
                    payload={"error": f"{type(exc).__name__}: {exc}"[:1200]},
                )
            except Exception:  # noqa: BLE001 - never raise from a sync.
                return

    threading.Thread(
        target=_run,
        name=f"asset-graph-neo4j-{str(engagement_id)[-8:]}",
        daemon=True,
    ).start()


def _auto_cve_enrich_web_assessment(engagement_id: str, *, active_mcp_connector_store, active_settings, active_store, _cve_enrichment_inflight) -> None:
    """Deterministically map fingerprinted technologies to known CVEs.

    Runs asynchronously after Web probing: versioned/technology fingerprints
    are sent to the approved cve MCP connector (cve_by_product or
    nvd_search), and the result is stored as an auditable artifact + event.
    This is the "fingerprint -> CVE" loop that turns technology lists into
    concrete known-vulnerability candidates without depending on the LLM to
    remember to query external sources.
    """

    if engagement_id in _cve_enrichment_inflight:
        return
    _cve_enrichment_inflight.add(engagement_id)
    try:
        assessment = active_store.get_web_assessment(engagement_id)
        if assessment is None:
            return
        technologies = tuple(
            dict.fromkeys(
                str(tech).strip()
                for tech in assessment.web_surface.technologies
                if str(tech).strip() and not str(tech).strip().lower().startswith("title:")
            )
        )
        queries: list[tuple[str, str]] = []
        for tech in technologies[:8]:
            query = tech.split(":", 1)[0] if ":" in tech else tech
            if not query:
                continue
            queries.append((tech, query[:60]))
        if not queries:
            return
        schemas = active_mcp_connector_store.list_tool_schema_documents("cve")
        tool = next((item for item in schemas if item.tool_name == "cve_by_product"), None)
        if tool is None:
            tool = next((item for item in schemas if item.tool_name == "nvd_search"), None)
        if tool is None:
            return
        host = active_settings.host if active_settings.host in {"127.0.0.1", "localhost"} else "127.0.0.1"
        base_url = f"http://{host}:{active_settings.port}"
        results: list[dict[str, Any]] = []
        for tech, query in queries:
            try:
                response = _post_json_urllib(
                    (
                        f"{base_url}/engagements/{quote(engagement_id, safe='')}/"
                        f"mcp-connectors/cve/tools/{quote(tool.tool_name, safe='')}:call"
                    ),
                    {
                        "agent_role": "web_asset_intelligence",
                        "current_phase": "web_surface_assessment",
                        "arguments": {"keyword": query, "limit": 5},
                        "dry_run": False,
                        "confirmed": True,
                        "risk_mode": "safe_mode",
                        "actor_id": "cve_auto_enricher",
                        "reason": f"auto CVE enrichment for fingerprinted technology {tech}",
                        "timeout_seconds": 60.0,
                        "redact_response": True,
                        "max_response_chars": 8000,
                    },
                    timeout=90.0,
                )
                results.append({"technology": tech, "query": query, "response": response})
            except Exception as exc:  # noqa: BLE001 - enrichment must never break probing.
                results.append({"technology": tech, "query": query, "error": f"{type(exc).__name__}: {str(exc)[:300]}"})
        artifact_uri = _write_cve_enrichment_artifact(engagement_id, results)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="web_surface.cve_enrichment_completed",
            actor="cve_auto_enricher",
            payload={
                "schema_version": "netsec.web_surface_cve_enrichment/1",
                "technology_count": len(queries),
                "result_count": len(results),
                "artifact_uri": artifact_uri,
                "technologies": [item.get("technology") for item in results],
            },
        )
    finally:
        _cve_enrichment_inflight.discard(engagement_id)


def current_mission_projection_with_events(
    engagement_id: str,
    *,
    active_model_config_store,
    active_store,
    conversations_view_cache,
    missions_view_cache,
    engagements_view_cache=None,
    daemon_engagements_view_cache=None,
):
    return _current_mission_projection(
        engagement_id,
        include_events=True,
        active_model_config_store=active_model_config_store,
        active_store=active_store,
        conversations_view_cache=conversations_view_cache,
        missions_view_cache=missions_view_cache,
        engagements_view_cache=engagements_view_cache,
        daemon_engagements_view_cache=daemon_engagements_view_cache,
    )


def locate_conversation(conversation_id: str, *, runtime):
    # Accept parent session ids (e.g. session.eng_*.host_pentest.main) that
    # the runtime reports but the projection stores as per-mission child
    # conversations (session.eng_*.host_pentest.host_asset_...). Resolving
    # the longest matching child keeps frontend action-request lookups from
    # 500ing on legitimate runtime session ids.
    # A runtime parent session (session.<eid>.<role>.main) resolves to the
    # per-mission child conversations the projection stores as
    # session.<eid>.<role>.<host_asset_...>. Strip ".main" and match the
    # longest child so frontend action-request lookups never 500.
    base = conversation_id[:-5] if str(conversation_id).endswith(".main") else conversation_id
    candidate_engagement_ids: list[str] = []
    for engagement in runtime.active_store.list_engagements():
        engagement_id = str(engagement.engagement_id)
        if (
            conversation_id == engagement_id
            or f".{engagement_id}." in conversation_id
            or conversation_id.startswith(f"{engagement_id}.")
            or (
                base
                and (
                    f".{engagement_id}." in base
                    or base.startswith(f"{engagement_id}.")
                )
            )
        ):
            candidate_engagement_ids.append(engagement_id)
    try:
        creation_events = runtime.active_store.list_events_by_types_globally(
            (
                "conversation.created",
                "agent_runtime.session_forked",
                "agent_runtime.host_graph_forked",
            )
        )
    except Exception:  # noqa: BLE001 - fall back to the exact projection scan.
        creation_events = ()
    for event in reversed(creation_events):
        payload_session_id = str(event.payload.get("session_id") or "")
        event_conversation_id = str(
            event.payload.get("conversation_id")
            or event.conversation_id
            or ""
        )
        if not (
            event_conversation_id == conversation_id
            or (base and event_conversation_id.startswith(base + "."))
            or payload_session_id == conversation_id
        ):
            continue
        if event.engagement_id not in candidate_engagement_ids:
            candidate_engagement_ids.append(event.engagement_id)

    for engagement_id in candidate_engagement_ids:
        projection = current_mission_projection(engagement_id, runtime=runtime)
        item = next(
            (
                candidate
                for candidate in projection.conversations
                if candidate.conversation_id == conversation_id
            ),
            None,
        )
        if item is not None:
            return engagement_id, item, projection
        child = next(
            (
                candidate
                for candidate in projection.conversations
                if base
                and candidate.conversation_id.startswith(base + ".")
            ),
            None,
        )
        if child is not None:
            return engagement_id, child, projection

    matches: list[tuple[int, object]] = []
    for engagement in runtime.active_store.list_engagements():
        projection = current_mission_projection(engagement.engagement_id, runtime=runtime)
        for item in projection.conversations:
            cid = str(item.conversation_id or "")
            if cid == conversation_id:
                return engagement.engagement_id, item, projection
            if base and cid.startswith(base + "."):
                matches.append((len(cid), item))
    if matches:
        _, conversation = max(matches, key=lambda pair: pair[0])
        for engagement in runtime.active_store.list_engagements():
            projection = current_mission_projection(engagement.engagement_id, runtime=runtime)
            item = next(
                (i for i in projection.conversations if i.conversation_id == conversation.conversation_id),
                None,
            )
            if item is not None:
                return engagement.engagement_id, item, projection
    raise ValueError(f"unknown conversation {conversation_id}")


def _visible_mission_list(engagement_id: str, *, runtime):
    projection = current_mission_projection(engagement_id, runtime=runtime)
    archived_conversation_ids = {
        conversation.conversation_id
        for conversation in projection.conversations
        if conversation.archived
    }
    return tuple(
        mission
        for mission in projection.missions
        if str(mission.primary_conversation_id or "") not in archived_conversation_ids
    )


__all__ = ['_MAX_HOST_TARGET_INPUT_EVIDENCE_IDS', '_REF_SUCCESS_LEVELS', '_agent_worker_status_snapshot', '_auto_cve_enrich_web_assessment', '_compact_conversation_memory_for_prompt', '_deferred_knowledge_reindex_loop', '_host_target_obligations_for_target', '_host_target_recorded_evidence_ids', '_host_target_response_language', '_host_target_root_runtime_task', '_ledger_has_accepted_deep_claim', '_memory_item_or_raise', '_model_stream_tail', '_parse_int_query_value', '_regenerate_learning_recommendations', '_resolve_model_owner', '_runtime_assembly_citation_ref', '_runtime_session_cockpit_next_action', '_runtime_session_cockpit_operations', '_runtime_task_context_plan_summary', '_runtime_task_context_role', '_runtime_task_framework_assembly_summary', '_runtime_worker_pool_recovery_recommendations', '_runtime_worker_pool_status', '_skill_distiller_success_level', '_snapshot_config_before_change', '_tenant_owner_from_request', '_try_sync_asset_graph_neo4j', '_visible_mission_list', '_web_surface_bootstrap_lock', '_zap_client', 'cache_operator_intake_plan', 'cached_operator_intake_plan', 'current_engagement_conversation_memory', 'current_engagement_readiness', 'current_mission_projection_with_events', 'locate_conversation', 'operator_intake_cache_input', 'runtime_config_snapshot']
