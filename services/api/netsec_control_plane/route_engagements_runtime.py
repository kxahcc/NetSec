from __future__ import annotations

import time
from collections import deque
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4
from fastapi import Query
from netsec_agent_framework import (
    build_runtime_service_call,
    build_runtime_service_result,
    compact_agent_execution_envelope,
    compact_runtime_service_call,
    compact_runtime_service_result,
)
from netsec_v2_contracts import (
    ActionRequest,
    ActionRequestStatus,
    AgentEvent,
    ContractViolation,
)
from .agent_runtime import (
    AgentRuntimeMutationResponse,
    _task_is_projection_only,
    AgentRuntimeLeaseSweepRequest,
    AgentRuntimeLeaseSweepResponse,
    AgentRuntimeSnapshot,
    AgentRuntimeTaskCancelRequest,
    AgentRuntimeTaskClaimRequest,
    AgentRuntimeTaskClaimResponse,
    AgentRuntimeTaskHeartbeatRequest,
    AgentRuntimeTaskLeaseRequest,
    AgentRuntimeTaskReleaseRequest,
    AgentRuntimeTaskRetryRequest,
    AgentRuntimeTaskUpdateRequest,
    AgentRuntimeWorkerReportRequest,
    AgentRuntimeWorkerReportResponse,
    claimable_task_from_snapshot,
    engagement_is_settled,
    live_automatic_retry_for,
    task_from_retry_request,
    task_with_heartbeat,
    task_with_lease,
    task_with_release,
    sweep_expired_task_leases,
)
from .agent_conversations import (
    AgentRuntimeSessionArchiveResponse,
)
from .agent_interrupts import signal_agent_task_interrupt
from .http_exchanges import exchange_from_envelope
from .host_scheduler import assert_host_run_accepts_new_tasks
from .mission_identity import (
    graph_run_id_for,
    runtime_conversation_id,
    stable_product_id,
    stage1_mission_id,
)
from .operator_intake import (
    OperatorIntakeAmendRequest,
)
from .evidence_diff import (
    verify_evidence_judgements_independently,
)
from .evidence_replay import (
    artifact_index_from_records,
    evidence_records_from_envelope,
)
from .engagement_lifecycle import engagement_cancelled
from .event_emitter import emit_control_plane_event
from .payload_generator import (
    auto_learn_payload_candidates,
)
from .worker_pool_service_preflight import WorkerPoolServicePreflightConfig, run_worker_pool_service_preflight
from .app_helpers import (
    _accepted_tool_loop_evidence_refs,
    _bounded_agent_runtime_snapshot_for_web,
    _collect_runtime_dispatch_jobs,
    _collect_worker_pool_runners,
    _claimed_task_with_coverage_guidance,
    _compact_event_text,
    _dedupe_host_stage_evidence_judgements,
    _dedupe_preserve_order,
    _derive_web_access_refs_from_tool_evidence,
    _derive_web_existence_refs_from_tool_evidence,
    _dicts_from_any,
    _evidence_judgement_ref,
    _engagement_claim_lock,
    _host_stage_tool_result_resource_refs,
    _normalize_evidence_judgements,
    _stable_task_id,
    _strings_from_any,
    _sync_host_runs_with_pool_state,
    _worker_pool_runner_record_from_event,
)
from .app_models import (
    AgentModelCallEventRequest,
    AgentModelStreamDeltaRequest,
    AgentModelStreamTailResponse,
    AgentRuntimeDispatchExecution,
    AgentRuntimeDispatchJobListResponse,
    AgentRuntimeDispatchLoopRequest,
    AgentRuntimeDispatchLoopResponse,
    AgentRuntimeDispatchRequest,
    AgentRuntimeSessionCockpitResponse,
    AgentRuntimeSessionControlRequest,
    AgentRuntimeSessionMutationResponse,
    AgentRuntimeTaskExecutionEnvelopeResponse,
    AgentRuntimeTaskExecutionEnvelopeLoadRequest,
    AgentRuntimeWorkerPoolPolicy,
    AgentRuntimeWorkerPoolRunnerHeartbeatRequest,
    AgentRuntimeWorkerPoolRunnerHeartbeatResponse,
    AgentRuntimeWorkerPoolRunnerListResponse,
    AgentRuntimeWorkerPoolStatusResponse,
    AgentRuntimeWorkerPoolTickRequest,
    AgentRuntimeWorkerPoolTickResponse,
    AgentRuntimeWorkerPoolUpdateRequest,
    AgentRuntimeWorkerPoolUpdateResponse,
    AgentToolCallEventRequest,
    AgentToolGateConsumeRequest,
    AgentToolGateConsumeResponse,
    AgentToolGateRequest,
    AgentToolLoopHistoryResponse,
    AgentToolLoopTurnRequest,
    AgentToolLoopTurnResponse,
    WorkerPoolServicePreflightRequest,
    WorkerPoolServicePreflightResponse,
)




def _record_knowledge_tool_retrieval(
    engagement_id: str,
    *,
    active_store: Any,
    task: Any,
    request: Any,
    tool_call_event: Any,
) -> None:
    """Journal a knowledge retrieval performed by the Agent Worker tool loop.

    The Knowledge lane's own event is emitted by the runtime dispatch path; the
    tool loop is a second, independent way the model reads the knowledge base.
    Without this, ``agent_runtime.knowledge_retrieved`` (and therefore the
    report's knowledge count and the runtime metrics) stayed at 0 for a run that
    really did search the knowledge base.  Only completed knowledge calls that
    recorded usage produce the event, and a journaling failure never fails the
    tool call.
    """

    try:
        if str(getattr(request, "status", "") or "").strip().lower() != "completed":
            return
        metadata = getattr(request, "metadata", None)
        metadata = metadata if isinstance(metadata, dict) else {}
        if not str(metadata.get("knowledge_tool_id") or "").strip():
            return
        payload = getattr(tool_call_event, "payload", None)
        payload = payload if isinstance(payload, dict) else {}
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.knowledge_retrieved",
            actor=str(getattr(request, "actor_id", "") or "agent_worker"),
            run_id=getattr(task, "host_run_id", None),
            mission_id=getattr(task, "mission_id", "") or None,
            conversation_id=getattr(task, "conversation_id", "") or None,
            graph_run_id=getattr(task, "graph_run_id", "") or None,
            payload={
                "schema_version": "netsec.agent_runtime_dispatch/1",
                "task_id": str(getattr(task, "task_id", "") or ""),
                "source": "agent_worker_tool_loop",
                "tool_id": str(metadata.get("knowledge_tool_id") or ""),
                "tool_call_id": str(payload.get("tool_call_id") or ""),
                "turn_index": int(payload.get("turn_index") or 0),
                "knowledge_hit_count": int(metadata.get("knowledge_hit_count") or 0),
                "knowledge_source_ids": [
                    str(item)
                    for item in (metadata.get("knowledge_source_ids") or [])
                    if str(item).strip()
                ][:20],
                "agent_role": str(getattr(task, "agent_role", "") or ""),
                "worker_kind": str(getattr(task, "worker_kind", "") or ""),
            },
        )
    except Exception:  # noqa: BLE001 - observability must never fail a tool call.
        return


def _record_claim_miss(
    store: Any,
    engagement_id: str,
    *,
    request: AgentRuntimeTaskClaimRequest,
    snapshot: AgentRuntimeSnapshot,
    skipped_task_ids: tuple[str, ...],
    reason: str,
) -> None:
    """Record a claim that came back empty while work was waiting.

    The endpoint returned ``reason`` and ``skipped_task_ids`` to the caller and
    wrote **nothing** -- so "a ready task existed and nobody claimed it" was
    unanswerable from history (r11: two spawned sub-agents sat ready for 60-80 s
    and were then cancelled by the terminal sweep; whether any worker ever *tried*
    to claim them is not recorded anywhere).

    Silence stays silent: if no ready task exists, there was nothing to claim and
    no event is written.  When there was, the miss is recorded **once per distinct
    (reason, skipped set)** so a polling loop cannot turn the ledger into noise.
    """

    ready_ids = tuple(
        task.task_id
        for task in snapshot.tasks
        if task.status == "ready" and not _task_is_projection_only(task)
    )
    if not ready_ids:
        return
    signature = f"{reason}|{','.join(sorted(skipped_task_ids))}"
    for event in reversed(store.list_events(engagement_id)):
        if event.event_type != "agent_runtime.task_claim_missed":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("signature") or "") == signature:
            return
        break
    emit_control_plane_event(store,
        engagement_id,
        event_type="agent_runtime.task_claim_missed",
        actor=str(request.actor_id or "agent_worker"),
        payload={
            "schema_version": "netsec.agent_runtime_claim_miss/1",
            "worker_id": request.worker_id,
            "reason": reason,
            "signature": signature,
            "ready_task_ids": list(ready_ids[:8]),
            "ready_task_count": len(ready_ids),
            "skipped_task_ids": list(skipped_task_ids[:8]),
            "skipped_task_count": len(skipped_task_ids),
            "claim_criteria": {
                "agent_role": request.agent_role,
                "worker_kind": request.worker_kind,
                "execution_owner": request.execution_owner,
                "host_run_id": request.host_run_id,
            },
        },
    )


def pause_session_core(
    *,
    active_store: Any,
    current_engagement_agent_runtime: Any,
    runtime_session_by_id: Any,
    runtime_session_tasks: Any,
    engagement_id: str,
    session_id: str,
    actor_id: str,
    reason: str,
    metadata: Mapping[str, Any] | None = None,
    include_child_tasks: bool = False,
) -> tuple[AgentEvent, tuple[str, ...]]:
    """Record one session as paused.

    The event *is* the state here, so this is the whole rule.  It is a function rather than
    part of the route because the project-level cancel has to stop every session of a
    project, and a second copy of "which tasks count as affected" is how two readings of the
    same fact start to disagree.
    """

    snapshot = current_engagement_agent_runtime(engagement_id)
    session = runtime_session_by_id(snapshot, session_id)
    tasks = runtime_session_tasks(snapshot, session, include_child_tasks=include_child_tasks)
    affected = tuple(
        task.task_id
        for task in tasks
        if task.status not in {"completed", "cancelled", "failed"}
    )
    event = emit_control_plane_event(active_store,
        engagement_id,
        event_type="agent_runtime.session_paused",
        actor=actor_id,
        run_id=session.host_run_id,
        mission_id=session.mission_id,
        conversation_id=session.conversation_id or session.session_id,
        graph_run_id=session.graph_run_id,
        payload={
            "schema_version": "netsec.agent_runtime_session_control/1",
            "session_id": session.session_id,
            "root_task_id": session.root_task_id,
            "affected_task_ids": list(affected),
            "reason": reason,
            "metadata": dict(metadata or {}),
        },
    )
    return event, affected


def register_engagement_agent_runtime_routes(
    app: Any,
    *,
    _MODEL_STREAM_ENTRY_LIMIT: Any,
    _MODEL_STREAM_KEY_LIMIT: Any,
    _WorkerPoolPreflightInProcessClient: Any,
    _agent_tool_loop_turn_records: Any,
    _agent_worker_status_snapshot: Any,
    _append_host_stage_tool_loop_progress_event: Any,
    _apply_operator_intake_amendment: Any,
    _apply_session_worker_pool_control: Any,
    _bootstrap_passive_discovery: Any,
    _bootstrap_web_surface_probe: Any,
    _build_runtime_task_agent_context: Any,
    _cached_runtime_task_agent_execution_envelope: Any,
    _compact_host_stage_progress_metadata: Any,
    _compact_mapping_for_event: Any,
    _compact_tool_loop_message: Any,
    _dispatch_governance: Any,
    _dispatch_host_handoff_worker: Any,
    _dispatch_single_runtime_task: Any,
    _engagement_uncached_remaining: Any,
    _host_stage_tool_loop_worker_report_projection: Any,
    _maybe_run_auto_retention: Any,
    _model_stream_tail: Any,
    _process_skill_intelligence_report: Any,
    _process_web_agent_report: Any,
    _push_runtime_entity_graph_candidates: Any,
    _release_gate_blocked_tasks: Any,
    _runtime_entities_from_report_metadata: Any,
    _runtime_reap_expired_leases_if_enabled: Any,
    _runtime_session_by_id: Any,
    _runtime_session_cockpit_response: Any,
    _runtime_session_fork_source_task: Any,
    _runtime_session_tasks: Any,
    _runtime_task_agent_execution_envelope: Any,
    _runtime_task_by_id: Any,
    _runtime_task_light_by_id: Any,
    _runtime_worker_pool_status: Any,
    _sync_subagent_graph_status_from_task: Any,
    _validate_worker_lease: Any,
    _validate_worker_report_lease: Any,
    active_canary_store: Any,
    active_capability_telemetry_store: Any,
    active_channel_journal_store: Any,
    active_settings: Any,
    active_skill_learning_store: Any,
    active_store: Any,
    current_engagement_agent_runtime: Any,
    current_mission_projection: Any,
    dispatch_engagement_agent_runtime_loop: Any,
    dispatch_engagement_agent_runtime_tasks: Any,
    http_exchange_store: Any,
    model_stream_lock: Any,
    model_stream_store: Any,
    report_engagement_agent_runtime_worker_result: Any,
    tick_engagement_agent_runtime_scheduler: Any,
    tool_gate_consume_lock: Any,
) -> None:
    def _require_engagement_not_cancelled(engagement_id: str) -> None:
        if engagement_cancelled(active_store.list_events(engagement_id)):
            raise ContractViolation(
                "engagement_cancelled: this project is cancelled; restore it before "
                "creating or claiming work"
            )

    def _require_worker_task_writable(task: Any) -> None:
        """Reject worker writes after the task or its Host run was cancelled."""

        if task.status in {"completed", "failed", "cancelled"}:
            raise ContractViolation(
                f"task_{task.status}: worker writes are closed for this runtime task"
            )
        if not task.host_run_id:
            return
        try:
            host_run = active_store.get_host_run(task.engagement_id, task.host_run_id)
        except Exception:  # noqa: BLE001 - an absent Host run keeps task semantics.
            return
        raw_status = getattr(host_run, "status", "")
        status = str(getattr(raw_status, "value", raw_status) or "")
        if status == "cancelled":
            raise ContractViolation(
                "host_run_cancelled: worker writes are closed for this Host run"
            )

    @app.get("/engagements/{engagement_id}/agent-runtime", response_model=AgentRuntimeSnapshot)
    def get_engagement_agent_runtime(
        engagement_id: str,
        lightweight: bool = Query(default=False),
    ) -> AgentRuntimeSnapshot:
        snapshot = current_engagement_agent_runtime(engagement_id, lightweight=lightweight)
        # ``lightweight`` selects how the snapshot is *built* (cheaply, without the
        # expensive per-task derivation); it never selected what is *sent*.  The
        # old ternary sent the raw snapshot for ``lightweight=1`` -- the flag the
        # console passes -- so the interactive board received the largest payload
        # the API can produce, including the Agent Worker's resume buffers.
        return _bounded_agent_runtime_snapshot_for_web(snapshot)
    @app.get(
        "/engagements/{engagement_id}/agent-runtime/sessions/{session_id}/cockpit",
        response_model=AgentRuntimeSessionCockpitResponse,
    )
    def get_engagement_agent_runtime_session_cockpit(
        engagement_id: str,
        session_id: str,
        task_id: str | None = Query(default=None, max_length=180),
        include_snapshot: bool = Query(default=False),
    ) -> AgentRuntimeSessionCockpitResponse:
        snapshot = current_engagement_agent_runtime(engagement_id)
        session = _runtime_session_by_id(snapshot, session_id)
        return _runtime_session_cockpit_response(
            engagement_id,
            snapshot=snapshot,
            session=session,
            requested_task_id=task_id or "",
            include_snapshot=include_snapshot,
        )
    @app.delete(
        "/engagements/{engagement_id}/agent-runtime/sessions/{session_id}",
        response_model=AgentRuntimeSessionArchiveResponse,
    )
    def archive_engagement_agent_runtime_session(
        engagement_id: str,
        session_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        reason: str = Query(default="archive conversation from Web UI", max_length=800),
    ) -> AgentRuntimeSessionArchiveResponse:
        snapshot = current_engagement_agent_runtime(engagement_id)
        session = _runtime_session_by_id(snapshot, session_id)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.session_archived",
            actor=actor_id,
            run_id=session.host_run_id,
            mission_id=session.mission_id,
            conversation_id=session.conversation_id or session.session_id,
            graph_run_id=session.graph_run_id,
            payload={
                "schema_version": "netsec.agent_runtime_session_archive/1",
                "session_id": session.session_id,
                "root_task_id": session.root_task_id,
                "reason": reason,
            },
        )
        updated_snapshot = current_engagement_agent_runtime(engagement_id)
        return AgentRuntimeSessionArchiveResponse(
            engagement_id=engagement_id,
            session_id=session.session_id,
            archived=True,
            event=event,
            snapshot=updated_snapshot,
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/sessions/{session_id}:pause",
        response_model=AgentRuntimeSessionMutationResponse,
    )
    def pause_engagement_agent_runtime_session(
        engagement_id: str,
        session_id: str,
        request: AgentRuntimeSessionControlRequest,
    ) -> AgentRuntimeSessionMutationResponse:
        event, affected = pause_session_core(
            active_store=active_store,
            current_engagement_agent_runtime=current_engagement_agent_runtime,
            runtime_session_by_id=_runtime_session_by_id,
            runtime_session_tasks=_runtime_session_tasks,
            engagement_id=engagement_id,
            session_id=session_id,
            actor_id=request.actor_id,
            reason=request.reason,
            metadata=request.metadata,
            include_child_tasks=request.include_child_tasks,
        )
        events: list[AgentEvent] = [event]
        worker_pool_status = _apply_session_worker_pool_control(
            engagement_id,
            control=request.worker_pool_control,
            actor_id=request.actor_id,
            reason=request.reason or f"operator paused session {session_id}",
            events=events,
        )
        updated_snapshot = current_engagement_agent_runtime(engagement_id)
        return AgentRuntimeSessionMutationResponse(
            engagement_id=engagement_id,
            session=_runtime_session_by_id(updated_snapshot, session_id),
            affected_task_ids=tuple(affected),
            events=tuple(events),
            worker_pool_status=worker_pool_status,
            snapshot=updated_snapshot,
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/sessions/{session_id}:continue",
        response_model=AgentRuntimeSessionMutationResponse,
    )
    def continue_engagement_agent_runtime_session(
        engagement_id: str,
        session_id: str,
        request: AgentRuntimeSessionControlRequest,
    ) -> AgentRuntimeSessionMutationResponse:
        # A cancelled project is not resumable: that is what "cancelled" means, and without
        # this check the word is decoration -- any conversation could be continued straight
        # back into work.  Restoring the project is the only way back in.
        if engagement_cancelled(active_store.list_events(engagement_id)):
            raise ContractViolation(
                "engagement_cancelled: this project is cancelled; restore it before "
                "continuing any of its conversations"
            )
        snapshot = current_engagement_agent_runtime(engagement_id)
        session = _runtime_session_by_id(snapshot, session_id)
        tasks = _runtime_session_tasks(snapshot, session, include_child_tasks=request.include_child_tasks)
        events: list[AgentEvent] = []
        affected = [
            task.task_id
            for task in tasks
            if task.status not in {"completed", "cancelled", "failed"}
        ]
        operator_message = request.operator_message.strip()
        operator_message_event_id = ""
        if operator_message:
            events.append(
                emit_control_plane_event(active_store,
                    engagement_id,
                    event_type="operator.message",
                    actor=request.actor_id,
                    run_id=session.host_run_id,
                    mission_id=session.mission_id,
                    conversation_id=session.conversation_id or session.session_id,
                    graph_run_id=session.graph_run_id,
                    payload={
                        "schema_version": "netsec.operator_message/1",
                        "session_id": session.session_id,
                        "root_task_id": session.root_task_id,
                        "message": operator_message,
                    },
                )
            )
            operator_message_event_id = events[-1].event_id
            try:
                _amendment_response, amendment_event = _apply_operator_intake_amendment(
                    OperatorIntakeAmendRequest(
                        engagement_id=engagement_id,
                        message=operator_message,
                        actor_id=request.actor_id,
                    )
                )
                events.append(amendment_event)
            except Exception as exc:  # noqa: BLE001 - amendment is advisory; never block session continue.
                events.append(
                    emit_control_plane_event(active_store,
                        engagement_id,
                        event_type="operator_intake.amend_failed",
                        actor=request.actor_id,
                        run_id=session.host_run_id,
                        mission_id=session.mission_id,
                        conversation_id=session.conversation_id or session.session_id,
                        graph_run_id=session.graph_run_id,
                        payload={
                            "message": operator_message[:400],
                            "error_type": type(exc).__name__,
                            "error": str(exc)[:800],
                        },
                    )
                )
        # Continuing a cooperatively paused or recoverable failed task must
        # make work runnable again even when the operator does not add text.
        # When text is present, the operator.message event above is pinned by
        # Conversation Memory and becomes part of the retry Worker context.
        retry_source = next(
            (
                task
                for task in sorted(tasks, key=lambda item: item.updated_at, reverse=True)
                if task.status in {"failed", "deferred", "blocked"}
            ),
            None,
        )
        active_retry_exists = (
            retry_source is not None
            and any(
                task.source_task_id == retry_source.task_id
                and task.status not in {"completed", "cancelled", "failed"}
                for task in tasks
            )
        )
        if retry_source is not None and not active_retry_exists:
            retry_reason = (
                f"Operator steering message: {_compact_event_text(operator_message, 500)}"
                if operator_message
                else request.reason or "Operator continued the paused runtime session."
            )
            retry_task = task_from_retry_request(
                retry_source,
                AgentRuntimeTaskRetryRequest(
                    branch_mode="retry",
                    status="ready",
                    reason=retry_reason,
                    actor_id=request.actor_id,
                    metadata={
                        "source": "conversation_continue",
                        "operator_message_event_id": operator_message_event_id,
                        "automatic_conversation_retry": True,
                    },
                ),
                engagement_id=engagement_id,
            )
            events.append(
                emit_control_plane_event(active_store,
                    engagement_id,
                    event_type="agent_runtime.task_created",
                    actor=request.actor_id,
                    run_id=retry_task.host_run_id,
                    mission_id=retry_task.mission_id,
                    conversation_id=retry_task.conversation_id,
                    graph_run_id=retry_task.graph_run_id,
                    payload={"task": retry_task.model_dump(mode="json")},
                )
            )
            affected.append(retry_task.task_id)
        events.append(
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.session_continued",
                actor=request.actor_id,
                run_id=session.host_run_id,
                mission_id=session.mission_id,
                conversation_id=session.conversation_id or session.session_id,
                graph_run_id=session.graph_run_id,
                payload={
                    "schema_version": "netsec.agent_runtime_session_control/1",
                    "session_id": session.session_id,
                    "root_task_id": session.root_task_id,
                    "affected_task_ids": affected,
                    "reason": request.reason,
                    "operator_message": operator_message,
                    "metadata": request.metadata,
                },
            )
        )
        worker_pool_status = _apply_session_worker_pool_control(
            engagement_id,
            control=request.worker_pool_control,
            actor_id=request.actor_id,
            reason=request.reason or f"operator continued session {session.session_id}",
            events=events,
        )
        updated_snapshot = current_engagement_agent_runtime(engagement_id)
        return AgentRuntimeSessionMutationResponse(
            engagement_id=engagement_id,
            session=_runtime_session_by_id(updated_snapshot, session.session_id),
            affected_task_ids=tuple(affected),
            events=tuple(events),
            worker_pool_status=worker_pool_status,
            snapshot=updated_snapshot,
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        response_model=AgentRuntimeTaskClaimResponse,
    )
    def claim_next_engagement_agent_runtime_task(
        engagement_id: str,
        request: AgentRuntimeTaskClaimRequest,
    ) -> AgentRuntimeTaskClaimResponse:
        _require_engagement_not_cancelled(engagement_id)
        with _engagement_claim_lock(engagement_id):
            # The lease boundary must not trust a snapshot cached before a
            # worker-pool pause/resume event.  A stale ``session=paused`` here
            # leaves a ready run-agent unclaimed forever.
            snapshot = current_engagement_agent_runtime(engagement_id, force_refresh=True)
            terminal_host_run_ids = frozenset(
                record.run_id
                for record in active_store.list_host_runs(engagement_id)
                if record.status.value in {"succeeded", "failed", "cancelled"}
            )
            task, skipped_task_ids, reason = claimable_task_from_snapshot(
                snapshot,
                request,
                terminal_host_run_ids=terminal_host_run_ids,
            )
            if task is None:
                _record_claim_miss(
                    active_store,
                    engagement_id,
                    request=request,
                    snapshot=snapshot,
                    skipped_task_ids=skipped_task_ids,
                    reason=reason,
                )
                return AgentRuntimeTaskClaimResponse(
                    engagement_id=engagement_id,
                    claimed=False,
                    skipped_task_ids=skipped_task_ids,
                    reason=reason,
                    snapshot=snapshot,
                )
            leased_task = task_with_lease(
                task,
                AgentRuntimeTaskLeaseRequest(
                    worker_id=request.worker_id or task.worker_kind,
                    holder_id=request.holder_id,
                    ttl_seconds=request.ttl_seconds,
                    actor_id=request.actor_id,
                    note=request.note,
                ),
            )
            # The model's next move depends on what the run still owes: which input units
            # nobody has judged and which classes have no claim.  That guidance is computed
            # at claim time, not at task creation -- the units appear *after* the task exists
            # (measured on the first full acceptance run: the task carried an empty ask and
            # the model judged none of the 46 units).
            leased_task = _claimed_task_with_coverage_guidance(
                active_store, engagement_id, leased_task
            )
            event = emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.task_leased",
                actor=request.actor_id,
                run_id=leased_task.host_run_id,
                payload={
                    "task_id": task.task_id,
                    "lease": leased_task.lease.model_dump(mode="json") if leased_task.lease else None,
                    "worker_id": request.worker_id or task.worker_kind,
                    "holder_id": request.holder_id,
                    "note": request.note,
                    "claim_next": True,
                    "claim_criteria": {
                        "agent_role": request.agent_role,
                        "worker_kind": request.worker_kind,
                        "execution_owner": request.execution_owner,
                        "target_asset_ids": list(request.target_asset_ids),
                        "host_run_id": request.host_run_id,
                        "include_planned": request.include_planned,
                        "include_waiting_user": request.include_waiting_user,
                    },
                },
            )
        return AgentRuntimeTaskClaimResponse(
            engagement_id=engagement_id,
            claimed=True,
            task=leased_task,
            event=event,
            skipped_task_ids=skipped_task_ids,
            reason=reason,
            snapshot=current_engagement_agent_runtime(engagement_id),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:update",
        response_model=AgentRuntimeMutationResponse,
    )
    def update_engagement_agent_runtime_task(
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskUpdateRequest,
    ) -> AgentRuntimeMutationResponse:
        snapshot = current_engagement_agent_runtime(engagement_id)
        task = next((item for item in snapshot.tasks if item.task_id == task_id), None)
        if task is None:
            raise ContractViolation(f"unknown agent runtime task {task_id}")
        if (
            task.status in {"completed", "failed", "cancelled"}
            and request.status is not None
            and request.status != task.status
        ):
            raise ContractViolation(
                f"task {task_id} is already terminal: {task.status}"
            )
        updated_task = task.model_copy(
            update={
                "status": request.status or task.status,
                "next_action": request.next_action or task.next_action,
                "blockers": () if request.clear_blockers else tuple(request.blockers or task.blockers),
                "evidence_refs": tuple(request.evidence_refs or task.evidence_refs),
                "context_fingerprint": request.context_fingerprint or task.context_fingerprint,
                "updated_at": datetime.now(timezone.utc),
                "metadata": {**task.metadata, **request.metadata, "summary": request.summary},
            }
        )
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=request.actor_id,
            payload={
                "task_id": task_id,
                "update": {
                    "status": updated_task.status,
                    "next_action": updated_task.next_action,
                    "blockers": list(updated_task.blockers),
                    "evidence_refs": list(updated_task.evidence_refs),
                    "context_fingerprint": updated_task.context_fingerprint,
                    "summary": request.summary,
                    "metadata": request.metadata,
                },
            },
        )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement_id,
            task=updated_task,
            event=event,
            snapshot=current_engagement_agent_runtime(engagement_id),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:lease",
        response_model=AgentRuntimeMutationResponse,
    )
    def lease_engagement_agent_runtime_task(
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskLeaseRequest,
    ) -> AgentRuntimeMutationResponse:
        snapshot = current_engagement_agent_runtime(engagement_id)
        task = next((item for item in snapshot.tasks if item.task_id == task_id), None)
        if task is None:
            raise ContractViolation(f"unknown agent runtime task {task_id}")
        if task.status in {"completed", "failed", "cancelled"}:
            raise ContractViolation("completed, failed, or cancelled tasks cannot be leased")
        current_lease = task.lease
        if current_lease is not None and current_lease.status == "active" and current_lease.expires_at > datetime.now(timezone.utc):
            raise ContractViolation(f"task {task_id} already has an active lease")
        leased_task = task_with_lease(task, request)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_leased",
            actor=request.actor_id,
            payload={
                "task_id": task_id,
                "lease": leased_task.lease.model_dump(mode="json") if leased_task.lease else None,
                "worker_id": request.worker_id or task.worker_kind,
                "holder_id": request.holder_id,
                "note": request.note,
            },
        )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement_id,
            task=leased_task,
            event=event,
            snapshot=current_engagement_agent_runtime(engagement_id),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:heartbeat",
        response_model=AgentRuntimeMutationResponse,
    )
    def heartbeat_engagement_agent_runtime_task(
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskHeartbeatRequest,
    ) -> AgentRuntimeMutationResponse:
        snapshot = current_engagement_agent_runtime(engagement_id)
        task = next((item for item in snapshot.tasks if item.task_id == task_id), None)
        if task is None:
            raise ContractViolation(f"unknown agent runtime task {task_id}")
        _require_worker_task_writable(task)
        if task.lease is None:
            raise ContractViolation(f"task {task_id} has no active lease to heartbeat")
        if request.lease_id and request.lease_id != task.lease.lease_id:
            raise ContractViolation(f"task {task_id} lease id does not match")
        if task.lease.status != "active":
            raise ContractViolation(f"task {task_id} lease is not active")
        if task.lease.expires_at <= datetime.now(timezone.utc):
            raise ContractViolation(f"task {task_id} lease already expired")
        updated_task = task_with_heartbeat(task, request)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_heartbeat",
            actor=request.actor_id,
            payload={
                "task_id": task_id,
                "lease": updated_task.lease.model_dump(mode="json") if updated_task.lease else None,
                "message": request.message,
            },
        )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement_id,
            task=updated_task,
            event=event,
            snapshot=current_engagement_agent_runtime(engagement_id),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:release",
        response_model=AgentRuntimeMutationResponse,
    )
    def release_engagement_agent_runtime_task(
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskReleaseRequest,
    ) -> AgentRuntimeMutationResponse:
        snapshot = current_engagement_agent_runtime(engagement_id)
        task = next((item for item in snapshot.tasks if item.task_id == task_id), None)
        if task is None:
            raise ContractViolation(f"unknown agent runtime task {task_id}")
        if task.lease is not None and request.lease_id and request.lease_id != task.lease.lease_id:
            raise ContractViolation(f"task {task_id} lease id does not match")
        released_task = task_with_release(task, request)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_released",
            actor=request.actor_id,
            payload={
                "task_id": task_id,
                "status": released_task.status,
                "lease": released_task.lease.model_dump(mode="json") if released_task.lease else None,
                "reason": request.reason,
                "metadata": request.metadata,
            },
        )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement_id,
            task=released_task,
            event=event,
            snapshot=current_engagement_agent_runtime(engagement_id),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:cancel",
        response_model=AgentRuntimeMutationResponse,
    )
    def cancel_engagement_agent_runtime_task(
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskCancelRequest,
    ) -> AgentRuntimeMutationResponse:
        snapshot = current_engagement_agent_runtime(engagement_id)
        task = next((item for item in snapshot.tasks if item.task_id == task_id), None)
        if task is None:
            raise ContractViolation(f"unknown agent runtime task {task_id}")
        if task.status in {"completed", "cancelled"}:
            raise ContractViolation(f"task {task_id} is already terminal: {task.status}")
        signal_agent_task_interrupt(
            engagement_id,
            task_id,
            reason=request.reason or "operator cancelled runtime task",
        )
        cancelled_task = task_with_release(
            task,
            AgentRuntimeTaskReleaseRequest(
                lease_id=task.lease.lease_id if task.lease else "",
                status="cancelled",
                actor_id=request.actor_id,
                reason=request.reason,
                metadata={
                    **request.metadata,
                    "cancelled_by_operator": True,
                    "cancel_requested_at": datetime.now(timezone.utc).isoformat(),
                },
            ),
        )
        update_event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=request.actor_id,
            run_id=cancelled_task.host_run_id,
            mission_id=cancelled_task.mission_id,
            conversation_id=cancelled_task.conversation_id,
            graph_run_id=cancelled_task.graph_run_id,
            payload={
                "task_id": task_id,
                "update": {
                    "status": "cancelled",
                    "next_action": "task_cancelled",
                    "blockers": ["task_cancelled"],
                    "metadata": {
                        **request.metadata,
                        "cancelled_by_operator": True,
                        "cancellation_reason": request.reason,
                    },
                },
            },
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_released",
            actor=request.actor_id,
            run_id=cancelled_task.host_run_id,
            payload={
                "task_id": task_id,
                "status": cancelled_task.status,
                "lease": cancelled_task.lease.model_dump(mode="json") if cancelled_task.lease else None,
                "reason": request.reason,
                "metadata": {
                    **request.metadata,
                    "cancelled_by_operator": True,
                },
            },
        )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement_id,
            task=cancelled_task,
            event=update_event,
            snapshot=current_engagement_agent_runtime(engagement_id),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:retry",
        response_model=AgentRuntimeMutationResponse,
    )
    def retry_engagement_agent_runtime_task(
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskRetryRequest,
    ) -> AgentRuntimeMutationResponse:
        _require_engagement_not_cancelled(engagement_id)
        snapshot = current_engagement_agent_runtime(engagement_id)
        source = next((item for item in snapshot.tasks if item.task_id == task_id), None)
        if source is None:
            raise ContractViolation(f"unknown agent runtime task {task_id}")
        # F66 (I-B): a retry is a new task, so it may not be minted for a Host
        # run that is already terminal.  This is the path the watchdog used to
        # breed ``retry.report_writer.*`` generations on r21.
        source_run_id = str(getattr(source, "host_run_id", "") or "")
        if source_run_id:
            assert_host_run_accepts_new_tasks(active_store, engagement_id, source_run_id)
        elif engagement_is_settled(active_store.list_events(engagement_id)):
            # F66 (I-B, engagement scope): a settled engagement has no driver,
            # so retrying unbound work would only mint another orphan.
            raise ContractViolation(
                f"engagement {engagement_id} is settled: enable the worker pool "
                "(or continue a session) before retrying work"
            )
        # an *automatic* retry must be idempotent per source task.  The
        # watchdog retries an undriven closure task once -- but the retry itself is
        # a new task id, the next poll sees *that* task as undriven, and so on:
        # r21's snapshot holds 204 tasks, 163 non-terminal, 162 of them
        # ``retry.report_writer.*`` minted over an hour after the run finished.
        # A second automatic retry of the same source reuses the live one.
        if bool((request.metadata or {}).get("automatic_retry")):
            existing = live_automatic_retry_for(
                snapshot.tasks,
                source_task_id=source.task_id,
                branch_mode=str(request.branch_mode),
            )
            if existing is not None:
                return AgentRuntimeMutationResponse(
                    engagement_id=engagement_id,
                    task=existing,
                    event=emit_control_plane_event(active_store,
                        engagement_id,
                        event_type="agent_runtime.task_updated",
                        actor=request.actor_id,
                        payload={
                            "task_id": existing.task_id,
                            "update": {
                                "status": existing.status,
                                "next_action": existing.next_action,
                                "metadata": {
                                    **existing.metadata,
                                    "automatic_retry_reused": True,
                                    "automatic_retry_reason": request.reason,
                                },
                            },
                        },
                    ),
                    snapshot=snapshot,
                )
        retry_task = task_from_retry_request(source, request, engagement_id=engagement_id)
        source_update = source.model_copy(
            update={
                "status": "deferred" if request.branch_mode != "resume" else "ready",
                "next_action": request.reason or source.next_action,
                "updated_at": datetime.now(timezone.utc),
                "metadata": {
                    **source.metadata,
                    "retry_branch_id": retry_task.branch_id,
                    "retry_task_id": retry_task.task_id,
                    "retry_reason": request.reason,
                },
            }
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=request.actor_id,
            run_id=source.host_run_id,
            mission_id=source.mission_id,
            conversation_id=source.conversation_id,
            graph_run_id=source.graph_run_id,
            payload={
                "task_id": source.task_id,
                "update": {
                    "status": source_update.status,
                    "next_action": source_update.next_action,
                    "lease": None,
                    "metadata": {
                        "retry_branch_id": retry_task.branch_id,
                        "retry_task_id": retry_task.task_id,
                        "retry_reason": request.reason,
                    },
                    "summary": request.reason or f"Created {request.branch_mode} branch {retry_task.task_id}.",
                },
            },
        )
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_created",
            actor=request.actor_id,
            run_id=retry_task.host_run_id,
            mission_id=retry_task.mission_id,
            conversation_id=retry_task.conversation_id,
            graph_run_id=retry_task.graph_run_id,
            payload={"task": retry_task.model_dump(mode="json")},
        )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement_id,
            task=retry_task,
            event=event,
            snapshot=current_engagement_agent_runtime(engagement_id),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime:reap-expired-leases",
        response_model=AgentRuntimeLeaseSweepResponse,
    )
    def reap_expired_engagement_agent_runtime_leases(
        engagement_id: str,
        request: AgentRuntimeLeaseSweepRequest,
    ) -> AgentRuntimeLeaseSweepResponse:
        snapshot = current_engagement_agent_runtime(engagement_id)
        expired_task_ids, events = sweep_expired_task_leases(
            engagement_id=engagement_id,
            snapshot=snapshot,
            actor_id=request.actor_id,
            reason=request.reason,
            task_ids=request.task_ids,
        )
        for event in events:
            emit_control_plane_event(active_store,
                engagement_id,
                event_type=event.event_type,
                actor=event.actor,
                run_id=event.run_id,
                payload=event.payload,
            )
        return AgentRuntimeLeaseSweepResponse(
            engagement_id=engagement_id,
            expired_task_ids=expired_task_ids,
            snapshot=current_engagement_agent_runtime(engagement_id),
        )
    @app.get("/agent-runtime/daemon")
    def get_agent_worker_daemon_status() -> dict[str, Any]:
        return _agent_worker_status_snapshot()
    @app.get(
        "/engagements/{engagement_id}/agent-runtime/dispatch-jobs",
        response_model=AgentRuntimeDispatchJobListResponse,
    )
    def list_engagement_agent_runtime_dispatch_jobs(
        engagement_id: str,
        limit: int = Query(default=50, ge=1, le=500),
    ) -> AgentRuntimeDispatchJobListResponse:
        active_store.get_engagement(engagement_id)
        jobs = _collect_runtime_dispatch_jobs(active_store.list_events(engagement_id), limit=limit)
        return AgentRuntimeDispatchJobListResponse(
            engagement_id=engagement_id,
            jobs=jobs,
            metrics={
                "total": len(jobs),
                "dispatch": sum(1 for job in jobs if job.job_type == "dispatch"),
                "dispatch_loop": sum(1 for job in jobs if job.job_type == "dispatch_loop"),
                "executed_task_count": sum(job.executed_task_count for job in jobs),
            },
        )
    @app.get(
        "/engagements/{engagement_id}/agent-runtime/worker-pool",
        response_model=AgentRuntimeWorkerPoolStatusResponse,
    )
    def get_engagement_agent_runtime_worker_pool(
        engagement_id: str,
    ) -> AgentRuntimeWorkerPoolStatusResponse:
        active_store.get_engagement(engagement_id)
        return _runtime_worker_pool_status(engagement_id)
    @app.put(
        "/engagements/{engagement_id}/agent-runtime/worker-pool",
        response_model=AgentRuntimeWorkerPoolUpdateResponse,
    )
    def update_engagement_agent_runtime_worker_pool(
        engagement_id: str,
        request: AgentRuntimeWorkerPoolUpdateRequest,
    ) -> AgentRuntimeWorkerPoolUpdateResponse:
        active_store.get_engagement(engagement_id)
        policy = AgentRuntimeWorkerPoolPolicy(
            enabled=request.enabled,
            paused=request.paused if request.enabled else True,
            dispatch=request.dispatch,
            auto_reap_expired_leases=request.auto_reap_expired_leases,
            max_rounds=request.max_rounds,
            stop_on_no_claims=request.stop_on_no_claims,
            stop_on_blocker=request.stop_on_blocker,
            stop_on_waiting_user=request.stop_on_waiting_user,
            stop_on_deferred=request.stop_on_deferred,
            tick_interval_seconds=request.tick_interval_seconds,
            notes=request.notes,
        )
        # the worker daemon re-asserts the same pool configuration every
        # poll, and this endpoint appended an event each time -- 2032
        # ``worker_pool_configured`` events across 21 engagements (the 4th most
        # common event type), including dozens of identical "engagement
        # completed: ..." re-assertions every few minutes for a day after the run
        # had ended.  An unchanged re-assertion is not a new fact: reuse the
        # previous event so the response still carries one.
        policy_payload = policy.model_dump(mode="json")
        previous = next(
            (
                item
                for item in reversed(active_store.list_events(engagement_id))
                if str(item.event_type or "") == "agent_runtime.worker_pool_configured"
            ),
            None,
        )
        previous_body = previous.payload if previous is not None and isinstance(previous.payload, dict) else {}
        unchanged = bool(
            previous is not None
            and previous_body.get("policy") == policy_payload
            and str(previous_body.get("reason") or "") == str(request.reason or "")
        )
        event = (
            previous
            if unchanged and previous is not None
            else emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.worker_pool_configured",
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.agent_runtime_worker_pool/1",
                    "policy": policy_payload,
                    "reason": request.reason,
                },
            )
        )
        _sync_host_runs_with_pool_state(
            engagement_id,
            paused=policy.paused,
            actor_id=request.actor_id,
            active_store=active_store,
        )
        switch_cache = getattr(app.state, "worker_pool_switch_cache", None)
        if isinstance(switch_cache, dict):
            switch_cache.pop(engagement_id, None)
        status = _runtime_worker_pool_status(engagement_id)
        return AgentRuntimeWorkerPoolUpdateResponse(**status.model_dump(), event=event)
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/worker-pool:tick",
        response_model=AgentRuntimeWorkerPoolTickResponse,
    )
    def tick_engagement_agent_runtime_worker_pool(
        engagement_id: str,
        request: AgentRuntimeWorkerPoolTickRequest,
    ) -> AgentRuntimeWorkerPoolTickResponse:
        active_store.get_engagement(engagement_id)
        tick_id = f"runtime_worker_pool_tick_{uuid4().hex}"
        initial_status = _runtime_worker_pool_status(engagement_id)
        initial_policy = initial_status.policy
        expired_task_ids, reap_events = _runtime_reap_expired_leases_if_enabled(
            engagement_id=engagement_id,
            actor_id=request.actor_id,
            enabled=request.sweep_expired_leases and initial_policy.auto_reap_expired_leases,
            reason=f"{request.reason}; worker_pool_tick_id={tick_id}",
        )
        status = _runtime_worker_pool_status(engagement_id)
        policy = status.policy
        skipped_reason = ""
        loop: AgentRuntimeDispatchLoopResponse | None = None
        if not request.force:
            if not policy.enabled:
                skipped_reason = "worker_pool_disabled"
            elif policy.paused:
                skipped_reason = "worker_pool_paused"
        if skipped_reason:
            event = emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.worker_pool_tick_skipped",
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.agent_runtime_worker_pool/1",
                    "tick_id": tick_id,
                    "skipped_reason": skipped_reason,
                    "reason": request.reason,
                    "expired_task_ids": list(expired_task_ids),
                    "policy": policy.model_dump(mode="json"),
                },
            )
            return AgentRuntimeWorkerPoolTickResponse(
                engagement_id=engagement_id,
                tick_id=tick_id,
                executed=False,
                skipped_reason=skipped_reason,
                expired_task_ids=expired_task_ids,
                event=event,
                status=_runtime_worker_pool_status(engagement_id),
            )
        loop = dispatch_engagement_agent_runtime_loop(
            engagement_id,
            AgentRuntimeDispatchLoopRequest(
                actor_id=request.actor_id,
                dispatch=policy.dispatch.model_copy(update={"actor_id": request.actor_id}),
                max_rounds=policy.max_rounds,
                stop_on_no_claims=policy.stop_on_no_claims,
                stop_on_blocker=policy.stop_on_blocker,
                stop_on_waiting_user=policy.stop_on_waiting_user,
                stop_on_deferred=policy.stop_on_deferred,
                reason=f"{request.reason}; worker_pool_tick_id={tick_id}",
            ),
        )
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.worker_pool_tick_completed",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.agent_runtime_worker_pool/1",
                "tick_id": tick_id,
                "reason": request.reason,
                "loop_id": loop.loop_id,
                "stop_reason": loop.stop_reason,
                "expired_task_ids": list(expired_task_ids),
                "executed_task_count": loop.metrics.get("executed_task_count", 0),
                "round_count": loop.metrics.get("round_count", 0),
                "policy": policy.model_dump(mode="json"),
            },
        )
        return AgentRuntimeWorkerPoolTickResponse(
            engagement_id=engagement_id,
            tick_id=tick_id,
            executed=True,
            expired_task_ids=expired_task_ids,
            loop=loop,
            event=event,
            status=_runtime_worker_pool_status(engagement_id),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/worker-pool/runner-heartbeat",
        response_model=AgentRuntimeWorkerPoolRunnerHeartbeatResponse,
    )
    def heartbeat_engagement_agent_runtime_worker_pool_runner(
        engagement_id: str,
        request: AgentRuntimeWorkerPoolRunnerHeartbeatRequest,
    ) -> AgentRuntimeWorkerPoolRunnerHeartbeatResponse:
        active_store.get_engagement(engagement_id)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.worker_pool_runner_heartbeat",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.agent_runtime_worker_pool_runner/1",
                **request.model_dump(mode="json", exclude={"actor_id"}),
            },
        )
        runner = _worker_pool_runner_record_from_event(event, stale_after_seconds=120)
        return AgentRuntimeWorkerPoolRunnerHeartbeatResponse(
            engagement_id=engagement_id,
            runner=runner,
            event=event,
        )
    @app.get(
        "/engagements/{engagement_id}/agent-runtime/worker-pool/runners",
        response_model=AgentRuntimeWorkerPoolRunnerListResponse,
    )
    def list_engagement_agent_runtime_worker_pool_runners(
        engagement_id: str,
        stale_after_seconds: int = Query(default=120, ge=5, le=86400),
        limit: int = Query(default=20, ge=1, le=200),
    ) -> AgentRuntimeWorkerPoolRunnerListResponse:
        active_store.get_engagement(engagement_id)
        runners = _collect_worker_pool_runners(
            active_store.list_events(engagement_id),
            stale_after_seconds=stale_after_seconds,
            limit=limit,
        )
        return AgentRuntimeWorkerPoolRunnerListResponse(
            engagement_id=engagement_id,
            runners=runners,
            metrics={
                "runner_count": len(runners),
                "online_runner_count": sum(1 for runner in runners if runner.online),
                "stale_runner_count": sum(1 for runner in runners if not runner.online),
                "error_runner_count": sum(1 for runner in runners if runner.status == "error"),
            },
            stale_after_seconds=stale_after_seconds,
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/worker-pool/service-preflight",
        response_model=WorkerPoolServicePreflightResponse,
    )
    def preflight_engagement_agent_runtime_worker_pool_service(
        engagement_id: str,
        request: WorkerPoolServicePreflightRequest,
    ) -> WorkerPoolServicePreflightResponse:
        active_store.get_engagement(engagement_id)
        summary = run_worker_pool_service_preflight(
            WorkerPoolServicePreflightConfig(
                engagement_id=engagement_id,
                control_plane_url=request.control_plane_url,
                repo_root=Path(request.repo_root).expanduser() if request.repo_root else Path.cwd(),
                home_dir=Path(request.home_dir).expanduser() if request.home_dir else Path.home(),
                python_bin=Path(request.python_bin).expanduser() if request.python_bin else None,
                stale_after_seconds=request.stale_after_seconds,
                require_online_runner=request.require_online_runner,
                check_systemd=request.check_systemd,
            ),
            client=_WorkerPoolPreflightInProcessClient(engagement_id),
        )
        return WorkerPoolServicePreflightResponse.model_validate(summary.as_dict())
    def _build_agent_runtime_task_execution_envelope_response(
        engagement_id: str,
        task_id: str,
        actor_id: str,
        record_event: bool,
    ) -> AgentRuntimeTaskExecutionEnvelopeResponse:
        task = _runtime_task_by_id(engagement_id, task_id)
        if task.metadata.get("host_stage_run_agent"):
            # The persistent run-agent changes node identity on the same task
            # id. A stale runtime snapshot must not hand the worker the prior
            # node's contract and tool catalog.
            task = _runtime_task_by_id(engagement_id, task_id, force_refresh=True)
        started_at = time.monotonic()

        def _append_envelope_event(*args: Any, **kwargs: Any) -> AgentEvent | None:
            """Record an execution-envelope event only for execution callers."""

            if not record_event:
                return None
            return emit_control_plane_event(active_store, *args, **kwargs)

        start_event = _append_envelope_event(
            engagement_id,
            event_type="agent_runtime.context_assembly_started",
            actor=actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id or None,
            conversation_id=task.conversation_id or None,
            graph_run_id=task.graph_run_id or None,
            payload={
                "schema_version": "netsec.agent_runtime_context_assembly/1",
                "task_id": task.task_id,
                "worker_kind": task.worker_kind,
                "agent_role": task.agent_role,
                "status": "started",
                "stage": "context_assembly",
                # A code, not a sentence: the console owns the words, in the operator's own
                # language.  The sentence used to be written here and reached a Chinese
                # console in English.
                "summary_code": "startup_context_assembling",
            },
        )
        try:
            envelope_payload, context_fingerprint, warnings, cache_hit = _cached_runtime_task_agent_execution_envelope(
                engagement_id,
                task,
            )
        except Exception as exc:
            _append_envelope_event(
                engagement_id,
                event_type="agent_runtime.context_assembly_failed",
                actor=actor_id,
                run_id=task.host_run_id,
                mission_id=task.mission_id or None,
                conversation_id=task.conversation_id or None,
                graph_run_id=task.graph_run_id or None,
                payload={
                    "schema_version": "netsec.agent_runtime_context_assembly/1",
                    "task_id": task.task_id,
                    "worker_kind": task.worker_kind,
                    "agent_role": task.agent_role,
                    "status": "failed",
                    "stage": "context_assembly",
                    "duration_ms": int((time.monotonic() - started_at) * 1000),
                    "error_type": type(exc).__name__,
                    "error_message": _compact_event_text(exc, 1000),
                    "summary_code": "startup_context_failed",
                },
            )
            raise
        # The cached envelope is the immutable task-attempt context; the
        # engagement's remaining budget is not immutable -- it moves with every
        # completed model call.  So the remainder is merged onto a copy *after*
        # the cache, never stored in it.  A claim that already started can then
        # stop at the cap instead of spending the rest of its own per-task budget
        # first: the pool gate can only stop new claims (measured 2026-09-20: 30
        # extra model calls after the gate fired).
        uncached_remaining = _engagement_uncached_remaining(engagement_id)
        if uncached_remaining is not None:
            existing_budget = envelope_payload.get("budget")
            envelope_payload = {
                **envelope_payload,
                "budget": {
                    **(existing_budget if isinstance(existing_budget, dict) else {}),
                    "engagement_uncached_remaining": uncached_remaining,
                },
            }
        event = _append_envelope_event(
            engagement_id,
            event_type="agent_runtime.task_execution_envelope_loaded",
            actor=actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id or None,
            conversation_id=task.conversation_id or None,
            graph_run_id=task.graph_run_id or None,
            payload={
                "schema_version": "netsec.agent_runtime_task_execution_envelope/1",
                "task_id": task.task_id,
                "host_run_id": task.host_run_id or "",
                "worker_kind": task.worker_kind,
                "agent_role": task.agent_role,
                "context_fingerprint": context_fingerprint,
                "execution_envelope": compact_agent_execution_envelope(envelope_payload),
                "warnings": warnings,
                "cache_hit": cache_hit,
            },
        )
        _append_envelope_event(
            engagement_id,
            event_type="agent_runtime.context_assembly_completed",
            actor=actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id or None,
            conversation_id=task.conversation_id or None,
            graph_run_id=task.graph_run_id or None,
            payload={
                "schema_version": "netsec.agent_runtime_context_assembly/1",
                "task_id": task.task_id,
                "worker_kind": task.worker_kind,
                "agent_role": task.agent_role,
                "status": "completed",
                "stage": "context_assembly",
                "duration_ms": int((time.monotonic() - started_at) * 1000),
                "context_fingerprint": context_fingerprint,
                "cache_hit": cache_hit,
                "warning_count": len(warnings),
                "warnings": warnings,
                # The fact that varies is on the payload; the console turns it into words.
                "summary_code": (
                    "startup_context_reused" if cache_hit else "startup_context_ready"
                ),
                "started_event_id": start_event.event_id if start_event else "",
            },
        )
        return AgentRuntimeTaskExecutionEnvelopeResponse(
            engagement_id=engagement_id,
            task_id=task.task_id,
            host_run_id=task.host_run_id or "",
            worker_kind=task.worker_kind,
            agent_role=task.agent_role,
            execution_envelope=envelope_payload,
            context_fingerprint=context_fingerprint,
            event=event,
            warnings=warnings,
        )

    @app.get(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/execution-envelope",
        response_model=AgentRuntimeTaskExecutionEnvelopeResponse,
    )
    def get_agent_runtime_task_execution_envelope(
        engagement_id: str,
        task_id: str,
        actor_id: str = Query(default="worker", min_length=1, max_length=120),
    ) -> AgentRuntimeTaskExecutionEnvelopeResponse:
        return _build_agent_runtime_task_execution_envelope_response(
            engagement_id,
            task_id,
            actor_id=actor_id,
            record_event=False,
        )

    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/execution-envelope:load",
        response_model=AgentRuntimeTaskExecutionEnvelopeResponse,
    )
    def load_agent_runtime_task_execution_envelope(
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskExecutionEnvelopeLoadRequest,
    ) -> AgentRuntimeTaskExecutionEnvelopeResponse:
        return _build_agent_runtime_task_execution_envelope_response(
            engagement_id,
            task_id,
            actor_id=request.actor_id,
            record_event=True,
        )

    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/tool-gates",
        response_model=ActionRequest,
    )
    def request_agent_runtime_tool_gate(
        engagement_id: str,
        task_id: str,
        request: AgentToolGateRequest,
    ) -> ActionRequest:
        task = _runtime_task_by_id(engagement_id, task_id)
        projection = current_mission_projection(engagement_id)
        existing = next(
            (
                item
                for item in projection.action_requests
                if item.status in {ActionRequestStatus.PROPOSED, ActionRequestStatus.WAITING_USER, ActionRequestStatus.FAILED}
                and str(item.resume_payload.get("graph_kind") or "") == "agent_tool"
                and str(item.resume_payload.get("runtime_task_id") or "") == task_id
                and str(item.resume_payload.get("tool_call_fingerprint") or "") == request.tool_call_fingerprint
            ),
            None,
        )
        if existing is not None:
            return existing
        mission_id = task.mission_id or stage1_mission_id(engagement_id)
        conversation_id = task.conversation_id or task.session_id or runtime_conversation_id(
            engagement_id,
            task.agent_role,
            task.host_run_id,
        )
        graph_run_id = task.graph_run_id or graph_run_id_for(conversation_id)
        action_request = ActionRequest(
            action_request_id=stable_product_id(
                "action_request",
                graph_run_id,
                task_id,
                request.tool_id,
                request.tool_call_fingerprint,
            ),
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            host_run_id=task.host_run_id,
            gate_type="tool_execution",
            risk=request.risk,
            title=f"Review tool action: {request.tool_id}",
            proposed_action=request.summary or f"Allow the Agent to execute {request.tool_id} within the current authorized target scope.",
            status=ActionRequestStatus.WAITING_USER,
            resume_payload={
                "graph_kind": "agent_tool",
                "continuation_kind": "runtime_task_retry",
                "runtime_task_id": task_id,
                "tool_id": request.tool_id,
                "tool_call_fingerprint": request.tool_call_fingerprint,
                "arguments_preview": request.arguments_preview,
                "turn_index": request.turn_index,
                "execution_id": request.execution_id,
                "node_id": task.phase,
                "source_thread_id": conversation_id,
                "checkpoint_id": f"runtime-task:{task_id}:{request.execution_id or request.turn_index}",
            },
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="action_request.created",
            actor=request.actor_id,
            run_id=task.host_run_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            payload={"action_request": action_request.model_dump(mode="json")},
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=request.actor_id,
            run_id=task.host_run_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            payload={
                "task_id": task_id,
                "update": {
                    "status": "waiting_user",
                    "next_action": "review_pending_action",
                    "blockers": [f"tool_gate:{action_request.action_request_id}"],
                    "metadata": {
                        "pending_tool_gate_id": action_request.action_request_id,
                        "pending_tool_call_fingerprint": request.tool_call_fingerprint,
                    },
                },
            },
        )
        return action_request
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/tool-gates:consume",
        response_model=AgentToolGateConsumeResponse,
    )
    def consume_agent_runtime_tool_gate(
        engagement_id: str,
        task_id: str,
        request: AgentToolGateConsumeRequest,
    ) -> AgentToolGateConsumeResponse:
        with tool_gate_consume_lock:
            # Re-project inside the critical section. A worker must never rely
            # on an approval snapshot obtained before another worker consumed
            # the same exact tool/argument capability.
            task = _runtime_task_by_id(engagement_id, task_id)
            approved = tuple(
                item
                for item in task.metadata.get("approved_tool_gates", ())
                if isinstance(item, dict)
            )
            matched = next(
                (
                    item
                    for item in approved
                    if str(item.get("tool_id") or "") == request.tool_id
                    and str(item.get("tool_call_fingerprint") or "") == request.tool_call_fingerprint
                ),
                None,
            )
            if matched is None:
                return AgentToolGateConsumeResponse(task_id=task_id, consumed=False)
            remaining = tuple(item for item in approved if item is not matched)
            consumed_record = {
                **matched,
                "consumed_at": datetime.now(timezone.utc).isoformat(),
                "consumed_by": request.actor_id,
            }
            consumed_history = tuple(
                item
                for item in task.metadata.get("consumed_tool_gates", ())
                if isinstance(item, dict)
            )
            event = emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=request.actor_id,
                run_id=task.host_run_id,
                mission_id=task.mission_id,
                conversation_id=task.conversation_id,
                graph_run_id=task.graph_run_id,
                payload={
                    "task_id": task_id,
                    "update": {
                        "metadata": {
                            "approved_tool_gates": list(remaining),
                            "consumed_tool_gates": [*consumed_history[-19:], consumed_record],
                            "last_consumed_tool_gate_id": str(matched.get("action_request_id") or ""),
                        }
                    },
                },
            )
        return AgentToolGateConsumeResponse(
            task_id=task_id,
            consumed=True,
            action_request_id=str(matched.get("action_request_id") or ""),
            event=event,
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/model-call:record",
        response_model=AgentEvent,
    )
    def record_agent_runtime_model_call(
        engagement_id: str,
        task_id: str,
        request: AgentModelCallEventRequest,
    ) -> AgentEvent:
        task = _runtime_task_by_id(engagement_id, task_id)
        _require_worker_task_writable(task)
        event_type = f"agent_runtime.model_call_{request.status}"
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type=event_type,
            actor=request.actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id,
            conversation_id=task.conversation_id,
            graph_run_id=task.graph_run_id,
            payload={
                "schema_version": "netsec.agent_model_call_event/1",
                "task_id": task_id,
                "execution_id": request.execution_id,
                "turn_index": request.turn_index,
                "status": request.status,
                "provider": request.provider,
                "model": request.model,
                "route": request.route,
                "duration_ms": request.duration_ms,
                "cache_status": request.cache_status,
                "usage": _compact_mapping_for_event(request.usage, limit=12, chars=500),
                "failure_stage": request.failure_stage,
                "error_type": request.error_type,
                "error_message": _compact_event_text(request.error_message, 1200),
                "retryable": request.retryable,
                "summary": _compact_event_text(request.summary, 1200),
                "agent_role": task.agent_role,
                "worker_kind": task.worker_kind,
                # The compaction key limit halves at every nesting level
                # (32 -> 16 -> 8 -> 4), so the prompt-prefix diagnostics need
                # this headroom: ``prompt_prefix.head.segments`` is two levels
                # down and was silently truncated to nothing at limit=16,
                # which made the runbook's per-call segment check impossible and
                # left cross-claim cache loss unattributable.
                "metadata": _compact_mapping_for_event(request.metadata, limit=32, chars=800),
            },
        )
        _dispatch_governance(event)
        return event
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/model-stream",
        response_model=AgentModelStreamTailResponse,
    )
    def append_agent_runtime_model_stream(
        engagement_id: str,
        task_id: str,
        request: AgentModelStreamDeltaRequest,
    ) -> AgentModelStreamTailResponse:
        task = _runtime_task_light_by_id(engagement_id, task_id)
        _require_worker_task_writable(task)
        key = f"{engagement_id}:{task_id}:{request.execution_id}"
        with model_stream_lock:
            entries = model_stream_store.setdefault(key, deque())
            seq = (entries[-1]["seq"] + 1) if entries else 1
            entries.append(
                {
                    "seq": seq,
                    "turn_index": request.turn_index,
                    "text": request.text,
                    "done": request.done,
                }
            )
            while len(entries) > _MODEL_STREAM_ENTRY_LIMIT:
                entries.popleft()
            if len(model_stream_store) > _MODEL_STREAM_KEY_LIMIT:
                del model_stream_store[next(iter(model_stream_store))]
        return AgentModelStreamTailResponse(
            engagement_id=engagement_id,
            task_id=task_id,
            execution_id=request.execution_id,
            turn_index=request.turn_index,
            after=seq - 1,
            seq=seq,
            text=request.text,
            done=request.done,
        )
    @app.get(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/model-stream",
        response_model=AgentModelStreamTailResponse,
    )
    def tail_agent_runtime_model_stream(
        engagement_id: str,
        task_id: str,
        execution_id: str = Query(default="", max_length=180),
        after: int = Query(default=0, ge=0),
    ) -> AgentModelStreamTailResponse:
        _runtime_task_light_by_id(engagement_id, task_id)
        tail = _model_stream_tail(f"{engagement_id}:{task_id}:{execution_id}", after)
        return AgentModelStreamTailResponse(
            engagement_id=engagement_id,
            task_id=task_id,
            execution_id=execution_id,
            turn_index=tail["turn_index"],
            after=after,
            seq=tail["seq"],
            text=tail["text"],
            done=tail["done"],
        )
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/tool-call:record",
        response_model=AgentEvent,
    )
    def record_agent_runtime_tool_call(
        engagement_id: str,
        task_id: str,
        request: AgentToolCallEventRequest,
    ) -> AgentEvent:
        task = _runtime_task_by_id(engagement_id, task_id)
        _require_worker_task_writable(task)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type=f"agent_runtime.tool_call_{request.status}",
            actor=request.actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id,
            conversation_id=task.conversation_id,
            graph_run_id=task.graph_run_id,
            payload={
                "schema_version": "netsec.agent_tool_call_event/1",
                "task_id": task_id,
                "execution_id": request.execution_id,
                "turn_index": request.turn_index,
                "status": request.status,
                "tool_id": request.tool_id,
                "tool_call_id": request.tool_call_id,
                "duration_ms": request.duration_ms,
                "summary": _compact_event_text(request.summary, 1200),
                "error_type": request.error_type,
                "error_message": _compact_event_text(request.error_message, 1200),
                "agent_role": task.agent_role,
                "worker_kind": task.worker_kind,
                "metadata": _compact_mapping_for_event(request.metadata, limit=16, chars=800),
            },
        )
        _dispatch_governance(event)
        # Knowledge usage happens inside the Agent Worker tool loop, not only in
        # the derived Knowledge lane, so the report's "knowledge retrieved" count
        # stayed 0 while the run was reading the knowledge base.  Journal
        # the retrieval next to the tool call that produced it.
        _record_knowledge_tool_retrieval(
            engagement_id,
            active_store=active_store,
            task=task,
            request=request,
            tool_call_event=event,
        )
        return event
    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/tool-loop:turn",
        response_model=AgentToolLoopTurnResponse,
    )
    def record_agent_runtime_tool_loop_turn(
        engagement_id: str,
        task_id: str,
        request: AgentToolLoopTurnRequest,
    ) -> AgentToolLoopTurnResponse:
        # Full projection (cached) so lease validation sees the claimed lease:
        # the light resolver only rebuilds from task_created and would always
        # report lease=None.  The claim event invalidates the projection
        # cache once; subsequent turns within a claim hit the cache.
        task = _runtime_task_by_id(engagement_id, task_id)
        _require_worker_task_writable(task)
        # A turn commit is a worker write: it must carry an active lease so a
        # superseded attempt (watchdog reclaim, cancel, reap) cannot append
        # stale observations or release state it no longer owns.
        _validate_worker_lease(
            task,
            lease_id=request.lease_id,
            metadata=request.metadata if isinstance(request.metadata, dict) else {},
        )
        for envelope in request.tool_result_envelopes:
            exchange = exchange_from_envelope(
                envelope,
                engagement_id=engagement_id,
                task_id=task_id,
                worker_kind=task.worker_kind,
            )
            if exchange is not None:
                http_exchange_store.record(exchange)
        turn_id = _stable_task_id("tool_loop_turn", engagement_id, task_id, request.execution_id, request.turn_index)
        tool_result_refs = tuple(envelope.envelope_id for envelope in request.tool_result_envelopes)
        request_metadata = request.metadata if isinstance(request.metadata, dict) else {}
        try:
            auto_learn_payload_candidates(request_metadata.get("learned_payloads"))
        except Exception:  # noqa: BLE001 - learning must never fail a turn commit
            pass
        prior_events = active_store.list_recent_events(engagement_id, limit=5000)
        # A judging task may be asked to adjudicate evidence produced by an
        # earlier lane.  Those records are part of the task's immutable input
        # contract, not references this claim minted itself, so read them from
        # the cached execution envelope before normalizing the model verdict.
        input_evidence_records: tuple[Mapping[str, Any], ...] = ()
        if task.worker_kind == "evidence_judge" or task.metadata.get("input_evidence_refs"):
            envelope_payload, _context_fingerprint, _warnings, _cache_hit = (
                _cached_runtime_task_agent_execution_envelope(engagement_id, task)
            )
            input_evidence_records = evidence_records_from_envelope(
                envelope_payload,
                task_metadata=task.metadata,
            )
        bound_input_evidence_ids = {
            str(record.get("evidence_id") or "").strip()
            for record in input_evidence_records
            if isinstance(record.get("target_binding"), dict)
            and any(
                record["target_binding"].get(key)
                for key in ("asset_id", "ip", "url", "service", "run_id")
            )
        }
        input_evidence_artifacts = {
            evidence_id: located
            for evidence_id, located in artifact_index_from_records(input_evidence_records).items()
            if evidence_id in bound_input_evidence_ids
            and located.get("artifact_uri")
            and located.get("artifact_hash")
        }
        combined_evidence_refs, observation_evidence_refs, unresolved_evidence_refs = _accepted_tool_loop_evidence_refs(
            task=task,
            events=prior_events,
            request=request,
        )
        evidence_ref_ids = tuple(ref.evidence_id for ref in combined_evidence_refs)
        observation_evidence_ref_ids = tuple(ref.evidence_id for ref in observation_evidence_refs)
        # A model may cite a fixture label, a stale id, or an arbitrary
        # ``ev:*`` string in an Evidence Judge response.  Keep that claim in
        # the audit trail as an explicit insufficient-evidence judgement, but
        # never persist it as ``accepted``.  The accepted state is reserved
        # for an exact EvidenceReference produced by this task's Tool Runtime,
        # a previously accepted reference in this same task, or a target-bound
        # input evidence record attached to the task's execution envelope.
        normalized_judgements = _normalize_evidence_judgements(
            request.evidence_judgements,
            candidate_ids=frozenset(
                (
                    *evidence_ref_ids,
                    *observation_evidence_ref_ids,
                    *input_evidence_artifacts,
                )
            ),
        )
        evidence_ref_dicts = {
            ref.evidence_id: {
                "artifact_uri": ref.artifact_uri,
                "artifact_hash": ref.artifact_hash or "",
            }
            for ref in (*combined_evidence_refs, *observation_evidence_refs)
        }
        evidence_ref_dicts.update(input_evidence_artifacts)
        try:
            canary_status_map = {
                record.canary_id: record.status
                for record in active_canary_store.list(engagement_id)
            }
        except Exception:
            canary_status_map = {}
        verified_judgements, evidence_verification_notes = verify_evidence_judgements_independently(
            normalized_judgements,
            evidence_by_id=evidence_ref_dicts,
            canary_status_by_id=canary_status_map,
        )
        accepted_input_evidence_ref_ids = _dedupe_preserve_order(
            ref_id
            for row in verified_judgements
            if isinstance(row, dict)
            and str(row.get("status") or "").lower() in {"accepted", "confirmed", "validated"}
            for ref_id in (
                _evidence_judgement_ref(row),
            )
            if ref_id in input_evidence_artifacts
        )
        request = request.model_copy(
            update={
                "evidence_refs": combined_evidence_refs,
                "evidence_judgements": verified_judgements,
                "metadata": {
                    **request_metadata,
                    "evidence_ref_ids": list(evidence_ref_ids),
                    "observation_evidence_ref_ids": list(observation_evidence_ref_ids),
                    "unresolved_evidence_ref_ids": list(unresolved_evidence_refs),
                    "input_evidence_ref_ids": list(input_evidence_artifacts),
                    "accepted_input_evidence_ref_ids": list(accepted_input_evidence_ref_ids),
                    "evidence_acceptance_policy": (
                        "task_tool_runtime_or_bound_input_evidence_only"
                    ),
                    "independent_evidence_verification": {
                        "verified": len(verified_judgements),
                        "downgraded_count": sum(
                            1
                            for before, after in zip(normalized_judgements, verified_judgements)
                            if str(before.get("status") or "").lower()
                            in {"accepted", "confirmed", "validated"}
                            and str(after.get("status") or "").lower() == "needs_evidence"
                        ),
                        "notes": list(evidence_verification_notes),
                    },
                },
            }
        )
        failure_category = str(request.failure_attribution.get("category") or request.metadata.get("failure_category") or "")
        proposed_tool_call_count = len(request.tool_calls)
        tool_call_count = sum(1 for call in request.tool_calls if call.status != "skipped")
        executed_tool_call_count = sum(
            1 for call in request.tool_calls if call.status in {"called", "completed", "failed"}
        )
        skipped_tool_call_count = sum(1 for call in request.tool_calls if call.status == "skipped")
        reflection_required = bool(
            request.status in {"blocked", "deferred", "failed"}
            or request.repair_actions
            or failure_category
            or request.failure_attribution
        )
        judge_required = bool(combined_evidence_refs or request.evidence_judgements or tool_result_refs)
        payload = {
            "schema_version": "netsec.agent_tool_loop_turn/1",
            "turn_id": turn_id,
            "task_id": task_id,
            "host_run_id": task.host_run_id or "",
            "execution_id": request.execution_id,
            "turn_index": request.turn_index,
            "status": request.status,
            "summary": request.summary or request.thought_summary or request.chosen_action,
            "thought_summary": request.thought_summary,
            "chosen_action": request.chosen_action,
            "llm_message": _compact_tool_loop_message(request.llm_message),
            "tool_calls": [call.model_dump(mode="json") for call in request.tool_calls],
            "tool_result_envelopes": [envelope.model_dump(mode="json") for envelope in request.tool_result_envelopes],
            "tool_result_envelope_refs": list(tool_result_refs),
            "evidence_refs": [ref.model_dump(mode="json") for ref in combined_evidence_refs],
            "evidence_ref_ids": list(evidence_ref_ids),
            "observation_evidence_refs": [ref.model_dump(mode="json") for ref in observation_evidence_refs],
            "observation_evidence_ref_ids": list(observation_evidence_ref_ids),
            "unresolved_evidence_ref_ids": list(unresolved_evidence_refs),
            "evidence_judgements": list(request.evidence_judgements),
            "failure_attribution": request.failure_attribution,
            "repair_actions": list(request.repair_actions),
            "reflection_required": reflection_required,
            "judge_required": judge_required,
            "next_action": request.next_action,
            "metadata": {
                **request.metadata,
                "failure_category": failure_category,
                "tool_result_envelope_refs": list(tool_result_refs),
                "evidence_ref_ids": list(evidence_ref_ids),
                "observation_evidence_ref_ids": list(observation_evidence_ref_ids),
                "unresolved_evidence_ref_ids": list(unresolved_evidence_refs),
                "reflection_required": reflection_required,
                "judge_required": judge_required,
            },
        }
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.tool_loop_turn_recorded",
            actor=request.actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id,
            conversation_id=task.conversation_id,
            graph_run_id=task.graph_run_id,
            payload=payload,
            evidence_refs=combined_evidence_refs,
        )
        # ChannelTestJournal: project every tool-loop turn into the durable
        # per-channel journal so the planner can recover state and estimate
        # difficulty without replaying the full event history.  Projection is
        # best-effort and must never block or fail the tool-loop commit.
        try:
            active_channel_journal_store.project_tool_loop_turn(
                engagement_id,
                task=task.model_dump(mode="json") if hasattr(task, "model_dump") else dict(task),
                metadata=request_metadata,
                tool_result_envelopes=tuple(
                    envelope.model_dump(mode="json") for envelope in request.tool_result_envelopes
                ),
                evidence_ref_ids=evidence_ref_ids,
                turn_index=request.turn_index,
                status=request.status,
                summary=request.summary or request.thought_summary or request.chosen_action,
            )
        except Exception:
            # Journaling is an observability/planning aid, not a consistency
            # requirement for the tool-loop transaction itself.
            pass
        try:
            active_capability_telemetry_store.record_tool_usage(
                engagement_id,
                tuple(
                    str(getattr(call, "tool_id", "") or "")
                    for call in request.tool_calls
                ),
                phase=str(task.worker_kind or ""),
            )
        except Exception:
            # Usage telemetry must never fail the tool-loop commit.
            pass
        reflection_outcome = request.metadata.get("reflection_outcome") if isinstance(request.metadata, dict) else None
        if isinstance(reflection_outcome, dict) and reflection_outcome:
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.reflection.completed",
                actor=request.actor_id,
                run_id=task.host_run_id,
                mission_id=task.mission_id,
                conversation_id=task.conversation_id,
                graph_run_id=task.graph_run_id,
                payload={
                    "schema_version": "netsec.agent_runtime_reflection/1",
                    "task_id": task_id,
                    "turn_id": turn_id,
                    "execution_id": request.execution_id,
                    "status": str(reflection_outcome.get("status") or "completed"),
                    "summary": _compact_event_text(reflection_outcome.get("summary"), 1200),
                    "previous_failed_tool_ids": list(_strings_from_any(reflection_outcome.get("previous_failed_tool_ids")))[:8],
                    "next_tool_ids": list(_strings_from_any(reflection_outcome.get("next_tool_ids")))[:8],
                    "repeated_tool_ids": list(_strings_from_any(reflection_outcome.get("repeated_tool_ids")))[:8],
                    "trigger_turn_index": int(reflection_outcome.get("trigger_turn_index") or 0),
                },
            )
        eval_report = (
            request.metadata.get("eval_report")
            if isinstance(request.metadata, dict) and isinstance(request.metadata.get("eval_report"), dict)
            else None
        )
        if eval_report:
            # G60: persist the unified evaluation report for conclusion nodes
            # so the graph can route non-accepted verdicts back to the same
            # node, bounded by max_eval_rounds (G61/G62).
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.eval_report_recorded",
                actor=request.actor_id,
                run_id=task.host_run_id,
                mission_id=task.mission_id,
                conversation_id=task.conversation_id,
                graph_run_id=task.graph_run_id,
                payload={
                    "schema_version": "netsec.agent_runtime_eval_report/1",
                    "task_id": task_id,
                    "node_id": str(
                        (task.metadata.get("host_stage_node") if isinstance(task.metadata, dict) else "")
                        or task.worker_kind
                        or ""
                    ),
                    "worker_kind": task.worker_kind,
                    "turn_id": turn_id,
                    "verdict": str(eval_report.get("verdict") or "unproven").strip().lower(),
                    "threshold_met": bool(eval_report.get("threshold_met")),
                    "evidence_ref_ids": list(_strings_from_any(eval_report.get("evidence_refs")))[:24],
                    "repair_hint": _compact_event_text(eval_report.get("repair_hint") or "", 600),
                    "round": int(eval_report.get("round") or 0),
                },
            )
        host_stage_progress_event = _append_host_stage_tool_loop_progress_event(
            engagement_id=engagement_id,
            task=task,
            request=request,
            turn_id=turn_id,
            source_event_id=event.event_id,
        )
        worker_report: AgentRuntimeWorkerReportResponse | None = None
        if request.update_task:
            host_stage_metadata = (
                host_stage_progress_event.payload
                if host_stage_progress_event is not None and isinstance(host_stage_progress_event.payload, dict)
                else {}
            )
            derived_refs: dict[str, tuple[str, ...]] = {}
            if task.host_run_id:
                try:
                    run_events = active_store.list_events(engagement_id)
                    derived_refs = {
                        "web_access_refs": _derive_web_access_refs_from_tool_evidence(
                            run_events,
                            task.host_run_id,
                        ),
                        "web_existence_refs": _derive_web_existence_refs_from_tool_evidence(
                            run_events,
                            task.host_run_id,
                        ),
                    }
                except Exception:  # noqa: BLE001 - deterministic refs are best-effort.
                    derived_refs = {}
            projected_report = _host_stage_tool_loop_worker_report_projection(
                task,
                request,
                host_stage_metadata,
                derived_refs,
            )
            if (
                str(task.metadata.get("host_stage_node") or "") == "host_report_recovery"
                and projected_report["status"] == "completed"
            ):
                # The persisted draft is created only after the Host run reaches
                # a terminal state (see _maybe_auto_report_drafts after
                # complete_host_run), so the snapshot reflects final evidence
                # instead of a pre-completion summary.
                projected_report["metadata"] = {
                    **projected_report["metadata"],
                    "report_pending_terminal_draft": True,
                }
            coordination_execution: AgentRuntimeDispatchExecution | None = None
            if task.worker_kind == "host_handoff" and projected_report["status"] == "completed":
                # A model response may decide that the handoff is ready, but it
                # cannot make the durable HostRun/Mission records exist merely
                # by claiming success. Finalize this coordination-only worker
                # through the same idempotent production handler used by the
                # runtime dispatcher, then report the actual persisted result.
                coordination_context = _build_runtime_task_agent_context(engagement_id, task)
                coordination_execution = _dispatch_host_handoff_worker(
                    engagement_id,
                    task,
                    AgentRuntimeDispatchRequest(
                        actor_id=request.actor_id,
                        ensure_plan_materialized=False,
                        worker_kinds=("host_handoff",),
                        target_asset_ids=task.target_asset_ids,
                        max_tasks=1,
                        dry_run=False,
                        reason=f"Finalize Agent Worker host handoff after tool-loop turn {turn_id}.",
                    ),
                    coordination_context,
                )
                projected_report = {
                    "status": coordination_execution.status,
                    "summary": coordination_execution.summary,
                    "next_action": coordination_execution.next_action,
                    "blockers": coordination_execution.blockers,
                    "metadata": {
                        **projected_report["metadata"],
                        **coordination_execution.metadata,
                        "coordination_finalizer": "host_handoff",
                    },
                }
            projected_repair_actions = tuple(
                _dedupe_preserve_order(
                    (
                        *request.repair_actions,
                        *_strings_from_any(
                            coordination_execution.metadata.get("repair_actions")
                            if coordination_execution is not None
                            else ()
                        ),
                        *_strings_from_any(host_stage_metadata.get("repair_actions")),
                        *_strings_from_any(projected_report["metadata"].get("repair_actions")),
                    )
                )
            )
            artifact_refs = tuple(
                _dedupe_preserve_order(
                    (
                        *(
                            ref
                            for envelope in request.tool_result_envelopes
                            for ref in _host_stage_tool_result_resource_refs((envelope,))
                        ),
                        *((coordination_execution.artifact_refs) if coordination_execution is not None else ()),
                    )
                )
            )
            execution_envelope, context_fingerprint, envelope_warnings = _runtime_task_agent_execution_envelope(
                engagement_id,
                task,
            )
            compact_execution_envelope = compact_agent_execution_envelope(execution_envelope)
            runtime_service_call = build_runtime_service_call(
                task=task.model_dump(mode="json"),
                execution_envelope=execution_envelope,
                compact_execution_envelope=compact_execution_envelope,
                dispatch_id=str(request.metadata.get("dispatch_id") or request.worker_id or request.holder_id or "tool_loop"),
                dry_run=bool(request.metadata.get("dry_run_llm") or request.metadata.get("dry_run")),
                context_fingerprint=context_fingerprint,
                state_summary={
                    "source": "agent_runtime.tool_loop_turn",
                    "turn_id": turn_id,
                    "turn_index": request.turn_index,
                    "tool_call_count": tool_call_count,
                    "proposed_tool_call_count": proposed_tool_call_count,
                    "executed_tool_call_count": executed_tool_call_count,
                    "skipped_tool_call_count": skipped_tool_call_count,
                    "tool_result_envelope_count": len(request.tool_result_envelopes),
                    "evidence_ref_count": len(evidence_ref_ids),
                    "observation_evidence_ref_count": len(observation_evidence_ref_ids),
                    "unresolved_evidence_ref_count": len(unresolved_evidence_refs),
                },
            )
            runtime_service_result = build_runtime_service_result(
                call=runtime_service_call,
                status=projected_report["status"],
                summary=projected_report["summary"],
                next_action=projected_report["next_action"],
                evidence_refs=evidence_ref_ids,
                artifact_refs=artifact_refs,
                blockers=projected_report["blockers"],
                repair_actions=projected_repair_actions,
                failure_attribution=request.failure_attribution,
                metrics={
                    **(coordination_execution.metrics if coordination_execution is not None else {}),
                    "tool_loop_turn_index": request.turn_index,
                    "tool_call_count": tool_call_count,
                    "proposed_tool_call_count": proposed_tool_call_count,
                    "executed_tool_call_count": executed_tool_call_count,
                    "skipped_tool_call_count": skipped_tool_call_count,
                    "tool_result_envelope_count": len(request.tool_result_envelopes),
                    "evidence_ref_count": len(combined_evidence_refs),
                    "observation_evidence_ref_count": len(observation_evidence_refs),
                    "unresolved_evidence_ref_count": len(unresolved_evidence_refs),
                    "evidence_judgement_count": len(request.evidence_judgements),
                    "reflection_required": reflection_required,
                    "judge_required": judge_required,
                },
                metadata={
                    **projected_report["metadata"],
                    **(
                        {"coordination_finalizer": "host_handoff"}
                        if coordination_execution is not None
                        else {}
                    ),
                    **_compact_host_stage_progress_metadata(host_stage_metadata),
                    "tool_result_envelope_refs": list(tool_result_refs),
                    "tool_result_resource_refs": list(artifact_refs),
                    "stale_or_superseded_refs": list(_strings_from_any(request.metadata.get("stale_or_superseded_refs"))),
                    "tool_loop_turn_id": turn_id,
                    "source_event_id": event.event_id,
                },
            )
            compact_service_result = compact_runtime_service_result(runtime_service_result)
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.production_service_handler_completed",
                actor=request.actor_id,
                run_id=task.host_run_id,
                mission_id=task.mission_id,
                conversation_id=task.conversation_id,
                graph_run_id=task.graph_run_id,
                payload={
                    "schema_version": "netsec.agent_runtime_service_handler/1",
                    "source": "tool_loop_turn",
                    "call_id": runtime_service_call.call_id,
                    "turn_id": turn_id,
                    "source_event_id": event.event_id,
                    "call": compact_runtime_service_call(runtime_service_call),
                    "result": compact_service_result,
                    "warnings": list(envelope_warnings),
                },
            )
            worker_report = report_engagement_agent_runtime_worker_result(
                engagement_id,
                task_id,
                AgentRuntimeWorkerReportRequest(
                    lease_id=request.lease_id,
                    worker_id=request.worker_id or task.worker_kind,
                    holder_id=request.holder_id or request.actor_id,
                    status=projected_report["status"],  # type: ignore[arg-type]
                    summary=projected_report["summary"],
                    next_action=projected_report["next_action"],
                    blockers=projected_report["blockers"],
                    evidence_refs=evidence_ref_ids,
                    artifact_refs=artifact_refs,
                    metrics={
                        **runtime_service_result.metrics,
                        "tool_loop_turn_index": request.turn_index,
                        "tool_call_count": tool_call_count,
                        "proposed_tool_call_count": proposed_tool_call_count,
                        "executed_tool_call_count": executed_tool_call_count,
                        "skipped_tool_call_count": skipped_tool_call_count,
                        "tool_result_envelope_count": len(request.tool_result_envelopes),
                        "evidence_ref_count": len(combined_evidence_refs),
                        "observation_evidence_ref_count": len(observation_evidence_refs),
                        "unresolved_evidence_ref_count": len(unresolved_evidence_refs),
                        "evidence_judgement_count": len(request.evidence_judgements),
                        "reflection_required": reflection_required,
                        "judge_required": judge_required,
                    },
                    release_lease=request.release_lease,
                    actor_id=request.actor_id,
                    metadata={
                        **request.metadata,
                        **projected_report["metadata"],
                        **_compact_host_stage_progress_metadata(host_stage_metadata),
                        "tool_loop_turn_id": turn_id,
                        "tool_loop_execution_id": request.execution_id,
                        "tool_result_envelopes": [envelope.model_dump(mode="json") for envelope in request.tool_result_envelopes],
                        "tool_result_envelope_refs": list(tool_result_refs),
                        "evidence_refs": [ref.model_dump(mode="json") for ref in combined_evidence_refs],
                        "evidence_ref_ids": list(evidence_ref_ids),
                        "observation_evidence_refs": [
                            ref.model_dump(mode="json") for ref in observation_evidence_refs
                        ],
                        "observation_evidence_ref_ids": list(observation_evidence_ref_ids),
                        "unresolved_evidence_ref_ids": list(unresolved_evidence_refs),
                        "evidence_judgements": list(
                            _dedupe_host_stage_evidence_judgements(
                                (
                                    *request.evidence_judgements,
                                    *_dicts_from_any(host_stage_metadata.get("evidence_judgements")),
                                    *_dicts_from_any(projected_report["metadata"].get("evidence_judgements")),
                                )
                            )
                        ),
                        "failure_attribution": request.failure_attribution,
                        "repair_actions": list(projected_repair_actions),
                        "agent_execution_id": runtime_service_call.execution_id,
                        "agent_execution_envelope": compact_execution_envelope,
                        "production_service_handler": compact_service_result,
                        "observation_feedback": runtime_service_result.observation_feedback.model_dump(mode="json")
                        if runtime_service_result.observation_feedback
                        else {},
                        "reflection_required": reflection_required,
                        "judge_required": judge_required,
                    },
                ),
            )
        return AgentToolLoopTurnResponse(
            engagement_id=engagement_id,
            task_id=task_id,
            turn_id=turn_id,
            status=request.status,
            event=event,
            worker_report=worker_report,
            snapshot=current_engagement_agent_runtime(engagement_id),
            tool_result_envelope_refs=tool_result_refs,
            evidence_refs=evidence_ref_ids,
        )
    @app.get(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/tool-loop",
        response_model=AgentToolLoopHistoryResponse,
    )
    def get_agent_runtime_tool_loop_history(
        engagement_id: str,
        task_id: str,
        limit: int = Query(default=50, ge=1, le=500),
    ) -> AgentToolLoopHistoryResponse:
        task = _runtime_task_light_by_id(engagement_id, task_id)
        turns = _agent_tool_loop_turn_records(
            active_store.list_recent_events(engagement_id, limit=2000),
            task_id=task_id,
            limit=limit,
        )
        latest = turns[-1] if turns else None
        return AgentToolLoopHistoryResponse(
            engagement_id=engagement_id,
            task_id=task_id,
            host_run_id=task.host_run_id or "",
            turns=turns,
            latest_turn=latest,
            metrics={
                "turn_count": len(turns),
                "tool_call_count": sum(
                    1
                    for turn in turns
                    for call in turn.tool_calls
                    if str(call.get("status") or "") != "skipped"
                ),
                "proposed_tool_call_count": sum(len(turn.tool_calls) for turn in turns),
                "executed_tool_call_count": sum(
                    1
                    for turn in turns
                    for call in turn.tool_calls
                    if str(call.get("status") or "") in {"called", "completed", "failed"}
                ),
                "skipped_tool_call_count": sum(
                    1
                    for turn in turns
                    for call in turn.tool_calls
                    if str(call.get("status") or "") == "skipped"
                ),
                "tool_result_envelope_count": sum(len(turn.tool_result_envelope_refs) for turn in turns),
                "evidence_ref_count": sum(len(turn.evidence_ref_ids) for turn in turns),
                "observation_evidence_ref_count": sum(len(turn.observation_evidence_ref_ids) for turn in turns),
                "unresolved_evidence_ref_count": sum(len(turn.unresolved_evidence_ref_ids) for turn in turns),
                "reflection_required_count": sum(1 for turn in turns if turn.reflection_required),
                "judge_required_count": sum(1 for turn in turns if turn.judge_required),
                "latest_status": latest.status if latest is not None else "",
            },
        )
    @app.get("/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/plan")
    def get_agent_runtime_task_plan(
        engagement_id: str,
        task_id: str,
    ) -> dict[str, Any]:
        """G45: durable plan ledger for one runtime task.

        Aggregates the task's declared objective/steps, the executed tool-loop
        turns, and the semantic memory snapshots (conclusions/failures/repairs)
        recorded at each terminal or auto-continue segment.
        """

        task = _runtime_task_by_id(engagement_id, task_id)
        events = active_store.list_recent_events(engagement_id, limit=3000)
        turns = _agent_tool_loop_turn_records(events, task_id=task_id, limit=200)
        task_metadata = task.metadata if isinstance(task.metadata, dict) else {}
        snapshots = [
            event
            for event in events
            if event.event_type == "agent_runtime.memory_snapshot_recorded"
            and isinstance(event.payload, dict)
            and str(event.payload.get("task_id") or "") == task_id
        ]
        latest_turn = turns[-1] if turns else None
        return {
            "task_id": task_id,
            "worker_kind": task.worker_kind,
            "agent_role": task.agent_role,
            "node_id": str(task_metadata.get("host_stage_node") or task.worker_kind or ""),
            "status": task.status,
            "objective": task.objective,
            "steps": [
                {
                    "step_id": task_id,
                    "title": task.title,
                    "status": task.status,
                    "next_action": task.next_action,
                    "blockers": list(task.blockers),
                }
            ],
            "progress": {
                "turn_count": len(turns),
                "tool_call_count": sum(
                    1
                    for turn in turns
                    for call in turn.tool_calls
                    if str(call.get("status") or "") != "skipped"
                ),
                "executed_tool_call_count": sum(
                    1
                    for turn in turns
                    for call in turn.tool_calls
                    if str(call.get("status") or "") in {"called", "completed", "failed"}
                ),
                "evidence_ref_count": sum(len(turn.evidence_ref_ids) for turn in turns),
                "latest_status": latest_turn.status if latest_turn is not None else task.status,
                "segment_count": len(snapshots),
            },
            "segments": [
                {
                    "recorded_at": snapshot.created_at.isoformat(),
                    "status": str(snapshot.payload.get("status") or ""),
                    "summary": _compact_event_text(str(snapshot.payload.get("summary") or ""), 800),
                    "next_action": _compact_event_text(str(snapshot.payload.get("next_action") or ""), 600),
                    "failure_attribution": snapshot.payload.get("failure_attribution") or {},
                    "repair_actions": list(snapshot.payload.get("repair_actions") or ()),
                    "evidence_ref_ids": list(snapshot.payload.get("evidence_ref_ids") or ())[:24],
                    "deviation": bool((snapshot.payload.get("plan_progress") or {}).get("deviation")),
                }
                for snapshot in snapshots
            ],
        }
