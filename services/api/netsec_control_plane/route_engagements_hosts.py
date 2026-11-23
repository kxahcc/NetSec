from __future__ import annotations

from fastapi import Body, Query
from .event_emitter import emit_control_plane_event
from netsec_v2_contracts import (
    ActionRequest,
    ActionRequestStatus,
    ContractViolation,
    HostRunStatus,
    TargetBinding,
    endpoint_origin,
)
from .host_evidence import (
    HostRunEvidenceSyncResponse,
    collect_host_run_evidence_sync_records,
    find_host_run_evidence_sync_event,
    find_host_run_evidence_sync_record,
    sync_host_run_evidence,
)
from .host_target_session import (
    HOST_TARGET_LOOP_EVENT_TYPES,
    build_initial_host_target_state,
    host_target_event_payload,
    latest_host_target_state,
)
from .app_helpers import (
    _latest_operator_intake_event,
    _operator_intake_plan_from_event,
)
from netsec_agent_framework.host_target_loop import (
    HostTargetLoopState,
    _synchronize_coverage_guidance,
    open_obligation_ids,
    reconcile_host_terminal_outcome,
    settlement_reading,
)
from netsec_agent_framework.host_preflight import build_host_preflight_report
from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger
from .host_report_snapshot import build_host_report_snapshot
from .recovery import build_host_run_recovery_response
from .capability_probe_executor import discover_cookie_jars, discover_credentials

from typing import Any, Mapping
from .app_helpers import (
    _host_run_capability_probe_pass,
    _host_stage_attack_channels,
    _require_configured_model_role,
    _stable_task_id,
    run_endpoint_coverage_closure,
)
from .app_models import (
    HostRunCancelRequest,
    HostRunCancelResponse,
    HostRunEvidenceSyncListResponse,
    HostRunEvidenceSyncRequest,
    HostRunListResponse,
    HostRunRecoveryApiResponse,
    HostRunResumeRequest,
    HostRunResumeResponse,
    HostRunStartRequest,
    HostRunStartResponse,
)


_PARTIAL_COVERAGE_DISPOSITIONS = frozenset(
    {
        "partial_after_deferred_coverage",
        "partial_after_model_finish",
        "partial_after_settlement_contract_repairs",
        "partial_after_settlement_budget",
        "partial_after_coverage_contract_repairs",
        "partial_at_terminal_guard",
    }
)


def _supersede_stage1_obligations_for_terminal_host(
    store: Any,
    *,
    engagement_id: str,
    record: Any,
) -> int:
    """Close Stage-1 questions owned by a terminal Host target session.

    Stage-1 and Host currently use different unit identities for the same URL
    (endpoint-level channel versus method/parameter-level hypothesis).  Without
    this handoff boundary the Host could prove command injection while the
    Stage-1 endpoint/class row remained ``pending`` forever, and the console
    reported both "accepted" and "still running".  Platform closure is
    ``not_attempted`` with an explicit supersession reason; it never authors a
    finding.
    """

    target = str(
        getattr(getattr(getattr(record, "handoff", None), "target", None), "url", "")
        or ""
    )
    target_origin = endpoint_origin(target)
    if not target_origin:
        return 0
    events = tuple(store.list_recent_events(engagement_id, limit=5000))
    from .agent_framework_bridge import (  # noqa: PLC0415
        _experiments_for_obligation,
        _record_obligation_verdict,
    )
    from .obligation_runtime import obligation_ledger_from_events  # noqa: PLC0415
    from .obligations import (  # noqa: PLC0415
        MISSING_SUPERSEDED_BY_HOST_TARGET_LOOP,
        MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED,
    )

    ledger = obligation_ledger_from_events(events)
    closed = 0
    for obligation in ledger.records.values():
        if obligation.terminal or obligation.status != "pending":
            continue
        if obligation.key.domain not in {"recon", "web"}:
            continue
        if endpoint_origin(obligation.key.unit_id) != target_origin:
            continue
        _record_obligation_verdict(
            store=store,
            engagement_id=engagement_id,
            record=obligation,
            experiments=_experiments_for_obligation(
                events,
                obligation.obligation_id,
            ),
            verdict={
                "decided_by": "platform",
                "status": "not_attempted",
                "reason": MISSING_SUPERSEDED_BY_HOST_TARGET_LOOP,
                "missing": [
                    MISSING_SUPERSEDED_BY_HOST_TARGET_LOOP,
                    MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED,
                ],
                "evidence_refs": [],
                "evidence_shape": "",
            },
            actor="host_target_agent",
        )
        closed += 1
    return closed


def _close_terminal_host_endpoint_coverage(
    store: Any,
    *,
    engagement_id: str,
    run_id: str,
    state: HostTargetLoopState | None = None,
) -> dict[str, Any]:
    """Run the bounded endpoint sweep for a terminal target-level Host run."""

    try:
        closure = run_endpoint_coverage_closure(
            store=store,
            engagement_id=engagement_id,
            actor="host_target_agent",
        )
        if state is not None:
            probed_targets = [
                str(target).strip()
                for target in closure.get("probed_targets") or ()
                if str(target).strip()
            ]
            if probed_targets:
                state.visited_endpoints = list(
                    dict.fromkeys((*state.visited_endpoints, *probed_targets))
                )[-4096:]
                store.save_host_target_state(
                    engagement_id,
                    run_id,
                    state.model_dump(mode="json"),
                )
        if int(closure.get("probed_endpoint_count") or 0):
            print(
                f"[host-target-loop] terminal endpoint closure probed "
                f"{closure['probed_endpoint_count']} endpoint(s) for {run_id}",
                flush=True,
            )
        return dict(closure)
    except Exception as exc:  # noqa: BLE001 - completion remains authoritative
        print(
            f"[host-target-loop] terminal endpoint coverage closure failed for "
            f"{run_id}: {type(exc).__name__}: {exc}",
            flush=True,
        )
        return {"probed_endpoint_count": 0, "error": type(exc).__name__}


def _terminal_snapshot_requires_refresh(
    endpoint_closure: Mapping[str, Any] | None,
) -> bool:
    """A terminal sweep that adds visited state also invalidates the snapshot."""

    return bool(
        endpoint_closure
        and int(endpoint_closure.get("probed_endpoint_count") or 0)
    )



def register_engagement_host_routes(
    app: Any,
    *,
    _cancel_host_runtime_tasks: Any,
    _enqueue_report_writer: Any,
    _ensure_host_mission_control_records: Any,
    _inherit_host_mission_context: Any,
    _initialize_prepared_host_graph: Any,
    active_host_scheduler: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_store: Any,
    active_model_config_store: Any,
    active_settings: Any,
    active_skill_registry: Any,
    active_store: Any,
    execution_core_registry: Any,
    store: Any,
) -> None:
    @app.get(
        "/engagements/{engagement_id}/host-runs/{run_id}/target-loop/state"
    )
    def get_host_target_loop_state(
        engagement_id: str,
        run_id: str,
        compact: bool = Query(default=False),
    ) -> dict[str, Any]:
        record = active_store.get_host_run(engagement_id, run_id)
        stored = active_store.get_host_target_state(engagement_id, run_id)
        state = (
            HostTargetLoopState.model_validate(dict(stored))
            if isinstance(stored, Mapping)
            else None
        )
        source = "target_state"
        if state is None:
            events = active_store.list_recent_events(
                engagement_id,
                limit=128,
                event_type_prefix="host.",
            )
            state = latest_host_target_state(
                events,
                engagement_id=engagement_id,
                run_id=run_id,
            )
            source = "event_checkpoint"
        if state is None:
            intake_plan = _operator_intake_plan_from_event(
                _latest_operator_intake_event(
                    active_store.list_events(engagement_id)
                )
            )
            intake_task = (
                {"metadata": dict(intake_plan.agent_context_defaults)}
                if intake_plan is not None
                else None
            )
            state = build_initial_host_target_state(record, task=intake_task)
            source = "handoff"
        # Read APIs return a normalized projection without mutating the stored
        # checkpoint: old context controls/tool paths and stale hypothesis
        # snapshots must not reappear in the cockpit.
        state = state.model_copy(deep=True)
        _synchronize_coverage_guidance(state)
        state_payload = state.model_dump(mode="json")
        state_payload["preflight"] = build_host_preflight_report(
            state,
            strict=bool(state.budget.get("preflight_strict", False)),
        ).model_dump(mode="json")
        canonical_ledger = build_canonical_domain_ledger(state)
        state_payload["domain_ledger"] = canonical_ledger.model_dump(mode="json")
        report_snapshot = build_host_report_snapshot(state, canonical_ledger)
        state_payload["report_snapshot"] = report_snapshot.model_dump(mode="json")
        if compact:
            # Console projections need gate, budget and coverage readings, not
            # transcripts/evidence bodies. The full state remains available by
            # omitting ``compact`` for recovery and diagnosis views.
            state_payload = {
                key: state_payload.get(key)
                for key in (
                    "engagement_id",
                    "mission_id",
                    "host_run_id",
                    "target",
                    "scope_snapshot_id",
                    "risk_mode",
                    "phase_label",
                    "turn_index",
                    "loop_condition",
                    "terminal_status",
                    "budget",
                    "preflight",
                    "model_usage",
                    "pending_gate",
                    "coverage_gaps",
                    "coverage_debt",
                    "domain_verdicts",
                    "domain_findings",
                    "tool_usage",
                    "domain_ledger",
                    "report_snapshot",
                )
            }
            state_payload["domain_ledger"] = canonical_ledger.summary()
            state_payload["report_snapshot"] = report_snapshot.model_dump(mode="json")
            state_payload["evidence_ref_count"] = len(state.evidence_refs)
            state_payload["hypothesis_count"] = len(state.hypotheses)
            state_payload["obligation_count"] = len(state.obligations)
            state_payload["input_point_count"] = len(state.input_points)
            state_payload["discovered_endpoint_count"] = len(
                state.discovered_endpoints
            )
        return {
            "schema_version": "netsec.host_target_loop_state/1",
            "engagement_id": engagement_id,
            "run_id": run_id,
            "source": source,
            "state": state_payload,
        }

    @app.post(
        "/engagements/{engagement_id}/host-runs/{run_id}/target-loop:checkpoint"
    )
    def checkpoint_host_target_loop_state(
        engagement_id: str,
        run_id: str,
        payload: dict[str, Any] = Body(...),
    ) -> dict[str, Any]:
        record = active_store.get_host_run(engagement_id, run_id)
        node_id = str(payload.get("node_id") or "").strip()
        if node_id not in HOST_TARGET_LOOP_EVENT_TYPES:
            raise ContractViolation(f"unknown Host target loop transition {node_id!r}")
        record_terminal = record.status.value in {
            "succeeded",
            "budget_exhausted",
            "failed",
            "cancelled",
        }
        state = HostTargetLoopState.model_validate(payload.get("state") or {})
        if state.engagement_id != engagement_id or state.host_run_id != run_id:
            raise ContractViolation(
                "Host target loop checkpoint identity does not match its Host run"
            )
        event_type = HOST_TARGET_LOOP_EVENT_TYPES[node_id]
        event_payload = host_target_event_payload(
            state,
            node_id=node_id,
            include_state=False,
        )
        duplicate = next(
            (
                existing
                for existing in reversed(
                    active_store.list_events_by_types(
                        engagement_id,
                        (event_type,),
                    )
                )
                if str((existing.payload or {}).get("host_run_id") or "")
                == run_id
                and str((existing.payload or {}).get("transition") or "")
                == node_id
                and str((existing.payload or {}).get("state_sha") or "")
                == event_payload["state_sha"]
            ),
            None,
        )
        if duplicate is not None:
            active_store.save_host_target_state(
                engagement_id,
                run_id,
                state.model_dump(mode="json"),
            )
            return {
                "schema_version": "netsec.host_target_loop_checkpoint/1",
                "engagement_id": engagement_id,
                "run_id": run_id,
                "event_id": duplicate.event_id,
                "event_type": duplicate.event_type,
                "state": state.model_dump(mode="json"),
                "idempotent_replay": True,
            }
        if record_terminal:
            raise ContractViolation(
                f"host run {run_id} is terminal: {record.status.value}"
            )
        if node_id in {
            "finish",
            "budget_exhausted",
            "contract_repair_exhausted",
            "cancelled",
        }:
            if node_id == "finish" and open_obligation_ids(state):
                raise ContractViolation(
                    "Host target loop has open required obligations"
                )
        active_store.save_host_target_state(
            engagement_id,
            run_id,
            state.model_dump(mode="json"),
        )
        if node_id == "human_gate" and state.pending_gate:
            action_request_id = (
                f"action_request.host-target."
                f"{engagement_id}.{run_id}.{state.turn_index}"
            )
            already_created = any(
                existing.event_type == "action_request.created"
                and str(
                    (existing.payload.get("action_request") or {}).get(
                        "action_request_id"
                    )
                    if isinstance(existing.payload.get("action_request"), dict)
                    else ""
                )
                == action_request_id
                for existing in active_store.list_events(engagement_id)
            )
            if not already_created:
                target = record.handoff.target
                action_request = ActionRequest(
                    action_request_id=action_request_id,
                    engagement_id=engagement_id,
                    mission_id=state.mission_id or record.mission_id,
                    conversation_id=record.conversation_id,
                    graph_run_id=record.graph_run_id,
                    host_run_id=run_id,
                    gate_type=str(
                        state.pending_gate.get("gate_type")
                        or "host_target_loop_gate"
                    ),
                    risk="operator_gate",
                    title=str(
                        state.pending_gate.get("title")
                        or "Review Host target action"
                    ),
                    proposed_action=str(
                        state.pending_gate.get("reason")
                        or state.pending_gate.get("proposed_action")
                        or "The Host target Agent requires an operator decision."
                    ),
                    target=TargetBinding(
                        asset_id=target.asset_id,
                        domain=target.host,
                        ip=target.ip,
                        url=target.url,
                        service=target.service,
                        port=target.port,
                        run_id=run_id,
                    ),
                    status=ActionRequestStatus.WAITING_USER,
                    resume_payload={
                        "graph_kind": "host_target_loop",
                        "host_run_id": run_id,
                        "turn_index": state.turn_index,
                        "decision_options": ["approve", "reject"],
                        "pending_gate": dict(state.pending_gate),
                    },
                )
                emit_control_plane_event(
                    active_store,
                    engagement_id,
                    event_type="action_request.created",
                    actor="host_target_agent",
                    run_id=run_id,
                    mission_id=action_request.mission_id,
                    conversation_id=action_request.conversation_id,
                    graph_run_id=action_request.graph_run_id,
                    payload={"action_request": action_request.model_dump(mode="json")},
                )
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type=event_type,
            actor="host_target_agent",
            payload=event_payload,
            run_id=run_id,
            mission_id=state.mission_id or record.mission_id,
            conversation_id=record.conversation_id,
            graph_run_id=record.graph_run_id,
        )
        task_status = "running"
        next_action = "continue_host_target_agent_loop"
        if state.loop_condition == "waiting_subagent":
            task_status = "waiting_agent"
            next_action = "wait_for_subagent_result"
        elif node_id == "human_gate":
            task_status = "waiting_user"
            next_action = "review_host_target_gate"
        elif node_id in {
            "finish",
            "cancelled",
            "budget_exhausted",
            "contract_repair_exhausted",
        }:
            # The transition checkpoint runs before the worker's final audit
            # turn.  Keep the runtime task writable until that row has landed;
            # closing it here made the final write fail with
            # ``task_completed: worker writes are closed``.
            task_status = "running"
            next_action = {
                "finish": "finalize_host_target_loop",
                "cancelled": "record_host_target_cancellation",
                "budget_exhausted": "record_host_target_budget_stop",
                "contract_repair_exhausted": "inspect_host_target_contract_exhaustion",
            }[node_id]
        task_id = _stable_task_id("host_target", engagement_id, run_id, "run_agent")
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor="host_target_agent",
            payload={
                "task_id": task_id,
                "update": {
                    "status": task_status,
                    "phase": state.phase_label,
                    "next_action": next_action,
                    "metadata": {
                        "host_target_loop": True,
                        "host_target_checkpoint_event_id": event.event_id,
                        "host_target_turn_index": state.turn_index,
                        "host_target_phase_label": state.phase_label,
                        "host_target_open_obligation_ids": list(
                            open_obligation_ids(state)
                        )[:64],
                        "host_target_model_usage": dict(state.model_usage),
                    },
                },
            },
            run_id=run_id,
            mission_id=state.mission_id or record.mission_id,
            conversation_id=record.conversation_id,
            graph_run_id=record.graph_run_id,
        )
        return {
            "schema_version": "netsec.host_target_loop_checkpoint/1",
            "engagement_id": engagement_id,
            "run_id": run_id,
            "event_id": event.event_id,
            "event_type": event_type,
            "state": state.model_dump(mode="json"),
            "idempotent_replay": False,
        }

    @app.post(
        "/engagements/{engagement_id}/host-runs/{run_id}/target-loop:complete"
    )
    def complete_host_target_loop(
        engagement_id: str,
        run_id: str,
        payload: dict[str, Any] = Body(...),
    ) -> dict[str, Any]:
        record = active_store.get_host_run(engagement_id, run_id)
        if record.status.value in {
            "succeeded",
            "budget_exhausted",
            "failed",
            "cancelled",
        }:
            # Completion is idempotent across a worker/control-plane crash:
            # the run may already be terminal while evidence sync or report
            # enqueue never happened.  Both operations are content/idempotency
            # keyed, so repairing that partial terminal state is safe.
            try:
                _supersede_stage1_obligations_for_terminal_host(
                    active_store,
                    engagement_id=engagement_id,
                    record=record,
                )
            except Exception as exc:  # noqa: BLE001 - completion remains authoritative
                print(
                    f"[host-target-loop] Stage-1 obligation handoff failed for "
                    f"{run_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )
            stored_terminal_state = active_store.get_host_target_state(
                engagement_id,
                run_id,
            )
            stored_terminal_status = (
                str(stored_terminal_state.get("terminal_status") or "")
                if isinstance(stored_terminal_state, Mapping)
                else ""
            )
            if record.status.value in {
                "succeeded",
                "budget_exhausted",
            } or stored_terminal_status == "contract_repair_exhausted":
                _close_terminal_host_endpoint_coverage(
                    active_store,
                    engagement_id=engagement_id,
                    run_id=run_id,
                    state=(
                        HostTargetLoopState.model_validate(dict(stored_terminal_state))
                        if isinstance(stored_terminal_state, Mapping)
                        else None
                    ),
                )
            try:
                recovery = build_host_run_recovery_response(
                    engagement_id,
                    record,
                    events=active_store.list_events(engagement_id),
                )
                sync_host_run_evidence(
                    active_store,
                    engagement_id,
                    record,
                    actor="host_target_agent",
                    recovery=recovery,
                )
            except Exception as exc:  # noqa: BLE001
                print(
                    f"[host-target-loop] terminal evidence sync failed for "
                    f"{run_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )
            _enqueue_report_writer(
                engagement_id,
                actor_id="host_target_agent",
            )
            return {
                "engagement_id": engagement_id,
                "run_id": run_id,
                "status": record.status.value,
                "already_terminal": True,
            }
        loop_status = str(payload.get("status") or "").strip()
        state = HostTargetLoopState.model_validate(payload.get("state") or {})
        original_terminal_status = state.terminal_status
        if state.engagement_id != engagement_id or state.host_run_id != run_id:
            raise ContractViolation(
                "Host target loop completion identity does not match its Host run"
            )
        state = reconcile_host_terminal_outcome(
            state,
            worker_status=loop_status,
            reason=str(payload.get("reason") or ""),
        )
        state_reconciled = state.terminal_status != original_terminal_status
        if loop_status == "finished" and state.terminal_status != "finished":
            raise ContractViolation("Host target loop cannot finish from a non-terminal state")
        coverage_disposition = str(
            state.budget.get("coverage_disposition") or ""
        ).strip()
        if bool(state.budget.get("settlement_model_partial_finish")):
            # A model-authored partial finish may have passed through an older
            # finish-node projection that labelled all residual debt as low
            # value. Canonicalize it before lifecycle completion so the Host
            # run, report and UI expose the same truthful blocking/deferred mix.
            state.budget["coverage_disposition"] = "partial_after_model_finish"
            state.budget["completion_mode"] = "truthful_partial_finish"
            coverage_disposition = "partial_after_model_finish"
        if (
            loop_status == "finished"
            and coverage_disposition.startswith("partial_")
            and coverage_disposition not in _PARTIAL_COVERAGE_DISPOSITIONS
        ):
            raise ContractViolation(
                "Host target loop has an unknown partial coverage disposition "
                f"{coverage_disposition!r}"
            )
        partial_coverage = coverage_disposition in _PARTIAL_COVERAGE_DISPOSITIONS
        settlement = settlement_reading(state)
        truthful_partial_finish = bool(
            partial_coverage
            and (
                state.budget.get("settlement_model_partial_finish")
                or state.budget.get("settlement_contract_repair_partial_finish")
                or (
                    coverage_disposition == "partial_after_deferred_coverage"
                    and settlement["safe_to_finish"]
                )
            )
        )
        if loop_status == "finished" and partial_coverage and not truthful_partial_finish:
            raise ContractViolation(
                "Host target loop cannot finish with a partial coverage disposition; "
                "report budget_exhausted instead"
            )
        if (
            loop_status == "finished"
            and settlement["open_obligation_ids"]
            and not bool(state.budget.get("settlement_model_partial_finish"))
        ):
            raise ContractViolation("Host target loop has open required obligations")
        if (
            loop_status == "finished"
            and not truthful_partial_finish
            and not settlement["complete"]
        ):
            raise ContractViolation(
                "Host target loop cannot finish with unresolved coverage obligations"
            )
        outcome = {
            "finished": HostRunStatus.SUCCEEDED,
            "budget_exhausted": HostRunStatus.BUDGET_EXHAUSTED,
            "contract_repair_exhausted": HostRunStatus.FAILED,
            "failed": HostRunStatus.FAILED,
            "cancelled": HostRunStatus.CANCELLED,
        }.get(loop_status)
        if outcome is None:
            raise ContractViolation(
                f"Host target loop has no terminal completion status {loop_status!r}"
            )
        active_store.save_host_target_state(
            engagement_id,
            run_id,
            state.model_dump(mode="json"),
        )
        # Freeze the complete canonical ledger on the terminal callback.  The
        # final workboard event may omit finding/verdict/debt rows for size, and
        # a failure can occur before the graph reaches its ``finish`` node.  A
        # terminal reader must not have to infer which earlier verify event was
        # the last complete projection.
        terminal_ledger = build_canonical_domain_ledger(state)
        terminal_snapshot = build_host_report_snapshot(state, terminal_ledger)
        emit_control_plane_event(
            active_store,
            engagement_id,
            event_type="host.report.snapshot_recorded",
            actor="host_target_agent",
            run_id=run_id,
            mission_id=state.mission_id or record.mission_id,
            conversation_id=record.conversation_id,
            graph_run_id=record.graph_run_id,
            payload={
                "schema_version": "netsec.host_terminal_report_snapshot/1",
                "host_run_id": run_id,
                "turn_index": state.turn_index,
                "terminal_status": state.terminal_status,
                "completion_status": loop_status,
                "report_snapshot": terminal_snapshot.model_dump(mode="json"),
            },
        )
        updated = active_host_scheduler.complete_host_run(
            engagement_id,
            run_id,
            actor="host_target_agent",
            message=str(payload.get("reason") or f"Host target loop {loop_status}"),
            metadata={
                "turn_index": state.turn_index,
                "model_usage": dict(state.model_usage),
                "open_obligation_ids": list(open_obligation_ids(state)),
                "host_terminal_status": state.terminal_status,
                "host_terminal_reason": str(
                    state.budget.get("terminal_reason")
                    or state.budget.get("exhausted_reason")
                    or payload.get("reason")
                    or loop_status
                ),
                "coverage_disposition": coverage_disposition,
                "partial_coverage": partial_coverage,
                "truthful_partial_finish": truthful_partial_finish,
                "completion_mode": str(
                    state.budget.get("completion_mode") or ""
                ),
            },
            outcome=outcome,
        )
        endpoint_closure: dict[str, Any] = {}
        if loop_status in {
            "finished",
            "budget_exhausted",
            "contract_repair_exhausted",
        }:
            # Publish the terminal run before the bounded endpoint sweep. The
            # sweep can take minutes on a real target and previously made an
            # already-decided Host loop appear to remain `running`/`waiting_user`.
            # It still completes before evidence sync/report creation.
            try:
                endpoint_closure = _close_terminal_host_endpoint_coverage(
                    active_store,
                    engagement_id=engagement_id,
                    run_id=run_id,
                    state=state,
                )
            except Exception as exc:  # noqa: BLE001 - terminal completion is authoritative
                print(
                    f"[host-target-loop] terminal endpoint coverage failed for "
                    f"{run_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )
        endpoint_snapshot_changed = _terminal_snapshot_requires_refresh(
            endpoint_closure
        )
        if state_reconciled or endpoint_snapshot_changed:
            reconciled_payload = host_target_event_payload(
                state,
                node_id="finish",
                include_state=False,
            )
            reconciled_payload.update(
                {
                    "completion_status": loop_status,
                    "completion_reconciled": state_reconciled,
                    "snapshot_reconciled": endpoint_snapshot_changed,
                    "endpoint_closure": endpoint_closure,
                    "previous_terminal_status": original_terminal_status,
                }
            )
            emit_control_plane_event(
                active_store,
                engagement_id,
                # A Host session has one terminal event identity. The reason
                # for termination belongs in completion_status, not in a
                # second event family that projections and reporting do not
                # share.
                event_type="host.session.finished",
                actor="host_target_agent",
                payload=reconciled_payload,
                run_id=run_id,
                mission_id=state.mission_id or updated.mission_id,
                conversation_id=updated.conversation_id,
                graph_run_id=updated.graph_run_id,
            )
        try:
            _supersede_stage1_obligations_for_terminal_host(
                active_store,
                engagement_id=engagement_id,
                record=updated,
            )
        except Exception as exc:  # noqa: BLE001 - terminal completion remains authoritative
            print(
                f"[host-target-loop] Stage-1 obligation handoff failed for "
                f"{run_id}: {type(exc).__name__}: {exc}",
                flush=True,
            )
        try:
            recovery = build_host_run_recovery_response(
                engagement_id,
                updated,
                events=active_store.list_events(engagement_id),
            )
            sync_host_run_evidence(
                active_store,
                engagement_id,
                updated,
                actor="host_target_agent",
                recovery=recovery,
            )
        except Exception as exc:  # noqa: BLE001 - completion remains authoritative
            print(
                f"[host-target-loop] evidence sync failed for {run_id}: "
                f"{type(exc).__name__}: {exc}",
                flush=True,
            )
        _enqueue_report_writer(
            engagement_id,
            actor_id="host_target_agent",
        )
        return {
            "engagement_id": engagement_id,
            "run_id": run_id,
            "status": updated.status.value,
            "already_terminal": False,
        }

    @app.get("/engagements/{engagement_id}/host-runs/evidence-syncs", response_model=HostRunEvidenceSyncListResponse)
    def list_host_evidence_syncs(engagement_id: str, run_id: str | None = None) -> HostRunEvidenceSyncListResponse:
        active_store.get_engagement(engagement_id)
        syncs = collect_host_run_evidence_sync_records(active_store.list_events(engagement_id))
        if run_id:
            syncs = tuple(sync for sync in syncs if sync.run_id == run_id)
        latest_sync = syncs[0] if syncs else None
        return HostRunEvidenceSyncListResponse(
            engagement_id=engagement_id,
            run_id=run_id,
            syncs=syncs,
            latest_sync=latest_sync,
            metrics={
                "sync_count": len(syncs),
                "run_count": len({sync.run_id for sync in syncs}),
                "evidence_ref_count": sum(sync.evidence_ref_count for sync in syncs),
                "artifact_count": sum(sync.artifact_count for sync in syncs),
                "raw_artifact_count": sum(sync.raw_artifact_count for sync in syncs),
                "support_artifact_count": sum(sync.support_artifact_count for sync in syncs),
                "latest_sync_at": latest_sync.synced_at.isoformat() if latest_sync else "",
            },
        )
    @app.get(
        "/engagements/{engagement_id}/host-runs/evidence-syncs/{sync_id}",
        response_model=HostRunEvidenceSyncResponse,
    )
    def get_host_evidence_sync(engagement_id: str, sync_id: str) -> HostRunEvidenceSyncResponse:
        active_store.get_engagement(engagement_id)
        events = active_store.list_events(engagement_id)
        sync = find_host_run_evidence_sync_record(events, sync_id)
        if sync is None:
            raise ContractViolation(f"unknown host evidence sync {sync_id}")
        event = find_host_run_evidence_sync_event(events, sync_id)
        if event is None:
            raise ContractViolation(f"host evidence sync {sync_id} is missing its source event")
        record = active_store.get_host_run(engagement_id, sync.run_id)
        try:
            recovery = build_host_run_recovery_response(engagement_id, record, events=events)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        return HostRunEvidenceSyncResponse(
            engagement_id=engagement_id,
            host_run=record,
            recovery=recovery,
            sync=sync,
            event=event,
        )
    @app.post("/engagements/{engagement_id}/host-runs/{run_id}:run-capability-probes", response_model=dict)
    def run_host_run_capability_probes(
        engagement_id: str,
        run_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        force: bool = Query(False),
    ) -> dict:
        """Run bounded system-side class probes (weak_session / dom_xss /
        setup_unauth) against the host run's channels and append their
        evidence into the engagement event stream for report confirmation."""
        host_run = active_store.get_host_run(engagement_id, run_id)
        events = tuple(store.list_events(engagement_id))
        probed, appended = _host_run_capability_probe_pass(
            store=active_store,
            engagement_id=engagement_id,
            host_run=host_run,
            events=events,
            actor_id=actor_id,
            force=force,
            allow_system_execution=True,
        )
        channels = _host_stage_attack_channels(host_run, events, store=active_store)
        return {
            "engagement_id": engagement_id,
            "run_id": run_id,
            "probed": probed,
            "appended_event_count": len(appended),
            "appended_event_ids": [ev.event_id for ev in appended],
            "debug": {
                "channel_count": len(channels),
                "channels": [
                    {
                        "finding_id": ch.get("finding_id"),
                        "title": str(ch.get("title"))[:80],
                        "category": ch.get("category"),
                        "url": ch.get("url"),
                    }
                    for ch in channels[:30]
                ],
                "credentials": list(discover_credentials(events))[:3],
                "cookie_jars": list(discover_cookie_jars(events))[:8],
                "base_url": str(getattr(getattr(host_run, "handoff", None), "target", None) and host_run.handoff.target.url or ""),
            },
        }
    @app.get("/engagements/{engagement_id}/host-runs", response_model=HostRunListResponse)
    def list_host_runs(engagement_id: str) -> HostRunListResponse:
        return HostRunListResponse(host_runs=active_store.list_host_runs(engagement_id))

    @app.post("/engagements/{engagement_id}/host-runs/{run_id}:start", response_model=HostRunStartResponse)
    def start_host_run(
        engagement_id: str,
        run_id: str,
        request: HostRunStartRequest,
    ) -> HostRunStartResponse:
        record = active_store.get_host_run(engagement_id, run_id)
        if record.status.value == "prepared":
            _require_configured_model_role(
                active_model_config_store,
                "host_pentest",
                operation="starting the Host Agent runtime",
            )
            record = _initialize_prepared_host_graph(
                record,
                actor_id=request.actor_id,
                reason="activate_host_mission_graph",
                start_runtime=True,
            )
        return HostRunStartResponse(engagement_id=engagement_id, host_run=record)
    @app.post("/engagements/{engagement_id}/host-runs/{run_id}:cancel", response_model=HostRunCancelResponse)
    def cancel_host_run(
        engagement_id: str,
        run_id: str,
        request: HostRunCancelRequest,
    ) -> HostRunCancelResponse:
        record = active_host_scheduler.cancel_host_run(
            engagement_id,
            run_id,
            actor=request.actor_id,
            reason=request.reason,
            terminate_process=request.terminate_process,
        )
        execution_core_registry.cancel(
            run_id,
            reason=request.reason or "operator cancelled Host run",
        )
        _cancel_host_runtime_tasks(
            record,
            actor_id=request.actor_id,
            reason=request.reason,
        )
        _enqueue_report_writer(engagement_id, actor_id=request.actor_id)
        return HostRunCancelResponse(engagement_id=engagement_id, host_run=record)
    @app.post("/engagements/{engagement_id}/host-runs/{run_id}:prepare-resume", response_model=HostRunResumeResponse)
    def prepare_resume_host_run(
        engagement_id: str,
        run_id: str,
        request: HostRunResumeRequest,
    ) -> HostRunResumeResponse:
        record = active_host_scheduler.prepare_resume_host_run(
            engagement_id,
            run_id,
            checkpoint=request.checkpoint,
            actor=request.actor_id,
        )
        record = _initialize_prepared_host_graph(
            record,
            actor_id=request.actor_id,
            reason="resume_host_mission_from_checkpoint",
        )
        recovery = build_host_run_recovery_response(
            engagement_id,
            record,
            events=active_store.list_events(engagement_id),
        )
        return HostRunResumeResponse(engagement_id=engagement_id, host_run=record, recovery=recovery)
    @app.post("/engagements/{engagement_id}/host-runs/{run_id}:sync-evidence", response_model=HostRunEvidenceSyncResponse)
    def sync_host_run_evidence_route(
        engagement_id: str,
        run_id: str,
        request: HostRunEvidenceSyncRequest,
    ) -> HostRunEvidenceSyncResponse:
        record = active_store.get_host_run(engagement_id, run_id)
        try:
            recovery = build_host_run_recovery_response(
                engagement_id,
                record,
                events=active_store.list_events(engagement_id),
            )
            return sync_host_run_evidence(
                active_store,
                engagement_id,
                record,
                actor=request.actor_id,
                recovery=recovery,
            )
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
    @app.get("/engagements/{engagement_id}/host-runs/{run_id}/recovery", response_model=HostRunRecoveryApiResponse)
    def get_host_run_recovery(engagement_id: str, run_id: str) -> HostRunRecoveryApiResponse:
        record = active_store.get_host_run(engagement_id, run_id)
        recovery = build_host_run_recovery_response(
            engagement_id,
            record,
            events=active_store.list_events(engagement_id),
        )
        return HostRunRecoveryApiResponse(engagement_id=engagement_id, recovery=recovery)
