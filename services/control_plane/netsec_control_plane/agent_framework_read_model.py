from __future__ import annotations

from __future__ import annotations


import hashlib






import json


from collections import Counter




from datetime import datetime


from typing import Any, Literal




from pydantic import BaseModel, ConfigDict, Field




from netsec_agent_framework import (
    AgentGraphRunResponse,
    NetSecAgentGlobalState,
)


from netsec_v2_contracts import (
    AgentEvent,
    ApprovalDecision,
    ApprovalDecisionType,
    Asset,
    EvidenceReference,
    HostRunRecord,
    WebSurface,
)








from .event_emitter import emit_control_plane_event




from .host_evidence import collect_evidence_refs








from .stage2_readiness import stage2_web_coverage_missing_assets




from .store import ControlPlaneStore, EngagementRecord, WebAssessmentRecord


class EngagementAgentGraphRunHistoryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    event_id: str
    backend: str
    status: str
    dry_run: bool = True
    graph_runtime_mode: str = ""
    graph_runtime_trace: dict[str, Any] = Field(default_factory=dict)
    source_sha256: str = ""
    initial_state_sha256: str = ""
    final_state_sha256: str = ""
    current_node: str = ""
    current_phase: str = ""
    next_action: str = ""
    checkpoint_ids: tuple[str, ...] = Field(default_factory=tuple)
    pending_interrupt_ids: tuple[str, ...] = Field(default_factory=tuple)
    node_run_count: int = 0
    checkpoint_count: int = 0
    created_at: datetime
    actor: str
    reason: str = ""
    state_summary: dict[str, Any] = Field(default_factory=dict)
    final_state: NetSecAgentGlobalState | None = None


class EngagementAgentGraphRunHistoryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.engagement_agent_graph_run_history/1"] = "netsec.engagement_agent_graph_run_history/1"
    engagement_id: str
    runs: tuple[EngagementAgentGraphRunHistoryRecord, ...] = Field(default_factory=tuple)
    latest_run: EngagementAgentGraphRunHistoryRecord | None = None
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)


def build_engagement_agent_graph_run_history(
    *,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
    limit: int = 20,
) -> EngagementAgentGraphRunHistoryResponse:
    run_event_types = {"agent_framework.graph_dry_run", "agent_framework.graph_run"}
    runs = tuple(_history_record_from_event(event) for event in events if event.event_type in run_event_types)
    runs = tuple(record for record in runs if record is not None)
    runs = tuple(sorted(runs, key=lambda record: (record.created_at, record.event_id), reverse=True)[:limit])
    latest = runs[0] if runs else None
    return EngagementAgentGraphRunHistoryResponse(
        engagement_id=engagement_id,
        runs=runs,
        latest_run=latest,
        metrics={
            "run_count": len(runs),
            "interrupted_count": sum(1 for run in runs if run.status == "interrupted"),
            "blocked_count": sum(1 for run in runs if run.status == "blocked"),
            "completed_count": sum(1 for run in runs if run.status == "completed"),
            "latest_run_id": latest.run_id if latest else "",
            "latest_pending_interrupt_count": len(latest.pending_interrupt_ids) if latest else 0,
        },
    )


def _freeze_mission_coverage_once(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    graph_run: AgentGraphRunResponse,
    event_type: str,
) -> None:
    """Write one mission-coverage snapshot when a graph run stops for good.

    Once per (mission, graph run): a second tick must not add a second snapshot, because two
    snapshots of one fact is the same defect as two ledgers.  Dry runs and resumable statuses
    (interrupted / blocked) do not freeze anything -- those missions are still working.
    """

    from .obligation_runtime import MISSION_COVERAGE_EVENT, mission_coverage_payload

    if event_type != "agent_framework.graph_run" or graph_run.dry_run:
        return
    if str(graph_run.status) not in {"completed", "failed"}:
        return
    mission_id = str(graph_run.final_state.mission_id or "").strip()
    graph_run_id = str(graph_run.final_state.graph_run_id or "").strip()
    if not mission_id:
        return
    events = tuple(store.list_events(engagement_id))
    already = any(
        str(getattr(event, "event_type", "") or "") == MISSION_COVERAGE_EVENT
        and str(getattr(event, "mission_id", "") or "") == mission_id
        and str((getattr(event, "payload", None) or {}).get("graph_run_id") or "") == graph_run_id
        for event in events
    )
    if already:
        return
    emit_control_plane_event(store,
        engagement_id,
        event_type=MISSION_COVERAGE_EVENT,
        actor="control_plane",
        mission_id=mission_id,
        graph_run_id=graph_run_id or None,
        payload=mission_coverage_payload(
            engagement_id=engagement_id,
            mission_id=mission_id,
            graph_run_id=graph_run_id,
            graph_run_status=str(graph_run.status),
            events=events,
        ),
    )


def build_engagement_agent_graph_run_history_from_store(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    limit: int = 20,
) -> EngagementAgentGraphRunHistoryResponse:
    store.get_engagement(engagement_id)
    return build_engagement_agent_graph_run_history(
        engagement_id=engagement_id,
        events=store.list_events(engagement_id),
        limit=limit,
    )


def _latest_selected_target_ids(
    approvals: tuple[ApprovalDecision, ...],
    events: tuple[AgentEvent, ...],
) -> tuple[str, ...]:
    for decision in reversed(approvals):
        if decision.decision_type is ApprovalDecisionType.SELECT_TARGETS:
            return tuple(_strings(decision.payload.get("asset_ids")))
    for event in reversed(events):
        if event.event_type == "targets.selected":
            return tuple(_strings(event.payload.get("asset_ids")))
    return ()


def _durable_selected_target_ids(
    global_state: NetSecAgentGlobalState,
    store: ControlPlaneStore,
) -> tuple[str, ...]:
    """Prefer graph state, then fall back to durable control-plane events."""
    if global_state.selected_target_ids:
        return tuple(global_state.selected_target_ids)
    return _latest_selected_target_ids((), store.list_events(global_state.engagement_id))


def _latest_operator_intake_plan_payload(events: tuple[AgentEvent, ...]) -> dict[str, Any]:
    for event in reversed(events):
        if event.event_type != "operator_intake.committed" or not isinstance(event.payload, dict):
            continue
        plan = event.payload.get("plan")
        if isinstance(plan, dict):
            return plan
    return {}


def _operator_intake_route_payload(plan: dict[str, Any]) -> dict[str, Any]:
    route = plan.get("intake_route") if isinstance(plan, dict) else None
    return dict(route) if isinstance(route, dict) else {}


def _history_record_from_event(event: AgentEvent) -> EngagementAgentGraphRunHistoryRecord | None:
    payload = event.payload if isinstance(event.payload, dict) else {}
    run_id = str(payload.get("run_id") or "").strip()
    if not run_id:
        return None
    raw_state = payload.get("final_state")
    final_state: NetSecAgentGlobalState | None = None
    if isinstance(raw_state, dict):
        try:
            final_state = NetSecAgentGlobalState.model_validate(raw_state)
        except Exception:
            final_state = None
    return EngagementAgentGraphRunHistoryRecord(
        run_id=run_id,
        event_id=event.event_id,
        backend=str(payload.get("backend") or ""),
        status=str(payload.get("status") or ""),
        dry_run=bool(payload.get("dry_run", True)),
        graph_runtime_mode=str(payload.get("graph_runtime_mode") or _dict(payload.get("state_summary")).get("graph_runtime_mode") or ""),
        graph_runtime_trace=payload.get("graph_runtime_trace") if isinstance(payload.get("graph_runtime_trace"), dict) else {},
        source_sha256=str(payload.get("source_sha256") or ""),
        initial_state_sha256=str(payload.get("initial_state_sha256") or ""),
        final_state_sha256=str(payload.get("final_state_sha256") or ""),
        current_node=str(payload.get("current_node") or ""),
        current_phase=str(payload.get("current_phase") or ""),
        next_action=str(payload.get("next_action") or ""),
        checkpoint_ids=tuple(_strings(payload.get("checkpoint_ids"))),
        pending_interrupt_ids=tuple(_strings(payload.get("pending_interrupt_ids"))),
        node_run_count=len(payload.get("node_runs") or []) if isinstance(payload.get("node_runs"), list) else 0,
        checkpoint_count=len(payload.get("checkpoints") or []) if isinstance(payload.get("checkpoints"), list) else len(_strings(payload.get("checkpoint_ids"))),
        created_at=event.created_at,
        actor=event.actor,
        reason=str(payload.get("reason") or ""),
        state_summary=payload.get("state_summary") if isinstance(payload.get("state_summary"), dict) else {},
        final_state=final_state,
    )


def _all_evidence_refs(
    assessment: WebAssessmentRecord | None,
    events: tuple[AgentEvent, ...],
) -> tuple[EvidenceReference, ...]:
    assessment_refs: list[EvidenceReference] = []
    if assessment is not None:
        assessment_refs.extend(assessment.evidence_refs)
        assessment_refs.extend(assessment.web_surface.screenshots)
        for observation in assessment.web_surface.service_observations:
            assessment_refs.extend(observation.evidence_refs)
        for relation in assessment.relations:
            assessment_refs.extend(relation.evidence_refs)
        for finding in assessment.candidate_findings:
            assessment_refs.extend(finding.evidence_refs)
    refs = list(collect_evidence_refs(assessment_refs=tuple(assessment_refs), host_events=events))
    for event in events:
        refs.extend(event.evidence_refs)
    unique: dict[str, EvidenceReference] = {}
    for ref in refs:
        unique[ref.evidence_id] = ref
    return tuple(sorted(unique.values(), key=lambda ref: (ref.observed_at, ref.evidence_id)))


def _extract_skill_refs(events: tuple[AgentEvent, ...], host_runs: tuple[HostRunRecord, ...]) -> tuple[str, ...]:
    refs: list[str] = []
    for run in host_runs:
        refs.extend(run.handoff.skill_refs)
    latest_selection = next(
        (event for event in reversed(events) if event.event_type == "agent_context.skills_selected"),
        None,
    )
    if latest_selection is not None:
        payload = latest_selection.payload if isinstance(latest_selection.payload, dict) else {}
        refs.extend(_strings(payload.get("skill_refs")))
        return _dedupe_tuple(ref for ref in refs if ref)
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        refs.extend(_strings(payload.get("loaded_skill_refs")))
    return _dedupe_tuple(ref for ref in refs if ref)


def _extract_knowledge_refs(events: tuple[AgentEvent, ...], assessment: WebAssessmentRecord | None) -> tuple[str, ...]:
    refs: list[str] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        refs.extend(_strings(payload.get("knowledge_refs")))
        refs.extend(_strings(payload.get("knowledge_source_ids")))
        refs.extend(_strings(payload.get("imported_source_ids")))
        refs.extend(_strings(payload.get("source_ids")))
        for key in ("knowledge_ref", "source_id"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                refs.append(value.strip())
        hits = payload.get("knowledge_hits")
        if isinstance(hits, list):
            refs.extend(_source_ids_from_knowledge_hits(hits))
    if assessment is not None:
        for finding in assessment.candidate_findings:
            refs.extend(_strings(_model_dump(finding).get("knowledge_refs")))
    return _dedupe_tuple(ref for ref in refs if ref)


def _source_ids_from_knowledge_hits(hits: list[Any]) -> list[str]:
    source_ids: list[str] = []
    for item in hits:
        if not isinstance(item, dict):
            continue
        source = item.get("source") if isinstance(item.get("source"), dict) else {}
        citation = item.get("citation") if isinstance(item.get("citation"), dict) else {}
        for value in (source.get("source_id"), citation.get("source_id"), item.get("source_id")):
            if isinstance(value, str) and value.strip():
                source_ids.append(value.strip())
    return source_ids


def _tool_manifest_hashes(events: tuple[AgentEvent, ...], host_runs: tuple[HostRunRecord, ...]) -> tuple[str, ...]:
    hashes: list[str] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        for key in ("tool_runtime_manifest_hash", "manifest_hash", "tool_manifest_hash"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                hashes.append(value.strip())
        manifest = payload.get("tool_runtime_manifest")
        if isinstance(manifest, dict):
            value = manifest.get("manifest_hash")
            if isinstance(value, str) and value.strip():
                hashes.append(value.strip())
    for run in host_runs:
        metadata = _model_dump(run).get("metadata")
        if isinstance(metadata, dict):
            value = metadata.get("tool_runtime_manifest_hash")
            if isinstance(value, str) and value.strip():
                hashes.append(value.strip())
    return _dedupe_tuple(hashes)


def _operator_intent(explicit_goal: str, events: tuple[AgentEvent, ...], engagement: EngagementRecord) -> str:
    if explicit_goal.strip():
        return explicit_goal.strip()
    for event in reversed(events):
        if event.event_type == "operator_intake.committed":
            payload = event.payload if isinstance(event.payload, dict) else {}
            for key in ("operator_message", "normalized_goal", "message"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
    roots = ", ".join(engagement.scope_snapshot.allowed_roots)
    return f"Continue authorized NetSec V2 engagement for {roots}."


def _stage1_discovery_attempted(events: tuple[AgentEvent, ...]) -> bool:
    """Has Stage 1 already tried deterministic passive discovery?

    Used to guarantee discovery runs before Web surface assessment *without*
    creating a loop when discovery cannot run (tools missing, dry-run, ...).
    """

    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        if event_type in {
            "passive_discovery.completed",
            "passive_discovery.bootstrap_completed",
            "passive_discovery.bootstrap_failed",
        }:
            return True
        if event_type == "agent_framework.service_handler_executed":
            payload = getattr(event, "payload", None)
            node_id = str((payload or {}).get("node_id") or "") if isinstance(payload, dict) else ""
            if node_id == "web_asset_discovery":
                return True
    return False


def _intake_start_phase(events: tuple[AgentEvent, ...]) -> str:
    """The intake route the run was launched with ('' when unknown)."""

    for event in reversed(events):
        if str(getattr(event, "event_type", "") or "") != "operator_intake.committed":
            continue
        payload = getattr(event, "payload", None)
        if isinstance(payload, dict):
            return str(payload.get("start_phase") or "").strip()
    return ""


def _derive_current_node_and_phase(**kwargs: Any) -> tuple[str, str]:
    """Derive the graph entry.

    A generic "pull back to the earliest unfinished predecessor" guard was tried
    here and removed: it assumed a node without an
    ``agent_framework.service_handler_executed`` event never ran, which is false
    for a reconstructed/checkpointed state or an engagement created before the
    node existed -- it pulled a legitimate Host-stage state back to
    ``web_asset_discovery`` (three framework tests caught it).  The real defect
    is narrower and is handled inside the derivation: a Web engagement with
    approved-but-unmeasured assets short-circuits to ``web_surface_assessment``
    and never fires the passive-discovery bootstrap, so discovery is required
    once, bounded by a recorded attempt.
    """

    return _derive_current_node_and_phase_raw(**kwargs)


def _derive_current_node_and_phase_raw(
    *,
    candidate_asset_ids: tuple[str, ...],
    approved_asset_ids: tuple[str, ...],
    approved_unmeasured_ids: tuple[str, ...] = (),
    stage2_ready_asset_ids: tuple[str, ...],
    selected_target_ids: tuple[str, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    evidence_refs: tuple[EvidenceReference, ...],
    events: tuple[AgentEvent, ...],
) -> tuple[str, str]:
    if host_runs:
        if evidence_refs and all(
            run.status.value
            in {"succeeded", "budget_exhausted", "failed", "cancelled"}
            for run in host_runs
        ):
            return "evidence_judge", "evidence_judge"
        return "host_pentest", "host_pentest"
    if selected_target_ids:
        return "decide", "stage2_handoff"
    if candidate_asset_ids:
        ownership_status = graph_worker_generation_status(
            events,
            worker_kind="dns_ownership",
            target_asset_ids=_dedupe_tuple((*candidate_asset_ids, *approved_asset_ids)),
        )
        if ownership_status != "completed":
            return "enumerate", "asset_discovery"
        return "enumerate", "asset_review"
    # Stage 1 completes only when every approved Web/domain asset has been
    # measured (successful coverage or a recorded no-response attempt).
    # Direct IP/service readiness must NOT shortcut this: a URL asset that is
    # still unmeasured would otherwise be dropped from target selection and
    # the Web branch would never run.
    if approved_asset_ids and approved_unmeasured_ids:
        # Discovery must run before Web surface assessment.  The deterministic
        # passive-discovery bootstrap is only fired from the
        # ``web_asset_discovery`` node, so short-circuiting straight here meant
        # subfinder/amass never ran for a URL scope and every ownership
        # criterion stayed empty (recorded: r1/r4 emitted no
        # ``passive_discovery.completed`` at all, and the ASM ownership gate
        # could only report "skipped").  Bounded on purpose: once a discovery
        # pass or a ``web_asset_discovery`` attempt is on record we fall
        # through, so a scope where discovery cannot run still progresses
        # instead of looping on the node.
        if not _stage1_discovery_attempted(events):
            return "enumerate", "asset_discovery"
        return "enumerate", "web_surface_assessment"
    if assessment is not None:
        return "decide", "stage1_summary"
    if approved_asset_ids:
        if stage2_ready_asset_ids:
            return "decide", "stage2_handoff"
        if _stage1_discovery_generation_status(events) != "completed":
            # Auto-approval of the intake seed root must not skip discovery:
            # a fresh engagement still needs the passive/ownership generation
            # before Web surface assessment can be meaningful.
            return "enumerate", "asset_discovery"
        return "enumerate", "web_surface_assessment"
    if stage2_ready_asset_ids:
        return "decide", "stage2_handoff"
    return "enumerate", "intake"


def _stage1_discovery_generation_status(
    events: tuple[AgentEvent, ...],
) -> str:
    """Project the Stage 1 discovery generation (passive_recon/dns_ownership).

    The approved-asset lane alone cannot distinguish "discovery already ran"
    from "the intake seed was auto-approved before any worker generation was
    materialized".  Tracking both worker kinds together lets a fresh engagement
    resume at discovery while still skipping it on later re-runs.
    """

    statuses: dict[str, str] = {}
    for event in events:
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        if event.event_type == "agent_runtime.task_created":
            task = _dict(payload.get("task"))
            metadata = _dict(task.get("metadata"))
            task_id = str(task.get("task_id") or "").strip()
            if not task_id:
                continue
            if str(metadata.get("source") or "") != "agent_framework_service_handler":
                continue
            if str(task.get("worker_kind") or "") not in {"passive_recon", "dns_ownership"}:
                continue
            statuses[task_id] = str(task.get("status") or "ready").strip().lower()
            continue
        task_id = str(payload.get("task_id") or "").strip()
        if task_id not in statuses:
            continue
        if event.event_type == "agent_runtime.task_leased":
            statuses[task_id] = "running"
        elif event.event_type == "agent_runtime.task_updated":
            update = _dict(payload.get("update"))
            if update.get("status") is not None:
                statuses[task_id] = str(update.get("status") or statuses[task_id]).strip().lower()
        elif event.event_type == "agent_runtime.task_released" and payload.get("status") is not None:
            statuses[task_id] = str(payload.get("status") or statuses[task_id]).strip().lower()
    if not statuses:
        return "missing"
    if any(status in {"failed", "cancelled", "blocked"} for status in statuses.values()):
        return "failed"
    if all(status == "completed" for status in statuses.values()):
        return "completed"
    return "active"


def graph_worker_generation_status(
    events: tuple[AgentEvent, ...],
    *,
    worker_kind: str,
    target_asset_ids: tuple[str, ...],
    metadata_match: dict[str, str] | None = None,
) -> str:
    """Project one graph Worker generation from the authoritative task log.

    Domain facts alone are not enough to choose the next Supervisor node: a
    discovery Worker may already have written candidates while its ownership
    sibling has not run, and a Web Worker may have written an assessment before
    safe validation exists.  This projection prevents those partial facts from
    skipping required Stage 1 generations.
    """

    expected_targets = frozenset(target_asset_ids)
    statuses: dict[str, str] = {}
    for event in events:
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        if event.event_type == "agent_runtime.task_created":
            task = _dict(payload.get("task"))
            metadata = _dict(task.get("metadata"))
            task_id = str(task.get("task_id") or "").strip()
            if not task_id:
                continue
            if str(metadata.get("source") or "") != "agent_framework_service_handler":
                continue
            if str(task.get("worker_kind") or "") != worker_kind:
                continue
            if frozenset(_strings(task.get("target_asset_ids"))) != expected_targets:
                continue
            if metadata_match and any(str(metadata.get(key) or "") != value for key, value in metadata_match.items()):
                continue
            statuses[task_id] = str(task.get("status") or "ready").strip().lower()
            continue
        task_id = str(payload.get("task_id") or "").strip()
        if task_id not in statuses:
            continue
        if event.event_type == "agent_runtime.task_leased":
            statuses[task_id] = "running"
        elif event.event_type == "agent_runtime.task_updated":
            update = _dict(payload.get("update"))
            if update.get("status") is not None:
                statuses[task_id] = str(update.get("status") or statuses[task_id]).strip().lower()
        elif event.event_type == "agent_runtime.task_released" and payload.get("status") is not None:
            statuses[task_id] = str(payload.get("status") or statuses[task_id]).strip().lower()
    if not statuses:
        return "missing"
    if any(status in {"failed", "cancelled", "blocked"} for status in statuses.values()):
        return "failed"
    if all(status == "completed" for status in statuses.values()):
        return "completed"
    return "active"


def _derive_blockers(
    *,
    assets: tuple[Asset, ...],
    approved_asset_ids: tuple[str, ...],
    assessment: WebAssessmentRecord | None,
    selected_target_ids: tuple[str, ...],
    host_runs: tuple[HostRunRecord, ...],
) -> tuple[str, ...]:
    blockers: list[str] = []
    approved_lookup = {asset.asset_id: asset for asset in assets}
    approved_assets = tuple(approved_lookup[asset_id] for asset_id in approved_asset_ids if asset_id in approved_lookup)
    selected_assets = tuple(approved_lookup[asset_id] for asset_id in selected_target_ids if asset_id in approved_lookup)
    missing_assessment = (
        stage2_web_coverage_missing_assets(selected_assets, assessment)
        if selected_assets
        else stage2_web_coverage_missing_assets(approved_assets, assessment)
    )
    # Missing Web coverage is work for the Web Agent, not an Engagement
    # blocker.  It becomes a blocker only after the operator has explicitly
    # selected those Web/domain assets for Stage 2 handoff.
    if missing_assessment and selected_assets:
        blockers.append("approved_assets_missing_web_assessment_coverage")
    return tuple(blockers)


def _next_action_code(
    current_node: str,
    blockers: tuple[str, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
) -> str:
    """The flow's next step, as a code the console phrases.

    This used to return an English sentence ("Run passive discovery and ownership analysis,
    then present discovered assets for review."), which travelled straight onto a Chinese
    screen -- and the console kept a substring table to translate those sentences back, so one
    fact had two implementations and a reworded sentence silently fell through to English
    (ledger C.150).  `flow_state.recommended_actions` already publishes codes (C.53c) and the
    console already names them (`product/flow-messages.ts`); this is the same field's other
    half.  `tests/guard/test_the_flow_next_action_codes_are_named.py` fails when a code this
    function can return is missing from that table.
    """

    if blockers:
        if "approved_assets_missing_web_assessment_coverage" in blockers:
            # "approved assets have no fresh Web assessment" is work for the Web agent: probe
            # them, or hand over explicit IP/service targets.
            return "probe_unmeasured_assets"
    node_actions = {
        "operator_intake": "run_passive_discovery_or_ingest_candidates",
        "scope_confirmation": "confirm_root_scope",
        "asset_review": "review_candidate_assets",
        "web_asset_discovery": "run_passive_discovery_or_ingest_candidates",
        "web_surface_assessment": "probe_unmeasured_assets",
        "stage1_summary": "review_stage1_coverage",
        "evidence_judge": "review_evidence_and_next_steps",
    }
    if current_node in node_actions:
        return node_actions[current_node]
    if current_node == "target_selection":
        return "preview_handoff_and_prepare_host_runs"
    if current_node == "host_pentest":
        running = [run.run_id for run in host_runs if run.status.value == "running"]
        return "monitor_host_runs" if running else "prepare_direct_host_run"
    return "review_report_and_conformance"


def _metrics(
    *,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    approvals: tuple[ApprovalDecision, ...],
    evidence_refs: tuple[EvidenceReference, ...],
    skill_refs: tuple[str, ...],
    knowledge_refs: tuple[str, ...],
    memory_item_count: int,
    retained_memory_item_count: int,
) -> dict[str, int | float | str | bool]:
    status_counts = Counter(asset.status.value for asset in assets)
    host_counts = Counter(run.status.value for run in host_runs)
    web_surface = assessment.web_surface if assessment else None
    return {
        "asset_count": len(assets),
        "candidate_asset_count": status_counts.get("candidate", 0),
        "approved_asset_count": status_counts.get("approved", 0),
        "rejected_asset_count": status_counts.get("rejected", 0),
        "web_assessment_present": assessment is not None,
        "web_url_count": len(web_surface.urls) if web_surface else 0,
        "web_service_observation_count": len(web_surface.service_observations) if web_surface else 0,
        "web_technology_count": len(web_surface.technologies) if web_surface else 0,
        "candidate_finding_count": len(assessment.candidate_findings) if assessment else 0,
        "host_run_count": len(host_runs),
        "running_host_run_count": host_counts.get("running", 0),
        "prepared_host_run_count": host_counts.get("prepared", 0),
        "terminal_host_run_count": sum(
            host_counts.get(status, 0)
            for status in ("succeeded", "budget_exhausted", "failed", "cancelled")
        ),
        "evidence_ref_count": len(evidence_refs),
        "skill_ref_count": len(skill_refs),
        "knowledge_ref_count": len(knowledge_refs),
        "approval_count": len(approvals),
        "event_count": len(events),
        "memory_item_count": memory_item_count,
        "retained_memory_item_count": retained_memory_item_count,
    }


def _warnings(
    *,
    engagement: EngagementRecord,
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    skill_refs: tuple[str, ...],
    knowledge_refs: tuple[str, ...],
    memory_cache_key: str,
) -> tuple[str, ...]:
    warnings: list[str] = []
    if not engagement.scope_snapshot.allowed_roots:
        warnings.append("ScopePolicySnapshot has no allowed roots; graph execution should not proceed.")
    if assessment is not None and not assessment.evidence_refs and not assessment.web_surface.service_observations:
        warnings.append("Web assessment exists but has no evidence references or service observations.")
    if host_runs and not skill_refs:
        warnings.append("Host runs do not have Skill refs; load or select relevant approved Skills before real execution.")
    if host_runs and not knowledge_refs:
        warnings.append("Host runs do not have Knowledge refs yet; refresh RAG context before model-driven execution.")
    if not memory_cache_key:
        warnings.append("Conversation memory cache key is empty; context compression cannot be reused.")
    return tuple(warnings)


def web_assessment_id(assessment: WebAssessmentRecord | None) -> str:
    if assessment is None:
        return ""
    payload = {
        "engagement_id": assessment.engagement_id,
        "asset_ids": list(assessment.asset_ids),
        "updated_at": assessment.updated_at.isoformat(),
        "surface": _web_surface_summary(assessment.web_surface),
        "candidate_findings": [finding.finding_id for finding in assessment.candidate_findings],
        "evidence_ids": [ref.evidence_id for ref in assessment.evidence_refs],
    }
    return f"web-assessment-{_sha256(payload)[:16]}"


def _web_surface_summary(surface: WebSurface | None) -> dict[str, Any]:
    if surface is None:
        return {}
    return {
        "urls": list(surface.urls[:20]),
        "technologies": list(surface.technologies[:20]),
        "services": list(surface.services[:20]),
        "waf": surface.waf,
        "cdn": surface.cdn,
        "observed_path_count": len(surface.observed_paths),
        "api_endpoint_count": len(surface.api_endpoints),
        "admin_interface_count": len(surface.admin_interfaces),
        "login_interface_count": len(surface.login_interfaces),
        "exposure_signal_count": len(surface.exposure_signals),
        "service_observation_count": len(surface.service_observations),
    }


def _source_hash(
    *,
    engagement: EngagementRecord,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    approvals: tuple[ApprovalDecision, ...],
    explicit_goal: str,
    branch_id: str,
) -> str:
    return _sha256(
        {
            "engagement": _model_dump(engagement.scope_snapshot),
            "created_at": engagement.created_at.isoformat(),
            "assets": [_model_dump(asset) for asset in assets],
            "assessment": _model_dump(assessment) if assessment else None,
            "host_runs": [_model_dump(run) for run in host_runs],
            "events": [_event_digest(event) for event in events],
            "approvals": [_model_dump(decision) for decision in approvals],
            "explicit_goal": explicit_goal,
            "branch_id": branch_id,
        }
    )


def _event_digest(event: AgentEvent) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "actor": event.actor,
        "run_id": event.run_id,
        "created_at": event.created_at.isoformat(),
        "payload_sha256": _sha256(event.payload),
        "evidence_ids": [ref.evidence_id for ref in event.evidence_refs],
    }


def _autonomy_mode_for_risk(risk_mode: str) -> str:
    if risk_mode == "open_mode":
        return "lab_expansive"
    if risk_mode == "manual_review":
        return "balanced_verification"
    return "bounded_exploration"


def _skill_name_from_ref(ref: str) -> str:
    return ref.split(":", 1)[-1].strip()


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _dedupe_tuple(values: Any) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return tuple(result)


def _model_dump(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if hasattr(value, "__dict__"):
        return dict(value.__dict__)
    if isinstance(value, dict):
        return value
    return {"value": str(value)}


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _dicts(value: Any) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(item for item in value if isinstance(item, dict))


def _sha256(value: Any) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


