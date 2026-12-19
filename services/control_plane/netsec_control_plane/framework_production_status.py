"""Production graph-service status and task-generation projections."""

from __future__ import annotations

from typing import Any, Literal

from netsec_agent_framework import AgentGraphServiceCall, NetSecAgentGlobalState
from netsec_v2_contracts import Asset, AssetType, HostRunRecord, HostRunStatus

from .agent_framework_task_projection import _RuntimeTaskSpec, _web_target_batch
from .store import ControlPlaneStore, WebAssessmentRecord


def _prioritized_web_target_ids(
    web_target_ids: tuple[str, ...],
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    cap: int = 24,
) -> tuple[str, ...]:
    """Return a bounded, attention-prioritized subset for LLM Web workers.

    Kept for callers that only need the batch; a caller that hands the batch to a model should
    use :func:`_web_target_batch` instead, because a batch without its remainder leaves the model
    unable to tell "these are the approved Web targets" from "these are the ones the platform
    chose to show me" (measured 2026-09-20).
    """

    kept, _omitted = _web_target_batch(web_target_ids, store, engagement_id, cap=cap)
    return kept


def _runtime_generation_status(
    task_records: tuple[dict[str, Any], ...],
) -> tuple[Literal["completed", "deferred", "blocked", "failed"], tuple[str, ...]]:
    if not task_records:
        return "completed", ()
    statuses = {
        str(record.get("task_id") or ""): str(record.get("status") or "ready")
        .strip()
        .lower()
        for record in task_records
    }
    failed = tuple(
        task_id
        for task_id, status in statuses.items()
        if status in {"failed", "cancelled", "blocked"}
    )
    if failed:
        return "failed", tuple(f"stage1_worker_failed:{task_id}" for task_id in failed)
    if any(status != "completed" for status in statuses.values()):
        return "deferred", ()
    return "completed", ()


def _generation_has_active_tasks(task_records: tuple[dict[str, Any], ...]) -> bool:
    """Return True when any generation task can still be claimed or is running."""

    active_statuses = {"ready", "running", "leased", "claimed", "queued", "started"}
    return any(
        str(record.get("status") or "").strip().lower() in active_statuses
        for record in task_records
    )


def _production_service_status(
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    *,
    approved_assets: tuple[Asset, ...] = (),
    candidate_asset_ids: tuple[str, ...] | None = None,
    web_assessment: WebAssessmentRecord | None = None,
    host_runs: tuple[HostRunRecord, ...] = (),
    specs: tuple[_RuntimeTaskSpec, ...],
    task_records: tuple[dict[str, Any], ...],
) -> tuple[Literal["completed", "deferred", "blocked", "failed"], tuple[str, ...]]:
    fresh_candidate_asset_ids = (
        tuple(global_state.candidate_asset_ids)
        if candidate_asset_ids is None
        else tuple(candidate_asset_ids)
    )
    fresh_approved_asset_count = len(approved_assets)
    if call.node_id == "scope_confirmation" and not global_state.scope_snapshot_id:
        return "blocked", ("scope_snapshot_missing",)
    if call.node_id == "web_asset_discovery" and not task_records:
        return (
            "completed"
            if (fresh_candidate_asset_ids or fresh_approved_asset_count)
            else "deferred"
        ), ()
    if call.node_id == "web_asset_discovery":
        status, failures = _runtime_generation_status(task_records)
        if status != "completed" and not _generation_has_active_tasks(task_records):
            # The deterministic passive-discovery bootstrap already ingested
            # candidate assets; a terminal-but-failed LLM generation must not
            # stall the pipeline behind enrichment that already happened.
            if fresh_candidate_asset_ids or fresh_approved_asset_count:
                return "completed", ()
        return status, failures
    if call.node_id == "asset_review":
        return ("completed" if not fresh_candidate_asset_ids else "deferred"), ()
    if call.node_id == "enumerate" and not task_records:
        if not global_state.web_assessment_id:
            return "deferred", ()
        assessed_ids = (
            set(web_assessment.asset_ids) if web_assessment is not None else set()
        )
        unmeasured_asset_ids = tuple(
            asset.asset_id
            for asset in approved_assets
            if asset.asset_type
            in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
            and asset.asset_id not in assessed_ids
        )
        return ("completed" if not unmeasured_asset_ids else "deferred"), ()
    if call.node_id == "enumerate":
        # Knowledge retrieval, skill loading and attack correlation are
        # best-effort context enrichment for the Web generation.  After their
        # own retry budget is exhausted they must not keep the node deferred
        # forever: the Web worker still has forced skills and its own
        # observations.  Only the actual assessment lanes gate completion.
        gating_records = tuple(
            record
            for record in task_records
            if record.get("worker_kind")
            not in {"knowledge_retriever", "skill_loader", "attack_correlator"}
        )
        status, failures = _runtime_generation_status(gating_records)
        if global_state.web_assessment_id:
            # An active LLM generation still owns the node; never complete
            # past running workers just because deterministic coverage exists.
            if _generation_has_active_tasks(gating_records):
                return (
                    status if status in {"failed", "blocked"} else "deferred"
                ), failures
            # A deterministic probe may already have recorded a target-bound
            # assessment (the safety net behind this node).  The node is only
            # complete when every approved Web/domain asset has been measured
            # (successful coverage or a recorded no-response attempt); assets
            # that were never attempted keep the node active so the
            # deterministic bootstrap keeps making progress.  Terminal-but-
            # failed LLM workers no longer force completion on their own.
            assessed_ids = (
                set(web_assessment.asset_ids) if web_assessment is not None else set()
            )
            # `attempted` only means the probe started; it must not count as
            # measured.  Counting it here let the graph advance to
            # target_selection before the assessment landed, silently dropping
            # every URL from the Web branch handoff.
            unmeasured_asset_ids = tuple(
                asset.asset_id
                for asset in approved_assets
                if asset.asset_type
                in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
                and asset.asset_id not in assessed_ids
            )
            if not unmeasured_asset_ids:
                return "completed", ()
            # No LLM generation is running and coverage is still incomplete;
            # stay on this node and let the deterministic bootstrap converge it.
            return "deferred", ()
        return status, failures
    if call.node_id == "stage1_summary":
        # The attack-correlator generation is an enrichment lane, not a
        # Stage 1 completion gate: the operator summary must be produced as
        # soon as Web coverage and safe validation are finished.  Worker
        # failures remain visible in the summary payload and audit trail.
        return "completed", ()
    if call.node_id == "decide":
        if global_state.selected_target_ids and not global_state.host_run_ids:
            # A terminal host_handoff failure must surface as a blocked/failed
            # node instead of a forever-deferred one.  The operator can retry
            # the handoff task from the task center once the cause is fixed.
            handoff_records = tuple(
                record
                for record in task_records
                if record.get("worker_kind") == "host_handoff"
            )
            if any(
                str(record.get("status") or "").strip().lower()
                in {"failed", "blocked", "cancelled"}
                for record in handoff_records
            ):
                failed_ids = tuple(
                    str(record.get("task_id") or "")
                    for record in handoff_records
                    if str(record.get("status") or "").strip().lower()
                    in {"failed", "blocked", "cancelled"}
                )
                return "failed", tuple(
                    f"stage2_handoff_failed:{task_id}" for task_id in failed_ids
                )
            return "deferred", ("host_runs_not_prepared_for_selected_targets",)
        return "completed", ()
    if call.node_id == "prove":
        if any(spec.blockers for spec in specs):
            return "deferred", tuple(
                blocker for spec in specs for blocker in spec.blockers
            )
        host_run_count = len(global_state.host_run_ids)
        running_host_run_count = sum(
            1
            for run in host_runs
            if run.status
            in {HostRunStatus.PREPARED, HostRunStatus.QUEUED, HostRunStatus.RUNNING}
        )
        terminal_host_run_count = sum(
            1
            for run in host_runs
            if run.status
            in {
                HostRunStatus.SUCCEEDED,
                HostRunStatus.BUDGET_EXHAUSTED,
                HostRunStatus.FAILED,
                HostRunStatus.CANCELLED,
            }
        )
        host_runs_terminal = bool(
            host_run_count > 0
            and running_host_run_count == 0
            and terminal_host_run_count >= host_run_count
        )
        return ("completed" if host_runs_terminal else "deferred"), ()
    if call.node_id == "verify":
        return ("completed" if specs else "deferred"), ()
    if call.node_id == "skill_distiller":
        return ("completed" if specs else "deferred"), ()
    return "completed", ()


def _production_service_notes(
    call: AgentGraphServiceCall,
    *,
    created_task_ids: tuple[str, ...],
    reused_task_ids: tuple[str, ...],
) -> tuple[str, ...]:
    if created_task_ids:
        return (
            f"Production service handler materialized {len(created_task_ids)} Runtime task(s) for {call.node_id}.",
            "Workers own tool execution; LangGraph owns durable orchestration, checkpoints and Human-in-the-Loop state.",
        )
    if reused_task_ids:
        return (
            f"Production service handler reused {len(reused_task_ids)} existing Runtime task(s) for {call.node_id}.",
            "No duplicate task was created because the graph-service fact fingerprint is unchanged.",
        )
    return (
        f"Production service handler recorded {call.node_id} without materializing a new Runtime task.",
    )
