"""Run delivery outcomes and project dossier projection."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    EvaluatorFeedback,
    RunEventType,
    RunStatus,
    TaskSpec,
)

from .runtime_v3_product_models import (
    ProjectCoverageRecord,
    ProjectDeliveryOutcome,
    ProjectDossier,
    ProjectFinding,
    ProjectReportSummary,
    ProjectRunBrief,
)
from .runtime_v3_product_store import RuntimeV3ProductStore
from .runtime_v3_product_utils import stable_id

_TERMINAL_RUN_STATUSES = frozenset(
    {
        RunStatus.SUCCEEDED.value,
        RunStatus.PARTIAL.value,
        RunStatus.FAILED.value,
        RunStatus.CANCELLED.value,
    }
)


def delivery_contract_for_run(
    task: TaskSpec,
    product_store: RuntimeV3ProductStore,
) -> dict[str, Any]:
    raw = task.metadata.get("delivery_contract")
    if isinstance(raw, Mapping):
        return dict(raw)
    session_id = str(task.metadata.get("work_session_id") or "")
    if session_id:
        try:
            session = product_store.get_work_session(session_id)
        except KeyError:
            session = None
        if session is not None and session.delivery_contract is not None:
            return session.delivery_contract.model_dump(mode="json")
    return {}


def build_run_delivery_outcome(
    *,
    run_id: str,
    task: TaskSpec,
    events: tuple[Any, ...],
    product_store: RuntimeV3ProductStore,
) -> ProjectDeliveryOutcome | None:
    feedback: EvaluatorFeedback | None = None
    feedback_sequence = 0
    terminal_event: Any = None
    confirmed_results: list[str] = []
    for event in events:
        if event.event_type is RunEventType.EVALUATOR_FEEDBACK:
            raw = event.payload.get("feedback")
            if isinstance(raw, Mapping):
                try:
                    feedback = EvaluatorFeedback.model_validate(raw)
                    feedback_sequence = event.sequence
                except ValueError:
                    pass
        elif event.event_type is RunEventType.RUN_FINISHED:
            terminal_event = event
        elif event.event_type is RunEventType.OFFICIAL_RESULT_RECORDED:
            raw_finding = event.payload.get("finding")
            if isinstance(raw_finding, Mapping):
                value = str(raw_finding.get("verified_result") or "").strip()
                if value and value not in confirmed_results:
                    confirmed_results.append(value)
    contract = delivery_contract_for_run(task, product_store)
    session_id = str(task.metadata.get("work_session_id") or "")
    session_kind = str(task.metadata.get("source_kind") or "")
    if session_id:
        try:
            session_kind = session_kind or product_store.get_work_session(session_id).kind.value
        except KeyError:
            pass
    raw_answer = str(
        (terminal_event.payload.get("answer") if terminal_event is not None else "")
        or ""
    )
    has_delivery_context = bool(
        contract
        or feedback is not None
        or raw_answer
        or session_kind == "professional_task"
    )
    if not has_delivery_context:
        return None
    status = "unverified"
    terminal_status = str(
        terminal_event.payload.get("status") if terminal_event is not None else ""
    )
    terminal_reason = str(
        terminal_event.payload.get("reason") if terminal_event is not None else ""
    )
    if feedback is not None:
        status = {
            "accepted": "accepted",
            "rejected": "rejected",
            "pending": "pending",
            "unknown": "unknown",
            "unreachable": "unknown",
        }.get(feedback.status, "unknown")
        if (
            feedback.status == "accepted"
            and feedback.receipt is not None
            and feedback.receipt.completion != "complete"
        ):
            status = "pending"
    elif terminal_event is not None:
        if terminal_status == RunStatus.SUCCEEDED.value:
            status = "accepted"
        elif terminal_reason == "evaluator_pending":
            status = "pending"
        elif terminal_status == RunStatus.FAILED.value:
            status = "unknown"
    elif contract.get("evaluator_required"):
        status = "pending"
    verified_answer = bool(
        raw_answer
        and status == "accepted"
        and terminal_event is not None
        and terminal_status == RunStatus.SUCCEEDED.value
        and terminal_reason == "evaluator_accepted"
        and (feedback is None or feedback.status == "accepted")
    )
    answer = raw_answer if verified_answer else ""
    return ProjectDeliveryOutcome(
        run_id=run_id,
        work_session_id=session_id,
        delivery_mode=str(contract.get("verification_mode") or ""),
        adapter_id=str(contract.get("adapter_id") or task.adapter_id or ""),
        status=status,  # type: ignore[arg-type]
        answer_present=bool(raw_answer),
        answer=answer,
        answer_sha256=(
            hashlib.sha256(raw_answer.encode("utf-8")).hexdigest()
            if raw_answer
            else ""
        ),
        confirmed_results=tuple(confirmed_results),
        evaluator_completion=(
            feedback.receipt.completion
            if feedback is not None and feedback.receipt is not None
            else ""
        ),
        completed_count=(
            feedback.receipt.completed_count
            if feedback is not None and feedback.receipt is not None
            else None
        ),
        total_count=(
            feedback.receipt.total_count
            if feedback is not None and feedback.receipt is not None
            else None
        ),
        submission_id=feedback.submission_id if feedback is not None else "",
        score=feedback.score if feedback is not None else None,
        evaluator_message=feedback.message if feedback is not None else "",
        terminal_status=terminal_status,
        terminal_reason=terminal_reason,
        sequence=terminal_event.sequence
        if terminal_event is not None
        else feedback_sequence,
    )


def _dossier(
    *,
    project_id: str,
    briefs: tuple[ProjectRunBrief, ...],
    findings: tuple[ProjectFinding, ...],
    reports: tuple[ProjectReportSummary, ...],
    deliveries: tuple[ProjectDeliveryOutcome, ...],
    coverage: tuple[ProjectCoverageRecord, ...],
) -> ProjectDossier:
    report_by_run = {item.run_id: item for item in reports}
    missing_reports = tuple(
        sorted(
            item.run_id
            for item in briefs
            if item.status in _TERMINAL_RUN_STATUSES
            and report_by_run.get(item.run_id) is not None
            and report_by_run[item.run_id].status != "final"
        )
    )
    pending_delivery = tuple(
        sorted(
            item.run_id
            for item in deliveries
            if item.status in {"pending", "unknown", "unverified"}
        )
    )
    final_report_ids = tuple(
        sorted(item.report_id for item in reports if item.status == "final")
    )
    source_run_ids = tuple(sorted(item.run_id for item in briefs))
    finding_ids = tuple(sorted(item.record_id for item in findings))
    if not briefs and not findings and not reports:
        status = "empty"
    elif (
        briefs
        and not missing_reports
        and not pending_delivery
        and all(item.status in _TERMINAL_RUN_STATUSES for item in briefs)
    ):
        status = "complete"
    else:
        status = "partial"
    dossier_seed = [project_id, source_run_ids, finding_ids, final_report_ids]
    return ProjectDossier(
        dossier_id=stable_id("dossier", dossier_seed),
        project_id=project_id,
        status=status,  # type: ignore[arg-type]
        confirmed_finding_record_ids=finding_ids,
        run_report_ids=final_report_ids,
        source_run_ids=source_run_ids,
        missing_report_run_ids=missing_reports,
        pending_delivery_run_ids=pending_delivery,
        observed_surface_count=len({item.surface for item in coverage}),
    )
