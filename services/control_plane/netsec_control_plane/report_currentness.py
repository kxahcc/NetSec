from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .report_lifecycle import REPORT_LIFECYCLE_EVENT_TYPES
from .reporting import EngagementReportResponse


def _report_snapshot_event_id(
    events: Iterable[Any],
    *,
    report_id: str,
) -> str:
    """Return the latest event that created the report's content snapshot.

    Lifecycle review transitions can arrive after evidence has changed, so the
    anchor has to be the content event, not "the newest event carrying this
    report id".  ``report.draft_created`` is the only lifecycle projection event
    that creates or refreshes report content; older persisted forms may only
    carry the snapshot under ``payload.report``, which is the fallback.
    """

    fallback = ""
    for event in reversed(tuple(events)):
        if str(getattr(event, "event_type", "") or "") not in REPORT_LIFECYCLE_EVENT_TYPES:
            continue
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        lifecycle = payload.get("lifecycle")
        if not isinstance(lifecycle, dict):
            continue
        if str(lifecycle.get("report_id") or "") != report_id:
            continue
        if not isinstance(payload.get("report"), dict):
            continue
        event_id = str(getattr(event, "event_id", "") or "")
        if not fallback:
            fallback = event_id
        if str(getattr(event, "event_type", "") or "") == "report.draft_created":
            return event_id
    return fallback


def _is_report_maintenance_event(event: Any) -> bool:
    """Whether an event was written by the report writer rather than the run."""

    event_type = str(getattr(event, "event_type", "") or "")
    if event_type == "agent_runtime.worker_pool_configured":
        # The daemon settles the pool after the report writer finishes. This is
        # operation of the report itself, not new target evidence.
        return True
    if event_type.startswith(
        ("report.", "agent_runtime.report_", "agent_runtime.host_report_")
    ):
        return True
    payload = getattr(event, "payload", None)
    if not isinstance(payload, dict):
        return False
    metadata = payload.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    task = payload.get("task")
    task = task if isinstance(task, dict) else {}
    task_metadata = task.get("metadata")
    task_metadata = task_metadata if isinstance(task_metadata, dict) else {}
    return (
        str(payload.get("worker_kind") or "") == "report_writer"
        or str(metadata.get("worker_kind") or "") == "report_writer"
        or str(task.get("worker_kind") or "") == "report_writer"
        or bool(task_metadata.get("report_writer"))
        or str(payload.get("task_id") or "").startswith("task.report.writer.")
        or str(task.get("task_id") or "").startswith("task.report.writer.")
    )


def with_report_currentness(
    active_store: Any,
    report: EngagementReportResponse,
    *,
    lifecycle_events: Iterable[Any] | None = None,
) -> EngagementReportResponse:
    """Read report freshness from append order, not mixed wall clocks.

    Persisted events can contain both UTC and local-clock values for the same
    append stream.  Comparing a report's ``generated_at`` with every later
    timestamp therefore marked a current report stale when an older sequence
    row carried a local-clock timestamp.  The lifecycle event id is a stable
    sequence anchor; the store's id-cursor read then asks the only question the
    product needs: did the ledger learn anything after this snapshot?
    """

    events = lifecycle_events
    if events is None:
        read_by_types = getattr(active_store, "list_events_by_types", None)
        events = (
            read_by_types(
                report.engagement_id,
                tuple(REPORT_LIFECYCLE_EVENT_TYPES),
            )
            if callable(read_by_types)
            else ()
        )
    anchor_event_id = _report_snapshot_event_id(events, report_id=report.report_id)
    read_after_event = getattr(active_store, "list_events_after", None)
    if anchor_event_id and callable(read_after_event):
        currentness_events = read_after_event(
            report.engagement_id,
            after_event_id=anchor_event_id,
            limit=5000,
        )
    else:
        # Live summaries and legacy snapshots have no persisted lifecycle
        # anchor.  Keep the bounded timestamp fallback for those read paths.
        read_after_time = getattr(active_store, "list_events_after_created_at", None)
        currentness_events = (
            read_after_time(
                report.engagement_id,
                created_at=report.generated_at,
                limit=5000,
            )
            if callable(read_after_time)
            else (
                event
                for event in active_store.list_events(report.engagement_id)
                if event.created_at > report.generated_at
            )
        )
    is_current = not any(
        not _is_report_maintenance_event(event) for event in currentness_events
    )
    return report.model_copy(update={"is_source_current": is_current})
