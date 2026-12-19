from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import AgentEvent


ReportLifecycleStatus = Literal["live_summary", "draft", "in_review", "final", "superseded", "deleted"]
PERSISTED_REPORT_STATUSES: tuple[ReportLifecycleStatus, ...] = (
    "draft",
    "in_review",
    "final",
    "superseded",
    "deleted",
)
REPORT_LIFECYCLE_EVENT_TYPES = frozenset(
    {
        "report.draft_created",
        "report.review_submitted",
        "report.finalized",
        "report.superseded",
        "report.deleted",
    }
)


class ReportLifecycleRevision(BaseModel):
    """Append-only product metadata for one persisted report revision."""

    model_config = ConfigDict(extra="forbid")

    document_id: str
    report_id: str
    engagement_id: str
    mission_id: str = ""
    conversation_id: str = ""
    revision: int = Field(ge=1)
    status: ReportLifecycleStatus
    response_language: Literal["zh-CN", "en-US"] = "en-US"
    title: str
    source_report_id: str
    source_sha256: str
    markdown_sha256: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    created_by: str = "operator"
    submitted_at: datetime | None = None
    submitted_by: str = ""
    reviewed_at: datetime | None = None
    reviewed_by: str = ""
    finalized_at: datetime | None = None
    deleted_at: datetime | None = None
    deleted_by: str = ""
    review_notes: str = ""
    supersedes_report_id: str = ""
    superseded_by: str = ""


class ReportLifecycleListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    mission_id: str = ""
    conversation_id: str = ""
    revisions: tuple[ReportLifecycleRevision, ...] = Field(default_factory=tuple)
    latest: ReportLifecycleRevision | None = None
    latest_final: ReportLifecycleRevision | None = None


def mission_projection_from_project_report(
    project: ReportLifecycleListResponse,
    *,
    mission_id: str,
    conversation_id: str,
) -> ReportLifecycleListResponse:
    """Expose a project deliverable as mission-visible without duplicating it.

    Project-level Report Writer revisions carry the authored ``mission_id`` even
    when the mission-specific document id has no revisions. Task Center and the
    Host report tab should read that authoritative deliverable instead of
    showing "not generated" beside an existing project report.
    """

    revisions = tuple(
        revision
        for revision in project.revisions
        if revision.mission_id == mission_id and revision.deleted_at is None
    )
    latest = max(revisions, key=lambda row: row.created_at, default=None)
    latest_final = max(
        (row for row in revisions if row.status == "final"),
        key=lambda row: row.created_at,
        default=None,
    )
    return ReportLifecycleListResponse(
        engagement_id=project.engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        revisions=revisions,
        latest=latest,
        latest_final=latest_final,
    )


class ReportDraftRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    note: str = Field(default="", max_length=2000)
    response_language: Literal["zh-CN", "en-US"] = "en-US"
    conversation_id: str = Field(default="", max_length=180)
    report_kind: Literal["results", "audit"] = "results"


class ReportReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    note: str = Field(default="", max_length=4000)


def report_document_id(
    engagement_id: str,
    mission_id: str = "",
    conversation_id: str = "",
    response_language: str = "en-US",
    report_kind: str = "results",
) -> str:
    scope = f"{engagement_id}\n{mission_id}\n{conversation_id}\n{response_language}\n{report_kind}".encode("utf-8")
    return f"reportdoc_{hashlib.sha256(scope).hexdigest()[:20]}"


def report_revision_id(document_id: str, revision: int) -> str:
    return f"{document_id}:r{revision}"


def project_report_lifecycle(
    events: tuple[AgentEvent, ...],
    *,
    engagement_id: str,
    mission_id: str = "",
    conversation_id: str = "",
    document_id: str = "",
) -> ReportLifecycleListResponse:
    """Project the report lifecycle from durable append-only control-plane events."""

    latest_by_report: dict[str, ReportLifecycleRevision] = {}
    latest_nonempty_by_report: dict[str, ReportLifecycleRevision] = {}
    latest_has_body: dict[str, bool] = {}
    for event in events:
        if event.event_type not in REPORT_LIFECYCLE_EVENT_TYPES:
            continue
        payload = event.payload.get("lifecycle")
        if not isinstance(payload, dict):
            continue
        try:
            revision = ReportLifecycleRevision.model_validate(payload)
        except Exception:
            continue
        event_created_at = getattr(event, "created_at", None)
        if isinstance(event_created_at, datetime):
            revision_created_at = revision.created_at
            if event_created_at.tzinfo is None:
                event_created_at = event_created_at.replace(tzinfo=timezone.utc)
            if revision_created_at.tzinfo is None:
                revision_created_at = revision_created_at.replace(tzinfo=timezone.utc)
            if (revision_created_at - event_created_at).total_seconds() > 300:
                revision = revision.model_copy(update={"created_at": event_created_at})
        if revision.engagement_id != engagement_id:
            continue
        if mission_id and revision.mission_id != mission_id:
            continue
        if conversation_id and revision.conversation_id != conversation_id:
            continue
        if document_id and revision.document_id != document_id:
            continue
        latest_by_report[revision.report_id] = revision
        report_body = event.payload.get("report")
        latest_has_body[revision.report_id] = bool(
            isinstance(report_body, dict)
            and str(report_body.get("markdown") or "").strip()
        )
        if (
            isinstance(report_body, dict)
            and str(report_body.get("markdown") or "").strip()
        ):
            latest_nonempty_by_report[revision.report_id] = revision
    for report_id, revision in list(latest_by_report.items()):
        nonempty = latest_nonempty_by_report.get(report_id)
        if nonempty is not None and not latest_has_body.get(report_id, False):
            latest_by_report[report_id] = revision.model_copy(
                update={"markdown_sha256": nonempty.markdown_sha256}
            )
    revisions = tuple(
        sorted(
            latest_by_report.values(),
            key=lambda item: (item.revision, item.created_at, item.report_id),
            reverse=True,
        )
    )
    active = tuple(item for item in revisions if item.status not in {"superseded", "deleted"})
    latest = active[0] if active else (revisions[0] if revisions else None)
    latest_final = next((item for item in revisions if item.status == "final"), None)
    return ReportLifecycleListResponse(
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        revisions=revisions,
        latest=latest,
        latest_final=latest_final,
    )


def lifecycle_report_payload(events: tuple[AgentEvent, ...], report_id: str) -> dict[str, Any] | None:
    """Return the latest immutable report snapshot carried by lifecycle events.

    Lifecycle events are not all born equal: ``report.draft_created`` and the
    review transitions embed the immutable report under ``payload["report"]``,
    while a transition that only flips status may carry the lifecycle metadata
    alone.  The first version returned ``None`` on the *newest* event for the
    report id, so a metadata-only event made a perfectly persisted report read
    as ``unknown persisted report`` (r22 logged exactly that as
    ``host_report_persist_failed``).  Walk newest-to-oldest until a snapshot is
    found instead of stopping at the first metadata-only event.
    """

    first_snapshot: dict[str, Any] | None = None
    for event in reversed(events):
        if event.event_type not in REPORT_LIFECYCLE_EVENT_TYPES:
            continue
        lifecycle = event.payload.get("lifecycle")
        if not isinstance(lifecycle, dict) or str(lifecycle.get("report_id") or "") != report_id:
            continue
        report = event.payload.get("report")
        if isinstance(report, dict):
            snapshot = dict(report)
            generated_at = snapshot.get("generated_at")
            if isinstance(generated_at, str) and generated_at:
                try:
                    parsed = datetime.fromisoformat(
                        generated_at.replace("Z", "+00:00")
                    )
                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=timezone.utc)
                    event_created_at = getattr(event, "created_at", None)
                    if isinstance(event_created_at, datetime):
                        if event_created_at.tzinfo is None:
                            event_created_at = event_created_at.replace(
                                tzinfo=timezone.utc
                            )
                        if (parsed - event_created_at).total_seconds() > 300:
                            snapshot["generated_at"] = event_created_at.isoformat()
                except ValueError:
                    pass
            if str(snapshot.get("markdown") or "").strip():
                return snapshot
            if first_snapshot is None:
                first_snapshot = snapshot
    return first_snapshot


def lifecycle_event_type(status: ReportLifecycleStatus) -> str:
    return {
        "draft": "report.draft_created",
        "in_review": "report.review_submitted",
        "final": "report.finalized",
        "superseded": "report.superseded",
        "deleted": "report.deleted",
    }.get(status, "report.live_summary")
