from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from .report_lifecycle import (
    ReportLifecycleRevision,
    ReportLifecycleStatus,
    report_revision_id,
)
from .reporting_models import EngagementReportResponse


_NARRATIVE_HEADING_RE = re.compile(r"^(#{1,6})(\s+)", re.MULTILINE)


def normalize_narrative_headings(text: str, *, base_level: int = 3) -> str:
    """Demote a model-written narrative's headings under the report's own level.

    The template renders the narrative beneath ``## 漏洞总述``.  When the model
    wrote its own ``# 执行摘要`` / ``# 漏洞概览``, the finished document carried two
    competing top-level structures (r11: ``## 执行摘要`` immediately followed by
    ``# 执行摘要``).  Headings are only ever *demoted*: a narrative that already
    uses deeper levels is left alone.
    """

    body = str(text or "")
    levels = [len(match.group(1)) for match in _NARRATIVE_HEADING_RE.finditer(body)]
    if not levels:
        return body
    offset = base_level - min(levels)
    if offset <= 0:
        return body

    def _shift(match: re.Match[str]) -> str:
        level = min(6, len(match.group(1)) + offset)
        return "#" * level + match.group(2)

    return _NARRATIVE_HEADING_RE.sub(_shift, body)

def create_report_draft(
    report: EngagementReportResponse,
    *,
    revision: int,
    actor_id: str,
    note: str = "",
    supersedes_report_id: str = "",
) -> tuple[EngagementReportResponse, ReportLifecycleRevision]:
    """Freeze a live summary as an auditable draft revision."""

    created_at = datetime.now(timezone.utc)
    source_report_id = report.report_id
    report_id = report_revision_id(report.document_id, revision)
    watermark = (
        f"> **草稿 · 第 {revision} 版** — 本文档尚未完成审核，不应视为最终结论。"
        if report.response_language == "zh-CN"
        else f"> **Draft · revision {revision}** — This document has not completed review and is not a final conclusion."
    )
    # A revision with no model-authored body has no document to watermark: the watermark on
    # its own became a file the export served as the deliverable (96 characters, no body),
    # while "there is no body yet" already has a name of its own -- the console's
    # "报告正文尚未生成" and the export's "报告尚未生成".  So the watermark is only prepended
    # to a body that exists.
    body = str(report.markdown or "")
    markdown = f"{watermark}\n\n{body}".strip() if body.strip() else ""
    draft = report.model_copy(
        update={
            "report_id": report_id,
            "revision": revision,
            "lifecycle_status": "draft",
            "source_report_id": source_report_id,
            "created_by": actor_id,
            "review_notes": note,
            "supersedes_report_id": supersedes_report_id,
            "generated_at": created_at,
            "markdown": markdown,
            "markdown_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
        }
    )
    return draft, report_lifecycle_revision(draft)

def transition_report(
    report: EngagementReportResponse,
    *,
    status: ReportLifecycleStatus,
    actor_id: str,
    note: str = "",
    superseded_by: str = "",
) -> tuple[EngagementReportResponse, ReportLifecycleRevision]:
    """Apply a review transition without mutating the frozen report content."""

    now = datetime.now(timezone.utc)
    update: dict[str, Any] = {
        "lifecycle_status": status,
        "review_notes": note or report.review_notes,
    }
    if status == "in_review":
        update.update({"submitted_at": now, "submitted_by": actor_id})
        update.update({"reviewed_at": None, "reviewed_by": "", "finalized_at": None})
    elif status == "final":
        update.update({"reviewed_at": now, "reviewed_by": actor_id, "finalized_at": now})
    elif status == "superseded":
        update.update({"superseded_by": superseded_by})
    elif status == "deleted":
        update.update({"deleted_at": now, "deleted_by": actor_id})
    elif status == "draft":
        update.update(
            {
                "submitted_at": None,
                "submitted_by": "",
                "reviewed_at": None,
                "reviewed_by": "",
                "finalized_at": None,
                "deleted_at": None,
                "deleted_by": "",
            }
        )
    transitioned = report.model_copy(update=update)
    return transitioned, report_lifecycle_revision(transitioned)

def report_lifecycle_revision(report: EngagementReportResponse) -> ReportLifecycleRevision:
    if report.revision < 1 or report.lifecycle_status == "live_summary":
        raise ValueError("only persisted report revisions have lifecycle metadata")
    return ReportLifecycleRevision(
        document_id=report.document_id,
        report_id=report.report_id,
        engagement_id=report.engagement_id,
        mission_id=report.mission_id,
        conversation_id=report.conversation_id,
        revision=report.revision,
        status=report.lifecycle_status,
        response_language=report.response_language,
        title=report.title,
        source_report_id=report.source_report_id,
        source_sha256=report.source_sha256,
        markdown_sha256=report.markdown_sha256,
        created_at=report.generated_at,
        created_by=report.created_by,
        submitted_at=report.submitted_at,
        submitted_by=report.submitted_by,
        reviewed_at=report.reviewed_at,
        reviewed_by=report.reviewed_by,
        finalized_at=report.finalized_at,
        deleted_at=report.deleted_at,
        deleted_by=report.deleted_by,
        review_notes=report.review_notes,
        supersedes_report_id=report.supersedes_report_id,
        superseded_by=report.superseded_by,
    )

def markdown_report_filename(report: EngagementReportResponse) -> str:
    engagement_token = _filename_token(report.engagement_id)
    mission_token = f"-{_filename_token(report.mission_id)}" if report.mission_id else ""
    return f"netsec-v2-{engagement_token}{mission_token}-{report.report_id}.md"

def _filename_token(value: str) -> str:
    token = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in value)
    token = token.strip(".-_")
    return token[:80] or "engagement"
