from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .localization import ResponseLanguage
from .report_lifecycle import ReportLifecycleStatus

REPORT_SCHEMA_VERSION = "netsec.report/1"
MAX_REPORT_ITEMS = 100


class ReportSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    section_id: str
    title: str
    summary: str
    items: tuple[dict[str, Any], ...] = Field(default_factory=tuple)


def readable_report_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Drop fields written by older report versions at the read boundary."""

    sections = payload.get("sections")
    if isinstance(sections, list):
        for section in sections:
            if isinstance(section, dict):
                section.pop("group", None)
    return payload


class EngagementReportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default=REPORT_SCHEMA_VERSION)
    engagement_id: str
    report_level: Literal["mission_asm", "mission_host", "project"] = "project"
    report_kind: Literal["results", "audit"] = "results"
    aggregates_from: tuple[str, ...] = Field(default_factory=tuple)
    mission_id: str = ""
    conversation_id: str = ""
    report_id: str
    document_id: str
    revision: int = Field(default=0, ge=0)
    lifecycle_status: ReportLifecycleStatus = "live_summary"
    source_report_id: str = ""
    created_by: str = "system"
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
    is_source_current: bool = True
    is_partial: bool = False
    partial_reason: str = ""
    covered_event_count: int = 0
    generated_at: datetime
    response_language: ResponseLanguage = "en-US"
    title: str
    executive_summary: str
    narrative: str = ""
    safety_boundary: tuple[str, ...]
    source_sha256: str
    markdown_sha256: str
    metrics: dict[str, int | float | bool | str]
    sections: tuple[ReportSection, ...]
    markdown: str
    evidence_number_map: dict[str, int] = Field(default_factory=dict)
