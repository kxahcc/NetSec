from __future__ import annotations

import ast
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Literal, Mapping, Sequence
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import (
    AgentEvent,
    Asset,
    HostRunRecord,
    ScopePolicySnapshot,
    endpoint_origin,
)
from netsec_v2_contracts.input_semantics import is_valid_input_name

from agent.core.common import dedupe_strings

from .conformance import ConformanceReportResponse
from .host_evidence import (
    HostRunEvidenceSyncRecord,
    collect_evidence_refs,
    collect_host_evidence_refs,
    collect_host_run_evidence_sync_records,
    merge_evidence_refs,
)
from .workspace_state import (
    CONFIRMED,
    DEGRADED,
    REFUTED,
    WorkspaceState,
)
from .workspace_state_engine import (
    build_workspace_state_from_events,
    load_definitions,
    workspace_completion_advisory_from_state,
)
from .agent_actions import collect_agent_action_candidates
from .endpoint_coverage import MAX_UNPROBED_LISTED, build_endpoint_coverage
from .class_coverage import build_class_coverage, merge_ledger_verdicts
from .input_coverage import build_input_coverage
from .skill_usage import build_skill_usage
from .knowledge_usage import build_knowledge_usage
from .applicability import build_applicability, summarize_applicability
from .class_coverage import classes_for_input, normalize_class_name
from .costing import estimate_llm_cost
from .subagent_lifecycle import collect_subagents, summarize_subagents
from .dialect_reading import summarize_dialect
from .model_participation import summarize_model_participation
from .platform_limitations import summarize_platform_limitations
from .report_authorship import CONTENT_FIELDS, summarize_report_field_authorship
from .tool_discovery_usage import summarize_tool_discovery_usage
from .capability_attribution import summarize_capability_attribution
from .intel_obligations import summarize_intel_obligations
from .context_growth import summarize_context_growth
from .subagent_binding import summarize_subagent_binding
from .report_place import summarize_report_and_learning_placement
from .tool_failure_repair import summarize_tool_failures
from .artifact_reads import summarize_artifact_reads
from .judgement_ledger import (
    CLAIM_KIND_FINDING as LEDGER_KIND_FINDING,
    STATUS_ACCEPTED as LEDGER_STATUS_ACCEPTED,
    engagement_id_from_events,
    is_vulnerability_class,
    ledger_for_events_cached,
    summarize as summarize_judgement_ledger,
)
#: All class knowledge (vocabulary, aliases, de-duplication families) comes from
#: one module; the report must not keep its own copy of any of it.
from .class_vocabulary import (
    CLASS_ALIASES,
    class_alias,
    class_family,
    dedupe_family,
    is_known_class,
)
from .readiness import ReadinessResponse
from .localization import ResponseLanguage
from .recovery import build_host_run_recovery_response
from .report_lifecycle import (
    ReportLifecycleRevision,
    ReportLifecycleStatus,
    report_document_id,
    report_revision_id,
)
from .store import EngagementRecord, WebAssessmentRecord

MAX_REPORT_ITEMS = 100
REPORT_SCHEMA_VERSION = "netsec.report/1"


_CAPABILITY_USAGE_EVENT_KEYS = {
    "agent_runtime.tool_call_completed": "tool_call_completed_count",
    "agent_runtime.tool_call_failed": "tool_call_failed_count",
    "agent_runtime.resource_read": "resource_read_count",
    "external_mcp.tool_call_completed": "external_mcp_tool_call_completed_count",
    "external_mcp.tool_call_failed": "external_mcp_tool_call_failed_count",
    "agent_runtime.knowledge_retrieved": "knowledge_retrieved_count",
    "agent_context.skills_selected": "skills_selected_count",
    "cve_intel.looked_up": "cve_lookup_count",
}


def _capability_usage_summary(events: Sequence[AgentEvent]) -> dict[str, int]:
    """Return capability-usage counters for the H capability audit gate.

    ``resource_read`` and the skill tools are *tool calls*, not dedicated event
    types: counting only the event names left ``resource_read_count`` and
    ``skills_selected_count`` permanently 0 for a run that made 36 resource
    reads and 9 skill calls.  Both sources are counted now.
    """

    counts = {key: 0 for key in _CAPABILITY_USAGE_EVENT_KEYS.values()}
    knowledge_sources: set[str] = set()
    seen_host_tool_calls: set[str] = set()

    def _collect_knowledge_sources(
        payload: Mapping[str, Any],
        *,
        depth: int = 0,
    ) -> None:
        if depth >= 6:
            return
        for key in ("knowledge_refs", "knowledge_source_ids", "source_ids"):
            raw = payload.get(key)
            if isinstance(raw, (list, tuple)):
                knowledge_sources.update(
                    str(item).strip()
                    for item in raw
                    if str(item).strip()
                )
        hits = payload.get("knowledge_hits")
        if isinstance(hits, (list, tuple)):
            for hit in hits:
                if not isinstance(hit, Mapping):
                    continue
                source = hit.get("source")
                source_id = (
                    str(source.get("source_id") or "").strip()
                    if isinstance(source, Mapping)
                    else ""
                ) or str(hit.get("source_id") or "").strip()
                if source_id:
                    knowledge_sources.add(source_id)
        for key, value in payload.items():
            if key in {
                "content",
                "stdout",
                "stderr",
                "summary",
                "result_preview",
            }:
                continue
            if isinstance(value, Mapping):
                _collect_knowledge_sources(value, depth=depth + 1)
            elif isinstance(value, (list, tuple)):
                for item in value[:64]:
                    if isinstance(item, Mapping):
                        _collect_knowledge_sources(item, depth=depth + 1)

    for event in events:
        event_type = str(event.event_type or "")
        raw_payload = getattr(event, "payload", None)
        if isinstance(raw_payload, Mapping):
            _collect_knowledge_sources(raw_payload)
            nested = raw_payload.get("payload")
            if isinstance(nested, Mapping):
                _collect_knowledge_sources(nested)
        metric = _CAPABILITY_USAGE_EVENT_KEYS.get(event_type)
        if metric:
            counts[metric] += 1
        if event_type == "host.tool_batch.completed":
            payload = getattr(event, "payload", None)
            payload = payload if isinstance(payload, dict) else {}
            for result_index, row in enumerate(
                payload.get("recent_results") or ()
            ):
                if not isinstance(row, dict):
                    continue
                call_identity = (
                    str(row.get("call_id") or "").strip()
                    or str(row.get("envelope_id") or "").strip()
                    or (
                        f"{getattr(event, 'event_id', '')}:"
                        f"{result_index}"
                    )
                )
                if call_identity in seen_host_tool_calls:
                    continue
                seen_host_tool_calls.add(call_identity)
                status = str(row.get("status") or "").strip().lower()
                if status in {
                    "failed",
                    "blocked",
                    "cancelled",
                    "timeout",
                    "invalid_arguments",
                    "invalid_call",
                    "error",
                }:
                    counts["tool_call_failed_count"] += 1
                    continue
                counts["tool_call_completed_count"] += 1
                tool_id = str(row.get("tool_id") or "").strip().lower()
                if tool_id == "resource_read":
                    counts["resource_read_count"] += 1
                if tool_id in {"skill_load", "skill_chain"}:
                    counts["skills_selected_count"] += 1
                if tool_id.startswith("knowledge_"):
                    counts["knowledge_retrieved_count"] += 1
            continue
        if event_type != "agent_runtime.tool_call_completed":
            continue
        payload = getattr(event, "payload", None)
        payload = payload if isinstance(payload, dict) else {}
        metadata = (
            payload.get("metadata")
            if isinstance(payload.get("metadata"), dict)
            else {}
        )
        tool_id = str(payload.get("tool_id") or "").strip().lower()
        if tool_id == "resource_read":
            counts["resource_read_count"] += 1
        elif tool_id in {"skill_load", "skill_chain"}:
            counts["skills_selected_count"] += 1
        if tool_id.startswith("knowledge_") or metadata.get("knowledge_tool_id"):
            counts["knowledge_retrieved_count"] += 1
    counts["knowledge_retrieved_count"] = max(
        counts["knowledge_retrieved_count"],
        len(knowledge_sources),
    )
    return counts


class ReportSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    section_id: str
    title: str
    summary: str
    items: tuple[dict[str, Any], ...] = Field(default_factory=tuple)


def readable_report_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """A stored report payload, with the fields older versions wrote dropped.

    ``ReportSection.group`` was removed as dead -- no producer assigns it -- while snapshots
    written before that still carry it, and the model forbids extras: validating such a payload
    raised, and every reader of a *stored* report went down with it (measured 2026-09-22 on r22
    and r25: ``GET /report?view=latest`` and ``POST /reports:draft`` both answered 500 with
    thirteen ``sections.N.group`` errors).  Both readers call this now; the field is dropped at
    the boundary rather than restored in the model, so nothing new writes it.
    """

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
    #: True when this snapshot was taken while the engagement was still open
    #: (a run paused for budget, a run still going, or unfinished work).  Design
    # a budget stop may publish a *partial* report, but it must say
    #: so and carry the watermark of what it covered.
    is_partial: bool = False
    partial_reason: str = ""
    #: How many events this snapshot covers -- the watermark a reader can compare
    #: against the run's event count once it continues.
    covered_event_count: int = 0
    generated_at: datetime
    response_language: ResponseLanguage = "en-US"
    title: str
    executive_summary: str
    narrative: str = ""
    safety_boundary: tuple[str, ...]
    source_sha256: str
    markdown_sha256: str
    # Floats belong here: the report publishes *ratios* (cache hit rate,
    # confirmation ratio, applicability ratios).  Typing the mapping as
    # ``int | bool | str`` passed for as long as every ratio happened to be 0 --
    # an int -- and r19 (2026-09-16) was the first run with a non-zero one:
    # ``model_authored_unit_ratio = 0.0652`` made every EngagementReportResponse
    # raise ValidationError, so `host_report_recovery` failed on each pass and
    # retried (5 passes / ~4 minutes of model calls) instead of ever delivering
    # the report.  A metric whose value decides whether a report can be served
    # must accept every type the producer writes.
    metrics: dict[str, int | float | bool | str]
    sections: tuple[ReportSection, ...]
    markdown: str
    #: Evidence id -> the number the reader sees.  Published once so the report writer (which
    #: is handed this map as ``evidence_number_map`` in its dossier), the web evidence browser
    #: and the rendered document cannot number the same evidence differently.  Left empty on
    #: records written before this field existed; the renderer then falls back to its own order.
    evidence_number_map: dict[str, int] = Field(default_factory=dict)


def _dedupe_strings(values: Any) -> list[str]:
    return dedupe_strings(values, none_as_string=True)


def _merge_host_validation_findings(
    legacy: tuple[dict[str, Any], ...],
    workspace: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], ...]:
    """Merge workspace validation rows behind legacy rows without changing shape.

    ``_vulnerability_findings_section`` already dedupes at render time, so here
    we only keep the count stable enough for metrics while preserving row order.
    """
    seen: set[tuple[str, str, str, str]] = set()
    ordered: list[dict[str, Any]] = []
    for row in (*legacy, *workspace):
        key = (
            str(row.get("finding_id") or row.get("title") or "").strip().lower(),
            str(row.get("category") or "").strip().lower(),
            str(row.get("target") or "").strip().lower(),
            str((row.get("proof_refs") or [""])[0]).strip().lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        ordered.append(row)
    return tuple(ordered)


def _canonical_domain_finding_rows(
    rows: Iterable[Mapping[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Project canonical ledger findings into the report row contract."""

    projected: list[dict[str, Any]] = []
    for finding in rows:
        finding_id = str(finding.get("finding_id") or "").strip()
        title = str(finding.get("title") or "").strip()
        target = str(finding.get("target") or "").strip()
        if not finding_id or not title or not target:
            continue
        evidence_refs = _clean_evidence_ids(finding.get("evidence_refs"))
        projected.append(
            {
                "finding_id": finding_id,
                "candidate_ref": finding_id,
                "ledger_claim_id": str(finding.get("hypothesis_id") or ""),
                "ledger_status": LEDGER_STATUS_ACCEPTED,
                "ledger_claim_kind": LEDGER_KIND_FINDING,
                "status": "confirmed",
                "channel": "l5_impact",
                "proof_refs": [f"l5_impact:{finding_id}"],
                "category": str(finding.get("claim_class") or ""),
                "target": target,
                "method": str(finding.get("method") or "GET"),
                "param": str(finding.get("parameter") or ""),
                "title": title,
                "description": str(finding.get("description") or ""),
                "risk_level": str(finding.get("risk_level") or ""),
                "cwe": str(finding.get("cwe") or ""),
                "cvss": str(finding.get("cvss") or ""),
                "impact": str(finding.get("impact") or ""),
                "poc": str(finding.get("poc") or ""),
                "repro": str(finding.get("repro") or ""),
                "remediation": str(finding.get("remediation") or ""),
                "evidence_refs": list(evidence_refs),
                "evidence_ids": list(evidence_refs),
            }
        )
    return tuple(projected)


def _dedupe_host_validation_findings(
    rows: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], ...]:
    """Merge alias rows into one vulnerability identity before ledger synthesis.

    A sparse L5 proof may carry only ``channel_finding_id`` while the command
    primitive row already carries the canonical unit/class.  Ledger-only rows
    can likewise name a candidate alias and an obligation id for the same
    vulnerability.  Deduping before ledger synthesis keeps one operator-facing
    finding while preserving every accepted claim id it covers.
    """

    canonical_by_candidate: dict[str, str] = {}
    for row in rows:
        identity = _canonical_vulnerability_identity(row)
        candidate_ref = str(
            row.get("candidate_ref") or row.get("finding_id") or ""
        ).strip()
        if identity and candidate_ref:
            canonical_by_candidate.setdefault(candidate_ref, identity)

    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for row in rows:
        candidate_ref = str(
            row.get("candidate_ref") or row.get("finding_id") or ""
        ).strip()
        identity = _canonical_vulnerability_identity(row)
        key = (
            canonical_by_candidate.get(candidate_ref, "")
            or identity
            or str(row.get("ledger_claim_id") or "")
            or str(row.get("finding_id") or "")
            or str(row.get("title") or "")
        )
        if not key:
            continue
        claim_ids = list(
            dict.fromkeys(
                (
                    *(_strings_from_any(row.get("ledger_claim_ids"))),
                    *(
                        (str(row.get("ledger_claim_id") or ""),)
                        if str(row.get("ledger_claim_id") or "")
                        else ()
                    ),
                )
            )
        )
        if key not in grouped:
            order.append(key)
            grouped[key] = {**row, "ledger_claim_ids": claim_ids}
            if claim_ids:
                grouped[key]["ledger_claim_id"] = claim_ids[0]
            continue

        item = grouped[key]
        item["ledger_claim_ids"] = list(dict.fromkeys((*item.get("ledger_claim_ids", ()), *claim_ids)))
        if item.get("ledger_claim_ids"):
            item["ledger_claim_id"] = item["ledger_claim_ids"][0]
        for field in (
            "candidate_ref",
            "channel_ref",
            "category",
            "cwe",
            "risk_level",
            "title",
            "target",
            "param",
            "method",
            "summary",
        ):
            value = str(row.get(field) or "").strip()
            if value and not str(item.get(field) or "").strip():
                item[field] = value
        for field in ("proof_refs", "evidence_refs", "artifact_uris", "poc_refs", "repro_refs"):
            item[field] = list(dict.fromkeys((*item.get(field, ()), *row.get(field, ()))))

    return tuple(grouped[key] for key in order)


def _enrich_host_validation_with_workspace_state(
    rows: tuple[dict[str, Any], ...],
    state: WorkspaceState,
) -> tuple[dict[str, Any], ...]:
    """Backfill host-validation evidence/artifact bindings from shared state.

    The legacy evidence judge remains authoritative. This only reads the
    projected WorkspaceState and removes the known report defects
    (``None`` evidence ids and stringified dict artifact URIs) without writing
    a second evidence store.
    """
    enriched: list[dict[str, Any]] = []
    for raw in rows:
        row = dict(raw)
        evidence_refs = _clean_evidence_ids(row.get("evidence_refs"))
        artifact_uris = _clean_artifact_uris(row.get("artifact_uris"))
        candidate_refs = (*evidence_refs, *_strings_from_any(row.get("proof_refs")))
        for ref in candidate_refs:
            fact = state.evidence.get(str(ref))
            if not isinstance(fact, dict):
                continue
            uri = str(fact.get("artifact_uri") or "").strip()
            if uri and uri not in artifact_uris:
                artifact_uris.append(uri)
        row["evidence_refs"] = evidence_refs
        row["artifact_uris"] = artifact_uris
        enriched.append(row)
    return tuple(enriched)


def _latest_host_obligation_rows(
    events: Sequence[Any],
) -> tuple[Mapping[str, Any], tuple[Mapping[str, Any], ...]]:
    """The newest durable Host workboard carried by the event stream."""

    fallback: tuple[Mapping[str, Any], tuple[Mapping[str, Any], ...]] | None = None
    for event in reversed(events):
        if isinstance(event, Mapping):
            event_type = str(event.get("event_type") or "")
            payload = event.get("payload")
        else:
            event_type = str(getattr(event, "event_type", "") or "")
            payload = getattr(event, "payload", None)
        if not event_type.startswith("host.") or not isinstance(payload, Mapping):
            continue
        raw_obligations = payload.get("obligations")
        if isinstance(raw_obligations, Mapping):
            rows = tuple(
                dict(row)
                for row in raw_obligations.values()
                if isinstance(row, Mapping)
            )
        elif isinstance(raw_obligations, (list, tuple)):
            rows = tuple(
                dict(row)
                for row in raw_obligations
                if isinstance(row, Mapping)
            )
        else:
            rows = ()
        if not rows:
            continue
        candidate = (payload, rows)
        if fallback is None:
            fallback = candidate
        if isinstance(payload.get("report_snapshot"), Mapping):
            return candidate
    return fallback or ({}, ())


def _model_report_fields(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    allowed = (
        "title",
        "description",
        "cwe",
        "risk_level",
        "cvss",
        "impact",
        "poc",
        "repro",
        "remediation",
        "target",
        "method",
        "param",
        "parameter",
    )
    fields = {
        key: value.get(key)
        for key in allowed
        if value.get(key) not in (None, "", [], {})
    }
    if "param" not in fields and "parameter" in fields:
        fields["param"] = fields["parameter"]
    return fields


def _host_obligation_report_fields(
    events: Sequence[Any],
) -> dict[str, dict[str, Any]]:
    """Index model-authored report fields by obligation and hypothesis identity."""

    _payload, obligations = _latest_host_obligation_rows(events)
    indexed: dict[str, dict[str, Any]] = {}
    for row in obligations:
        fields = _model_report_fields(row.get("report_fields"))
        # The accepted obligation itself carries the target-bound identity the
        # Host model used. ``report_fields`` historically did not repeat those
        # columns, which made verified findings render with an empty method and
        # parameter even though the obligation row had both. Keep identity
        # separate from authored prose and fill it from the producer's row.
        for key in ("target", "method", "param", "category"):
            value = row.get(key)
            if key == "param" and not str(value or "").strip():
                value = row.get("parameter")
            if str(value or "").strip():
                fields.setdefault(key, value)
        if not fields:
            continue
        for identity in (
            str(row.get("id") or "").strip(),
            str(row.get("source_hypothesis_id") or "").strip(),
        ):
            if identity:
                indexed[identity] = fields
    return indexed


def _enrich_host_validation_with_model_report_fields(
    rows: tuple[dict[str, Any], ...],
    events: Sequence[Any],
) -> tuple[dict[str, Any], ...]:
    """Carry the claimant's validated report metadata into evidence rows.

    The platform does not synthesize these values.  It only joins the report row
    to the model-authored ``report_fields`` stored by the Host target loop when
    the claim was submitted and independently accepted.
    """

    fields_by_identity = _host_obligation_report_fields(events)
    enriched: list[dict[str, Any]] = []
    for raw in rows:
        row = dict(raw)
        identities = (
            str(row.get("finding_id") or "").strip(),
            str(row.get("candidate_ref") or "").strip(),
            str(row.get("ledger_claim_id") or "").strip(),
            str(row.get("claim_id") or "").strip(),
        )
        fields = next(
            (fields_by_identity[identity] for identity in identities if identity in fields_by_identity),
            {},
        )
        if fields:
            row.update(fields)
            row["report_fields"] = dict(fields)
        enriched.append(row)
    return tuple(enriched)


def _writer_coverage_readings(
    *,
    ledger: Any,
    events: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """The coverage facts the writer must be able to state.

    Two families, both cheap: the obligation ledger's terminal distribution, and the newest
    Host run's own completion reading (what it executed and what it skipped).  A writer that
    cannot see them writes a clean bill of health for a run that never validated anything.
    """

    readings: dict[str, Any] = {}
    try:
        summary = ledger.summarize() if callable(getattr(ledger, "summarize", None)) else {}
    except Exception:  # noqa: BLE001 - an unreadable ledger contributes nothing.
        summary = {}
    if isinstance(summary, Mapping):
        readings["obligation_total"] = summary.get("obligation_total")
        readings["obligation_open_count"] = summary.get("open_obligation_count")
        readings["obligation_terminal_rate"] = summary.get("obligation_terminal_rate")
        readings["obligation_terminal_by_status"] = summary.get("terminal_by_status")
    host_payload, host_obligations = _latest_host_obligation_rows(events)
    if host_obligations:
        statuses = [
            str(row.get("status") or "pending").strip().lower()
            for row in host_obligations
        ]
        terminal_statuses = {
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
        }
        terminal = sum(
            1 for status in statuses if status in terminal_statuses
        )
        readings["obligation_total"] = len(statuses)
        readings["obligation_open_count"] = len(statuses) - terminal
        readings["obligation_terminal_rate"] = (
            round(terminal / len(statuses), 4) if statuses else 1.0
        )
        readings["obligation_terminal_by_status"] = {
            status: statuses.count(status)
            for status in sorted(set(statuses))
        }
        settlement = (
            host_payload.get("settlement")
            if isinstance(host_payload.get("settlement"), Mapping)
            else {}
        )
        readings["host_settlement_complete"] = bool(
            settlement.get("complete")
        )
        readings["host_settlement_debt_count"] = int(
            settlement.get("debt_count") or 0
        )
        readings["host_target_terminal_status"] = str(
            host_payload.get("terminal_status") or ""
        )
        readings["host_target_turn_count"] = int(
            host_payload.get("turn_index") or 0
        )
        body_usage = (
            host_payload.get("model_usage")
            if isinstance(host_payload.get("model_usage"), Mapping)
            else {}
        )
        readings["host_target_model_call_count"] = int(
            body_usage.get("calls") or 0
        )
        body_budget = (
            host_payload.get("budget")
            if isinstance(host_payload.get("budget"), Mapping)
            else {}
        )
        readings["host_target_tool_call_count"] = int(
            body_budget.get("tool_calls_used")
            or sum(
                1
                for item in host_payload.get("recent_results") or ()
                if isinstance(item, Mapping)
            )
        )
        domain_ledger = (
            host_payload.get("domain_ledger")
            if isinstance(host_payload.get("domain_ledger"), Mapping)
            else {}
        )
        report_snapshot = (
            host_payload.get("report_snapshot")
            if isinstance(host_payload.get("report_snapshot"), Mapping)
            else {}
        )
        if report_snapshot:
            # The Host checkpoint froze the canonical ledger once.  Reports may
            # not re-count workspace, Judgement, or legacy producer rows next
            # to this snapshot; every security reading below comes from the
            # same finding collection.
            snapshot_counts = (
                report_snapshot.get("counts")
                if isinstance(report_snapshot.get("counts"), Mapping)
                else {}
            )
            readings["host_report_snapshot"] = dict(report_snapshot)
            readings["host_settlement_debt_count"] = int(
                snapshot_counts.get("coverage_debt_count") or 0
            )
            readings["host_settlement_complete"] = bool(
                snapshot_counts.get("coverage_complete")
            )
            for key in (
                "surface_fact_count",
                "mechanism_hypothesis_count",
                "proof_attempt_count",
                "evidence_count",
                "verdict_count",
                "finding_count",
                "input_point_count",
                "endpoint_discovered_count",
                "endpoint_visited_count",
                "endpoint_unvisited_count",
                "mechanism_debt_count",
                "surface_review_debt_count",
                "input_review_debt_count",
                "visited_endpoint_review_debt_count",
                "endpoint_visit_debt_count",
                "proof_debt_count",
                "mutation_debt_count",
                "finding_contract_debt_count",
                "accepted_verdict_count",
                "accepted_verdict_without_finding_count",
                "finding_without_accepted_verdict_count",
            ):
                if key in snapshot_counts:
                    readings[f"domain_{key}"] = int(snapshot_counts.get(key) or 0)
            readings["domain_coverage_debt_count"] = int(
                snapshot_counts.get("coverage_debt_count") or 0
            )
            readings["domain_coverage_debt_by_kind"] = dict(
                snapshot_counts.get("coverage_debt_by_kind") or {}
            )
            readings["domain_coverage_debt"] = tuple(
                dict(row)
                for row in report_snapshot.get("coverage_debt") or ()
                if isinstance(row, Mapping)
            )
            readings["domain_findings"] = tuple(
                dict(row)
                for row in report_snapshot.get("findings") or ()
                if isinstance(row, Mapping)
            )
            readings["domain_verdicts"] = tuple(
                dict(row)
                for row in report_snapshot.get("verdicts") or ()
                if isinstance(row, Mapping)
            )
        if domain_ledger and not report_snapshot:
            canonical_debt_count = int(
                domain_ledger.get("coverage_debt_count") or 0
            )
            readings["host_settlement_debt_count"] = canonical_debt_count
            readings["host_settlement_complete"] = bool(
                domain_ledger.get("coverage_complete")
            )
            readings["domain_surface_fact_count"] = int(
                domain_ledger.get("surface_fact_count") or 0
            )
            readings["domain_mechanism_hypothesis_count"] = int(
                domain_ledger.get("mechanism_hypothesis_count") or 0
            )
            readings["domain_proof_attempt_count"] = int(
                domain_ledger.get("proof_attempt_count") or 0
            )
            readings["domain_evidence_count"] = int(
                domain_ledger.get("evidence_count") or 0
            )
            readings["domain_verdict_count"] = int(
                domain_ledger.get("verdict_count") or 0
            )
            readings["domain_finding_count"] = int(
                domain_ledger.get("finding_count") or 0
            )
            readings["domain_coverage_debt_count"] = int(
                domain_ledger.get("coverage_debt_count") or 0
            )
            for key in (
                "input_point_count",
                "endpoint_discovered_count",
                "endpoint_visited_count",
                "endpoint_unvisited_count",
                "mechanism_debt_count",
                "surface_review_debt_count",
                "input_review_debt_count",
                "visited_endpoint_review_debt_count",
                "endpoint_visit_debt_count",
                "proof_debt_count",
                "mutation_debt_count",
                "finding_contract_debt_count",
                "accepted_verdict_count",
                "accepted_verdict_without_finding_count",
                "finding_without_accepted_verdict_count",
            ):
                if key in domain_ledger:
                    readings[f"domain_{key}"] = int(domain_ledger.get(key) or 0)
            readings["domain_coverage_debt_by_kind"] = dict(
                domain_ledger.get("coverage_debt_by_kind") or {}
            )
            readings["domain_coverage_debt"] = tuple(
                dict(row)
                for row in host_payload.get("coverage_debt") or ()
                if isinstance(row, Mapping)
            )
            readings["domain_findings"] = tuple(
                dict(row)
                for row in host_payload.get("domain_findings") or ()
                if isinstance(row, Mapping)
            )
    if not readings.get("host_target_terminal_status"):
        # A failed persistent target loop does not emit host.session.finished:
        # the failure is terminalised on the runtime task and host-run record.
        # The newest tool-loop turn still carries the authoritative terminal
        # status, so publish that reading instead of leaving the field empty.
        for event in reversed(events):
            event_type = str(
                event.get("event_type")
                if isinstance(event, Mapping)
                else getattr(event, "event_type", "")
            )
            if event_type != "agent_runtime.tool_loop_turn_recorded":
                continue
            payload = (
                event.get("payload")
                if isinstance(event, Mapping)
                else getattr(event, "payload", None)
            )
            if not isinstance(payload, Mapping) or not payload.get("host_run_id"):
                continue
            status = str(payload.get("status") or "").strip().lower()
            if status not in {
                "completed",
                "succeeded",
                "failed",
                "cancelled",
                "budget_exhausted",
            }:
                continue
            readings["host_target_terminal_status"] = (
                "finished"
                if status in {"completed", "succeeded"}
                else status
            )
            break
    for event in reversed(events):
        event_type = str(
            event.get("event_type")
            if isinstance(event, Mapping)
            else getattr(event, "event_type", "")
        )
        if event_type != "agent_runtime.host_stage_run_completed":
            continue
        payload = (
            event.get("payload")
            if isinstance(event, Mapping)
            else getattr(event, "payload", None)
        )
        payload = payload if isinstance(payload, Mapping) else {}
        executed = payload.get("executed_node_ids")
        skipped = payload.get("skipped_node_ids")
        readings["host_run_executed_node_count"] = (
            len(executed) if isinstance(executed, list) else None
        )
        readings["host_run_skipped_node_count"] = (
            len(skipped) if isinstance(skipped, list) else None
        )
        readings["host_run_skipped_nodes"] = list(skipped or [])[:12]
        readings["host_run_open_obligation_count"] = payload.get("open_obligation_count")
        break
    return readings


def build_report_writer_workspace_context(
    engagement_id: str,
    events: Sequence[Any],
    *,
    max_channels: int = 80,
    max_evidence: int = 120,
    max_journal: int = 120,
) -> dict[str, Any]:
    """Fold ``WorkspaceState`` into a bounded Report Writer context.

    This is the V2-C-4 adapter: it is a read-only fact projection for the old
    Report Writer, not a second report generator. It intentionally keeps only
    compact facts (phase/coverage/terminal counts, unadjudicated channels,
    evidence summary, evidence-judgement projections) so the model can write
    honest coverage statements without replacing the authoritative report
    sections.
    """
    event_dicts: list[dict[str, Any]] = []
    for event in events:
        if hasattr(event, "model_dump"):
            event_dicts.append(event.model_dump(mode="json"))
        elif isinstance(event, Mapping):
            event_dicts.append(dict(event))
    state = build_workspace_state_from_events(engagement_id, event_dicts)
    completion_advisory = workspace_completion_advisory_from_state(
        state,
        load_definitions(),
        ledger=ledger_for_events_cached(engagement_id, tuple(event_dicts)),
    )

    terminal_statuses = {CONFIRMED, REFUTED, DEGRADED}
    channels: list[dict[str, Any]] = []
    unadjudicated: list[dict[str, Any]] = []
    terminal_count = 0
    for channel in state.channels.values():
        row = {
            "channel_id": channel.channel_id,
            "category": channel.category,
            "target": channel.target,
            "status": channel.status,
            "validation_depth": channel.validation_depth,
            "evidence_refs": list(channel.evidence_refs[:6]),
        }
        if channel.status in terminal_statuses:
            terminal_count += 1
        else:
            unadjudicated.append(row)
        channels.append(row)

    evidence_rows: list[dict[str, Any]] = []
    for fact in state.evidence.values():
        judgement = fact.get("judgement") if isinstance(fact.get("judgement"), dict) else {}
        evidence_rows.append({
            "evidence_id": str(fact.get("evidence_id") or ""),
            "tool_id": str(fact.get("tool_id") or ""),
            "target": str(fact.get("target") or ""),
            "summary": str(fact.get("summary") or "")[:260],
            "judgement_status": str(judgement.get("status") or ""),
            "validation_depth": str(judgement.get("validation_depth") or fact.get("validation_depth") or ""),
        })

    judgement_entries = [
        entry for entry in state.journal
        if entry.get("source") == "evidence_judgement_projection"
    ]
    host_payload, host_obligations = _latest_host_obligation_rows(event_dicts)
    host_claim_ids = {
        str(
            row.get("id")
            or row.get("obligation_id")
            or row.get("claim_id")
            or ""
        )
        for row in host_obligations
        if str(
            row.get("id")
            or row.get("obligation_id")
            or row.get("claim_id")
            or ""
        )
    }
    judgement_ledger = ledger_for_events_cached(
        engagement_id,
        tuple(event_dicts),
    )
    host_judgement_summary = [
        {
            "evidence_id": evidence_id,
            "status": str(record.status or ""),
            "validation_depth": str(record.depth or ""),
            "reason": str(record.reason or "")[:220],
            "claim_id": claim_id,
            "claim_class": str(record.claim_class or ""),
            "target": str(record.target or ""),
        }
        for claim_id, record in judgement_ledger.records.items()
        if claim_id in host_claim_ids
        for evidence_id in (
            str(record.evidence_refs[0])
            if record.evidence_refs
            else ""
        ,)
    ]
    coverage_readings = _writer_coverage_readings(
        ledger=None,
        events=event_dicts,
    )
    projected_phase = str(completion_advisory["phase"] or state.phase)
    if coverage_readings.get("obligation_total") is not None:
        projected_phase = (
            "reporting"
            if int(coverage_readings.get("obligation_open_count") or 0) == 0
            else "validation"
        )
    return {
        "phase": projected_phase,
        "workspace_projected_phase": state.phase,
        "coverage_depth": state.coverage_depth,
        "channel_count": len(state.channels),
        "terminal_channel_count": terminal_count,
        "candidate_channel_count": len(unadjudicated),
        "unadjudicated_channels": unadjudicated[:max_channels],
        "completion_advisory": completion_advisory,
        "completion_ready": completion_advisory["ready"],
        "completion_blocker_count": len(completion_advisory["blockers"]),
        # What the run did *not* decide, in the ledger's terms, plus what the Host run skipped.
        # The writer's context carried channel counts and evidence but neither of these, so a
        # run with 155 undecided obligations and a skipped validation spine was written up as
        # "the run completed, nothing is queued or interrupted, zero findings" (measured on the
        # fourth acceptance run, 2026-09-21).
        "coverage_readings": coverage_readings,
        "evidence_count": len(state.evidence),
        "evidence": evidence_rows[:max_evidence],
        "evidence_judgement_count": max(
            len(judgement_entries),
            len(host_judgement_summary),
        ),
        "judgement_summary": [
            {
                "evidence_id": str(entry.get("evidence_id") or ""),
                "status": str(entry.get("status") or ""),
                "validation_depth": str(entry.get("validation_depth") or ""),
                "reason": str(entry.get("reason") or "")[:220],
            }
            for entry in judgement_entries[:max_journal]
        ] + host_judgement_summary[:max_journal],
    }


def evidence_number_map_for(
    *,
    assessment_refs: Iterable[Any] = (),
    host_events: Iterable[Any] = (),
) -> dict[str, int]:
    """The one evidence number space: engagement-wide, in ``collect_evidence_refs`` order.

    The web evidence browser numbers exactly this list (``GET /engagements/{id}/evidence``),
    so every document that cites evidence has to reuse it.  A mission-scoped report that
    numbered its own subset instead produced numbers that pointed somewhere else in the
    browser -- measured 2026-09-19: the r22 recon report's "Evidence 1..8" were browser
    entries 17..24, while the r22 host report (whose event window happened to cover the
    engagement) already agreed 25/25.
    """

    return {
        str(ref.evidence_id): index + 1
        for index, ref in enumerate(
            collect_evidence_refs(assessment_refs=assessment_refs, host_events=host_events)
        )
    }


def build_engagement_report(
    *,
    engagement: EngagementRecord,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    coverage_events: tuple[AgentEvent, ...] | None = None,
    flow_state: Any,
    readiness: ReadinessResponse | None = None,
    conformance: ConformanceReportResponse | None = None,
    response_language: ResponseLanguage = "en-US",
    report_level: Literal["mission_asm", "mission_host", "project"] = "project",
    report_kind: Literal["results", "audit"] = "results",
    aggregates_from: tuple[str, ...] = (),
    child_mission_reports: tuple[dict[str, Any], ...] = (),
    mission_id: str = "",
    conversation_id: str = "",
    mission_title: str = "",
    workspace_validation_findings: tuple[dict[str, Any], ...] = (),
    workspace_only: bool = False,
    agent_action_filter: Callable[[tuple[Any, ...]], tuple[Any, ...]] | None = None,
    #: The engagement-wide number space, when the caller already has it (a mission-scoped
    #: report's own events are only a subset, so it must be handed in -- see
    #: ``evidence_number_map_for``).  ``None`` means "number what this call can see".
    evidence_number_map: Mapping[str, int] | None = None,
) -> EngagementReportResponse:
    flow = flow_state.model_dump(mode="json")
    generated_at = datetime.now(timezone.utc)
    coverage_source_events = (
        coverage_events if coverage_events is not None else events
    )
    # resolved once, read by both the metrics block and the coverage-gap
    # section ("was a login-walled surface ever entered?").
    _auth_state = _auth_coverage_state(
        coverage_source_events,
        assessment,
        response_language,
    )
    evidence_refs = assessment.evidence_refs if assessment else ()
    # One numbering for the whole platform.  The report writer is handed this map (the dossier's
    # ``evidence_number_map``), the web evidence browser numbers the same list, and the rendered
    # report has to consume it too.  Numbering the report independently made "Evidence 3" mean one
    # entry in the prose the writer wrote and a different one in this document's own index --
    # measured 2026-09-19 on r22: the report's "Evidence 1..4" were web-explorer entries
    # 24 / 17 / (absent) / 18.
    if evidence_number_map is None:
        evidence_number_map = evidence_number_map_for(
            assessment_refs=evidence_refs, host_events=events
        )
    candidate_findings = assessment.candidate_findings if assessment else ()
    host_evidence_syncs = collect_host_run_evidence_sync_records(events)
    host_evidence_refs = collect_host_evidence_refs(events)
    all_evidence_refs = merge_evidence_refs(evidence_refs, host_evidence_refs)
    host_syncs_by_run = _syncs_by_run(host_evidence_syncs)
    agent_action_candidates = collect_agent_action_candidates(events)
    # The caller (which owns the runtime projection) decides what "still
    # actionable" means; without it the built-in rule is used so a pure caller
    # still does not report cards the console would hide.
    agent_actions = (
        tuple(agent_action_filter(agent_action_candidates))
        if callable(agent_action_filter)
        else _actionable_agent_actions(
            agent_action_candidates,
            engagement_id=engagement.engagement_id,
            host_runs=host_runs,
        )
    )
    dispatch_decisions = _runtime_dispatch_decisions(events)
    capability_usage = _capability_usage_summary(events)
    endpoint_coverage = build_endpoint_coverage(
        assessment,
        coverage_source_events,
    )
    # Input-point and per-class coverage are needed by both the metrics block
    # and the coverage-gap section, so they are computed once here.
    _input_coverage = build_input_coverage(
        coverage_source_events,
        extra_urls=(tuple(assessment.web_surface.urls) if assessment is not None else ()),
        extra_inputs=_recorded_input_points(events),
    )
    _ledger_summary_for_coverage = summarize_judgement_ledger(
        ledger_for_events_cached(engagement.engagement_id, events)
    )
    _class_coverage = merge_ledger_verdicts(
        build_class_coverage(inputs=_recorded_input_points(events)),
        _ledger_summary_for_coverage.get("accepted_claims_by_class"),
        _ledger_summary_for_coverage.get("claims_by_class"),
    )
    _host_coverage_readings = _writer_coverage_readings(
        ledger=None,
        events=tuple(
            event.model_dump(mode="json")
            if hasattr(event, "model_dump")
            else dict(event)
            for event in events
        ),
    )
    # Applicability judging: the model's own class judgements
    # for these units, with the floor only as a safety net for units nobody
    # reviewed.  The four readings below say whether the model is really in the
    # loop rather than the table deciding everything.
    _applicability_records = [
        record.applicability
        for record in ledger_for_events_cached(
            engagement.engagement_id, events
        ).records.values()
        if record.record_type == "applicability" and record.applicability
    ]
    _applicability = summarize_applicability(
        build_applicability(
            units=_recorded_input_points(events),
            floor_classes_for=classes_for_input,
            model_records=_applicability_records,
        )
    )
    workspace_state = build_workspace_state_from_events(
        engagement.engagement_id,
        tuple(event.model_dump(mode="json") for event in events),
    )
    workspace_completion = workspace_completion_advisory_from_state(
        workspace_state,
        load_definitions(),
        ledger=ledger_for_events_cached(engagement.engagement_id, tuple(events)),
    )
    # Findings come from the work the run actually did: the model's candidate
    # rows and the Host validation rows the evidence pipeline accepted.  There
    # is deliberately no pattern-table path here -- a table that can confirm on
    # its own is how an index page became "confirmed blind SQL injection" in r11.
    canonical_host_snapshot = _host_coverage_readings.get(
        "host_report_snapshot"
    )
    canonical_domain_findings = _host_coverage_readings.get("domain_findings")
    canonical_host_authority = bool(
        isinstance(canonical_host_snapshot, Mapping)
        or canonical_domain_findings
    )
    if workspace_only:
        host_validation_findings = tuple(workspace_validation_findings)
    elif canonical_host_authority:
        host_validation_findings = _canonical_domain_finding_rows(
            (
                canonical_host_snapshot.get("findings")
                if isinstance(canonical_host_snapshot, Mapping)
                else canonical_domain_findings
            )
            or ()
        )
    else:
        host_validation_findings = _host_validation_findings(events)
    if (
        workspace_validation_findings
        and not workspace_only
        and not canonical_host_authority
        and not _host_coverage_readings.get("domain_findings")
    ):
        host_validation_findings = _merge_host_validation_findings(
            host_validation_findings,
            workspace_validation_findings,
        )
    # Backfill empty targets on confirmed host findings from their bound tool
    # evidence URLs, so candidate/confirmed dedupe by (category family, URL)
    # works even when the model ref id carries no target.
    _evidence_url = _evidence_url_index(events)
    if _evidence_url:
        host_validation_findings = tuple(
            {
                **row,
                "target": str(row.get("target") or "")
                or _evidence_url.get(
                    next(iter(row.get("evidence_refs") or ()), "") or "",
                    "",
                ),
            }
            for row in host_validation_findings
        )
    if not canonical_host_authority:
        host_validation_findings = _enrich_host_validation_with_workspace_state(
            host_validation_findings,
            workspace_state,
        )
        host_validation_findings = _dedupe_host_validation_findings(
            host_validation_findings
        )
        # The ledger is authoritative: an accepted finding claim with no
        # producer row still has to appear, so the confirmed set cannot silently
        # lose a result the platform accepted (ledger R10).
        host_validation_findings = (
            *host_validation_findings,
            *_rows_for_ledger_only_claims(host_validation_findings, events),
        )
        host_validation_findings = _dedupe_host_validation_findings(
            host_validation_findings
        )
        host_validation_findings = _enrich_host_validation_with_model_report_fields(
            host_validation_findings,
            events,
        )
        host_validation_findings = tuple(
            row
            for row in host_validation_findings
            if not (
                _host_finding_verification(row)[0]
                and _missing_model_finding_fields(row)
            )
        )
    # Report/ledger consistency is computed once, here, so the section and the
    # metrics cannot disagree with each other.
    if canonical_host_authority:
        canonical_confirmed = len(host_validation_findings)
        canonical_gap_count = sum(
            int(_host_coverage_readings.get(key) or 0)
            for key in (
                "domain_finding_contract_debt_count",
                "domain_accepted_verdict_without_finding_count",
                "domain_finding_without_accepted_verdict_count",
            )
        )
        _consistency = {
            "report_ledger_consistent": bool(
                canonical_confirmed
                == int(_host_coverage_readings.get("domain_finding_count") or 0)
                and canonical_gap_count == 0
            ),
            "canonical_confirmed_finding_count": canonical_confirmed,
            "canonical_finding_promotion_gap_count": canonical_gap_count,
        }
    else:
        _ledger_for_consistency = ledger_for_events_cached(
            engagement.engagement_id, events
        )
        _consistency = report_ledger_consistency(
            confirmed_rows=tuple(
                row
                for row in host_validation_findings
                if _host_finding_verification(row)[0]
            ),
            accepted_finding_claim_ids=_ledger_for_consistency.accepted_finding_claim_ids(),
        )
    if (
        not canonical_host_authority
        and int(_host_coverage_readings.get("domain_finding_count") or 0)
    ):
        canonical_confirmed = sum(
            1
            for row in host_validation_findings
            if _host_finding_verification(row)[0]
        )
        canonical_gap_count = sum(
            int(_host_coverage_readings.get(key) or 0)
            for key in (
                "domain_finding_contract_debt_count",
                "domain_accepted_verdict_without_finding_count",
                "domain_finding_without_accepted_verdict_count",
            )
        )
        _consistency = {
            **_consistency,
            "report_ledger_consistent": bool(
                _consistency.get("report_ledger_consistent")
                and canonical_confirmed
                == int(_host_coverage_readings.get("domain_finding_count") or 0)
                and canonical_gap_count == 0
            ),
            "canonical_confirmed_finding_count": canonical_confirmed,
            "canonical_finding_promotion_gap_count": canonical_gap_count,
        }
    stage_reports_section = (
        _stage_reports_section(child_mission_reports, response_language=response_language)
        if report_level == "project" and child_mission_reports
        else None
    )
    if report_kind == "audit":
        sections = _localize_sections((
            _process_timeline_section(events, response_language=response_language),
            _process_stats_section(events, response_language=response_language),
            _host_run_section(host_runs, events=events, host_syncs_by_run=host_syncs_by_run),
            _host_tool_runtime_section(host_runs, events=events),
            _host_evidence_section(host_evidence_syncs),
            _agent_action_section(agent_actions),
            _runtime_dispatch_decision_section(dispatch_decisions),
            _audit_section(events),
        ), response_language=response_language)
    else:
        sections = _localize_sections((
            _summary_section(candidate_findings, host_validation_findings, events, host_runs=host_runs),
            *( (stage_reports_section,) if stage_reports_section is not None else () ),
            _scope_section(
                engagement.scope_snapshot,
                scope_note=_scope_note_for(report_level, response_language),
                response_language=response_language,
            ),
            _asset_section(assets),
            _web_surface_section(assessment),
            _endpoint_coverage_section(endpoint_coverage, response_language=response_language),
            _coverage_gap_section(
                input_coverage=_input_coverage,
                class_coverage=_class_coverage,
                auth_state=_auth_state,
                ledger_summary=_ledger_summary_for_coverage,
                canonical_coverage={
                    "input_point_count": _host_coverage_readings.get(
                        "domain_input_point_count", 0
                    ),
                    "endpoint_discovered_count": _host_coverage_readings.get(
                        "domain_endpoint_discovered_count", 0
                    ),
                    "endpoint_visited_count": _host_coverage_readings.get(
                        "domain_endpoint_visited_count", 0
                    ),
                },
                canonical_coverage_debt=tuple(
                    _host_coverage_readings.get("domain_coverage_debt") or ()
                ),
                response_language=response_language,
            ),
            _verification_consistency_section(_consistency, response_language=response_language),
            _vulnerability_findings_section(
                () if workspace_only else candidate_findings,
                host_validation_findings,
                response_language=response_language,
                auth_gated_paths=_auth_gated_url_paths(assessment, events),
                experiments=_executed_experiment_index(events),
            ),
            _judgement_section(engagement.scope_snapshot, events),
            _runtime_dispatch_decision_section(dispatch_decisions),
            _remediation_section(assessment, flow, response_language=response_language),
        ), response_language=response_language)
    if host_runs:
        latest_host_run = max(
            host_runs,
            key=lambda row: (
                str(getattr(row, "completed_at", "") or ""),
                str(getattr(row, "updated_at", "") or ""),
                str(getattr(row, "run_id", "") or ""),
            ),
        )
        run_status = str(
            getattr(getattr(latest_host_run, "status", ""), "value", getattr(latest_host_run, "status", ""))
            or ""
        ).strip().lower()
        terminal_status = {
            "succeeded": "finished",
            "completed": "finished",
            "budget_exhausted": "budget_exhausted",
            "failed": "failed",
            "cancelled": "cancelled",
            "canceled": "cancelled",
        }.get(run_status)
        if terminal_status:
            _host_coverage_readings["host_target_terminal_status"] = terminal_status
    # The legacy graph projection remains useful as an audit reading, but it is
    # not the terminal truth once a Host run exists. Mixing the two produced a
    # report that simultaneously said "Host settlement complete" and "workspace
    # phase: recon". Select one canonical completion projection for the metrics
    # the UI consumes, and retain the legacy values under explicit names.
    canonical_workspace_completion = workspace_completion
    if host_runs:
        host_terminal_status = str(
            _host_coverage_readings.get("host_target_terminal_status") or ""
        )
        host_settlement_complete = bool(
            _host_coverage_readings.get("host_settlement_complete")
        )
        host_open_obligations = int(
            _host_coverage_readings.get("obligation_open_count") or 0
        )
        host_ready = bool(
            host_terminal_status == "finished"
            and host_settlement_complete
            and host_open_obligations == 0
        )
        host_phase = {
            "finished": "reporting",
            "budget_exhausted": "blocked",
            "failed": "failed",
            "cancelled": "cancelled",
        }.get(host_terminal_status, "validation")
        host_blockers = (
            []
            if host_ready
            else [
                {
                    "reason": (
                        "host_runtime_budget_exhausted"
                        if host_terminal_status == "budget_exhausted"
                        else "host_settlement_incomplete"
                    ),
                    "settlement_debt_count": int(
                        _host_coverage_readings.get(
                            "host_settlement_debt_count"
                        )
                        or 0
                    ),
                    "open_obligation_count": host_open_obligations,
                }
            ]
        )
        canonical_workspace_completion = {
            "ready": host_ready,
            "phase": host_phase,
            "blockers": host_blockers,
            "source": "host_settlement",
        }
    metrics = {
        # Ratios and estimated cost are floats by contract (see the report
        # schema).  Dropping them here made cache hit and cost vanish from every
        # otherwise complete report.
        **{
            key: value
            for key, value in flow.get("metrics", {}).items()
            if isinstance(value, (int, float, bool, str))
        },
        "event_count": len(events),
        "workspace_evidence_fact_count": len(workspace_state.evidence),
        "workspace_evidence_judgement_count": sum(
            1 for entry in workspace_state.journal
            if entry.get("source") == "evidence_judgement_projection"
        ),
        "workspace_channel_count": len(workspace_state.channels),
        "workspace_completion_ready": canonical_workspace_completion["ready"],
        "workspace_completion_blocker_count": len(canonical_workspace_completion["blockers"]),
        "workspace_completion_phase": str(
            canonical_workspace_completion.get("phase") or ""
        ),
        "workspace_completion_source": str(
            canonical_workspace_completion.get("source") or "legacy_workspace"
        ),
        "legacy_workspace_completion_ready": workspace_completion["ready"],
        "legacy_workspace_completion_blocker_count": len(
            workspace_completion["blockers"]
        ),
        "legacy_workspace_completion_phase": str(
            workspace_completion.get("phase") or ""
        ),
        "host_target_terminal_status": str(
            _host_coverage_readings.get("host_target_terminal_status") or ""
        ),
        "host_settlement_complete": bool(
            _host_coverage_readings.get("host_settlement_complete")
        ),
        "host_settlement_debt_count": int(
            _host_coverage_readings.get("host_settlement_debt_count") or 0
        ),
        "host_target_obligation_count": int(
            _host_coverage_readings.get("obligation_total") or 0
        ),
        "host_target_open_obligation_count": int(
            _host_coverage_readings.get("obligation_open_count") or 0
        ),
        "host_target_obligation_terminal_rate": float(
            _host_coverage_readings.get("obligation_terminal_rate") or 0.0
        ),
        "host_target_turn_count": int(
            _host_coverage_readings.get("host_target_turn_count") or 0
        ),
        "host_target_model_call_count": int(
            _host_coverage_readings.get("host_target_model_call_count") or 0
        ),
        "host_target_tool_call_count": int(
            _host_coverage_readings.get("host_target_tool_call_count") or 0
        ),
        "domain_surface_fact_count": int(
            _host_coverage_readings.get("domain_surface_fact_count") or 0
        ),
        "domain_mechanism_hypothesis_count": int(
            _host_coverage_readings.get("domain_mechanism_hypothesis_count") or 0
        ),
        "domain_proof_attempt_count": int(
            _host_coverage_readings.get("domain_proof_attempt_count") or 0
        ),
        "domain_evidence_count": int(
            _host_coverage_readings.get("domain_evidence_count") or 0
        ),
        "domain_verdict_count": int(
            _host_coverage_readings.get("domain_verdict_count") or 0
        ),
        "domain_finding_count": int(
            _host_coverage_readings.get("domain_finding_count") or 0
        ),
        "domain_input_point_count": int(
            _host_coverage_readings.get("domain_input_point_count") or 0
        ),
        "domain_endpoint_discovered_count": int(
            _host_coverage_readings.get("domain_endpoint_discovered_count") or 0
        ),
        "domain_endpoint_visited_count": int(
            _host_coverage_readings.get("domain_endpoint_visited_count") or 0
        ),
        "domain_endpoint_unvisited_count": int(
            _host_coverage_readings.get("domain_endpoint_unvisited_count") or 0
        ),
        "domain_mechanism_debt_count": int(
            _host_coverage_readings.get("domain_mechanism_debt_count") or 0
        ),
        "domain_surface_review_debt_count": int(
            _host_coverage_readings.get("domain_surface_review_debt_count") or 0
        ),
        "domain_endpoint_visit_debt_count": int(
            _host_coverage_readings.get("domain_endpoint_visit_debt_count") or 0
        ),
        "domain_mutation_debt_count": int(
            _host_coverage_readings.get("domain_mutation_debt_count") or 0
        ),
        "domain_finding_contract_debt_count": int(
            _host_coverage_readings.get("domain_finding_contract_debt_count") or 0
        ),
        "domain_accepted_verdict_count": int(
            _host_coverage_readings.get("domain_accepted_verdict_count") or 0
        ),
        "domain_accepted_verdict_without_finding_count": int(
            _host_coverage_readings.get(
                "domain_accepted_verdict_without_finding_count"
            )
            or 0
        ),
        "domain_finding_without_accepted_verdict_count": int(
            _host_coverage_readings.get(
                "domain_finding_without_accepted_verdict_count"
            )
            or 0
        ),
        "domain_coverage_debt_count": int(
            _host_coverage_readings.get("domain_coverage_debt_count") or 0
        ),
        "host_evidence_sync_count": len(host_evidence_syncs),
        "host_evidence_ref_count": len(host_evidence_refs),
        "evidence_ref_count": len(all_evidence_refs),
        "host_validation_finding_count": len(host_validation_findings),
        "domain_ledger_finding_agreement": int(
            "domain_finding_count" in _host_coverage_readings
            and int(_host_coverage_readings.get("domain_finding_count") or 0)
            == len(host_validation_findings)
            and int(
                _host_coverage_readings.get(
                    "domain_finding_contract_debt_count"
                )
                or 0
            )
            == 0
            and int(
                _host_coverage_readings.get(
                    "domain_accepted_verdict_without_finding_count"
                )
                or 0
            )
            == 0
            and int(
                _host_coverage_readings.get(
                    "domain_finding_without_accepted_verdict_count"
                )
                or 0
            )
            == 0
        ),
        "agent_action_count": len(agent_actions),
        "agent_action_recorded_count": len(agent_action_candidates),
        "agent_action_awaiting_user_count": _agent_action_status_count(agent_actions, "awaiting_user"),
        "agent_action_ready_for_retry_count": _agent_action_status_count(agent_actions, "ready_for_retry"),
        "agent_action_completed_count": _agent_action_status_count(agent_actions, "completed"),
        "agent_action_rejected_count": _agent_action_status_count(agent_actions, "rejected"),
        "runtime_worker_action_count": sum(
            1 for action in agent_actions if (action.source_plan_id or "").startswith("runtime-task:")
        ),
        "runtime_dispatch_decision_count": len(dispatch_decisions),
        **capability_usage,
        "host_tool_runtime_manifest_count": sum(
            1 for run in host_runs if _host_tool_runtime_manifest_summary(run, events=events).get("available")
        ),
        "latest_runtime_dispatch_decision_severity": dispatch_decisions[0]["severity"] if dispatch_decisions else "unavailable",
        "latest_runtime_dispatch_problem_count": int(dispatch_decisions[0]["problem_count"]) if dispatch_decisions else 0,
        "latest_runtime_dispatch_missing_tool_count": len(dispatch_decisions[0]["missing_required_tool_ids"]) if dispatch_decisions else 0,
        "report_section_count": len(sections),
        "readiness_overall_status": readiness.overall_status if readiness else "unavailable",
        "readiness_ready_for_kali_execution": readiness.ready_for_kali_execution if readiness else False,
        "readiness_ready_for_stage2": readiness.ready_for_stage2 if readiness else False,
        "conformance_overall_status": conformance.overall_status if conformance else "unavailable",
        "conformance_alignment_score": conformance.alignment_score if conformance else 0,
    }
    findings_section = next(
        (section for section in sections if section.section_id == "vulnerability_findings"),
        None,
    )
    finding_counts = _finding_level_counts(findings_section)
    confirmed_rows = finding_counts["confirmed_finding_count"]
    candidate_rows = finding_counts["candidate_finding_count"]
    observation_rows = finding_counts["observation_row_count"]
    unrated_rows = finding_counts["unrated_row_count"]
    metrics["deduped_category_count"] = finding_counts["deduped_category_count"]
    metrics["verified_finding_count"] = finding_counts["verified_finding_count"]
    metrics["downgraded_finding_count"] = finding_counts["downgraded_finding_count"]
    # Candidate → confirmed conversion (ledger R9): the false-positive cost story
    # in one number, so the next run's "how much of this output still needs
    # evidence" is a reading instead of an impression.
    metrics["adjudicated_finding_row_count"] = finding_counts["adjudicated_finding_row_count"]
    metrics["finding_confirmation_ratio"] = finding_counts["finding_confirmation_ratio"]
    # Judgement ledger: the report header now carries the
    # ledger's own counts, and the number of Host rows that still fell back to
    # proof-reference naming.  The fallback is a migration counter: it must read
    # 0 on a real run before the name-based path can be deleted.
    _ledger = ledger_for_events_cached(engagement.engagement_id, events)
    _ledger_summary = summarize_judgement_ledger(_ledger)
    metrics["judgement_ledger_claim_count"] = _ledger_summary["claim_count"]
    metrics["workspace_evidence_judgement_count"] = max(
        0,
        int(_ledger_summary["claim_count"])
        - int(_ledger_summary["registration_claim_count"]),
    )
    metrics["judgement_ledger_accepted_claim_count"] = _ledger_summary["accepted_claim_count"]
    # The diagnostic chain for "why does the report confirm nothing":
    # how many claims the model made about a *vulnerability class*, how many of
    # those the judge accepted, and how many of the accepted ones the report had
    # to drop for being unbound.  Any one of the three alone reads as "0", and
    # those zeros mean very different things.
    metrics["judgement_ledger_finding_claim_count"] = _ledger_summary["finding_claim_count"]
    metrics["judgement_ledger_accepted_finding_claim_count"] = _ledger_summary[
        "accepted_finding_claim_count"
    ]
    metrics["judgement_ledger_finding_class_unstated_count"] = _ledger_summary[
        "finding_class_unstated_count"
    ]
    # Openings: every channel the orchestrator opens gets a
    # ledger record at birth, so "opened and never adjudicated" is a count.  The
    # ledger has published both numbers since then; the report did not, which is
    # why a run could show "0 confirmed" without saying that channels were
    # waiting for a verdict nobody ever wrote.
    metrics["judgement_ledger_registration_claim_count"] = _ledger_summary[
        "registration_claim_count"
    ]
    metrics["judgement_ledger_registered_unjudged_claim_count"] = _ledger_summary[
        "registered_unjudged_claim_count"
    ]
    metrics["judgement_ledger_missing_reasons"] = ", ".join(
        f"{reason}={count}"
        for reason, count in (_ledger_summary["missing_reasons"] or {}).items()
    )
    # F70's other half: how many accepted *finding* claims the report is not
    # publishing, and the structural reason.  "0 confirmed rows" and "0 confirmed
    # rows because 34 accepted claims had no target binding" are different
    # findings, and only the second tells an operator that the run's results are
    # being dropped rather than never found.
    metrics["judgement_ledger_accepted_finding_dropped_count"] = _ledger_summary[
        "accepted_finding_dropped_count"
    ]
    metrics["judgement_ledger_accepted_finding_dropped_reasons"] = ", ".join(
        f"{reason}={count}"
        for reason, count in (_ledger_summary["accepted_finding_dropped_reasons"] or {}).items()
    )
    metrics["legacy_depth_inference_count"] = sum(
        1 for row in host_validation_findings if not str(row.get("ledger_status") or "")
    )
    # Asset identity read-out: the same canonical-key
    # function the graph uses, so "the same host:port is one node" is a number
    # in the report instead of something a reader has to eyeball.
    from .app_helpers import _canonical_graph_key

    _asset_keys = [
        str(_canonical_graph_key(asset.asset_type.value, asset.value) or "")
        for asset in assets
    ]
    if assessment is not None:
        from .app_helpers import _web_service_label

        _asset_keys.extend(
            str(_canonical_graph_key("web_service", _web_service_label(observation.model_dump(mode="json"))) or "")
            for observation in assessment.web_surface.service_observations
        )
    metrics["asset_graph_node_key_count"] = len(_asset_keys)
    metrics["asset_graph_nodes_without_canonical_key"] = sum(
        1 for key in _asset_keys if not key
    )
    # Two rows sharing a canonical key is the *merge working*, not a defect: an
    # asset row and an HTTP service row describe one endpoint, and two protocol
    # names for one port are one node with two aliases.  The defect the identity
    # work removed is the opposite shape -- one identity rendered as two nodes
    # with two keys -- and that can only be read from the merged graph, which is
    # what ``docs/v2/tools/asset_graph_probe.py`` does (r11/r10: duplicates 0).
    # (A first version of this metric counted shared keys and reported 3
    # "duplicates" for r11, i.e. it cried wolf about healthy merges.)
    _distinct_keys = {key for key in _asset_keys if key}
    metrics["asset_graph_distinct_key_count"] = len(_distinct_keys)
    metrics["asset_graph_key_alias_row_count"] = sum(
        1 for key in _asset_keys if key
    ) - len(_distinct_keys)
    # Rows whose ledger record is an observation but which are anchored to a
    # class by the row itself.  Historical producers wrote the class on the row,
    # not on the judgement; this counter must reach 0 once judgements carry
    # ``claim_kind``/class signals, after which only the ledger decides.
    metrics["ledger_kind_upgraded_by_row_class_count"] = sum(
        1
        for row in host_validation_findings
        if str(row.get("ledger_status") or "") == LEDGER_STATUS_ACCEPTED
        and str(row.get("ledger_claim_kind") or "") != LEDGER_KIND_FINDING
        and _row_is_class_anchored(row)
    )
    # Endpoint-level coverage: "we assessed the asset" is not the same claim as
    # "we requested every endpoint we found on it".  Both numbers are derived
    # from the stored surface and tool calls, so a partial run cannot look
    # complete.
    metrics["endpoint_discovered_count"] = endpoint_coverage["discovered_count"]
    metrics["endpoint_probed_count"] = endpoint_coverage["probed_count"]
    metrics["endpoint_surface_reviewed_count"] = endpoint_coverage[
        "surface_reviewed_count"
    ]
    metrics["endpoint_resolved_count"] = endpoint_coverage["resolved_count"]
    metrics["endpoint_unprobed_count"] = endpoint_coverage["unprobed_count"]
    metrics["endpoint_unresolved_count"] = endpoint_coverage["unresolved_count"]
    metrics["input_discovered_count"] = _input_coverage["discovered_count"]
    metrics["input_tested_count"] = _input_coverage["tested_count"]
    metrics["input_untested_count"] = _input_coverage["untested_count"]
    metrics["input_context_only_count"] = _input_coverage[
        "context_only_input_count"
    ]
    metrics["class_coverage_class_count"] = _class_coverage["class_count"]
    metrics["class_coverage_unit_count"] = _class_coverage["unit_count"]
    metrics["class_context_only_input_count"] = _class_coverage[
        "context_only_input_count"
    ]
    metrics["class_coverage_without_any_claim"] = _class_coverage["classes_without_any_claim"]
    metrics["class_coverage_with_accepted_claim"] = _class_coverage["classes_with_accepted_claim"]
    # whether a login-walled surface was entered at all.  This is not
    # a class coverage number; it is the access precondition for every class
    # behind the wall, so it is reported separately and it blocks the "covered"
    # reading instead of hiding inside "unresolved".
    metrics["auth_required_surface_uncovered"] = 1 if _auth_state["auth_required_uncovered"] else 0
    metrics["auth_login_surface_count"] = _auth_state["login_surface_count"]
    metrics["auth_attempt_count"] = _auth_state["auth_attempts"]
    metrics["auth_session_established_count"] = _auth_state["auth_sessions_established"]
    metrics["auth_session_unavailable_reason"] = _auth_state["auth_unavailable_reason"]
    metrics["auth_initial_unavailable_reason"] = _auth_state[
        "auth_initial_unavailable_reason"
    ]
    # hypotheses are durable objects with a lifecycle; the report carries
    # how many were proposed, how many are still open, and how they ended.
    from .hypothesis_ledger import (
        ledger_from_events as _hypothesis_ledger_from_events,
        summarize as _summarize_hypotheses,
    )

    _hypothesis_summary = _summarize_hypotheses(
        _hypothesis_ledger_from_events(events, judgement_ledger=_ledger)
    )
    for _key, _value in _hypothesis_summary.items():
        metrics[_key] = _value
    # Skill usage from recorded tool calls (Wave 6): the console already counts
    # searches/loads; the report now also carries *which* skills and whether the
    # absence of any call is explained.
    _skill_usage = build_skill_usage(events)
    metrics["skill_searched_count"] = _skill_usage["searched_count"]
    metrics["skill_loaded_count"] = _skill_usage["loaded_count"]
    metrics["skill_tool_call_count"] = _skill_usage["skill_tool_call_count"]
    metrics["skill_usage_reason"] = _skill_usage["reason"]
    metrics["skill_names_loaded"] = ", ".join(_skill_usage["loaded"][:10])
    # C12/C14: an index stays resident and a body only arrives through skill_load, so
    # the loaded body volume is a reading; a search that matched nothing is recorded
    # with the closest names the model was given.
    metrics["skill_body_tokens_loaded"] = _skill_usage["skill_body_tokens_loaded"]
    metrics["skill_miss_count"] = _skill_usage["skill_miss_count"]
    metrics["skill_miss_queries"] = ", ".join(_skill_usage["skill_miss_queries"][:5])
    metrics["skill_miss_with_closest_count"] = len(_skill_usage["skill_miss_closest"])
    metrics["skill_result_unreadable_count"] = _skill_usage["skill_result_unreadable_count"]
    # Knowledge usage (Wave 6): which queries hit, which found nothing, and
    # which had an unknown result shape.  "Retrieved 0" is no longer the only
    # thing the report can say.
    _knowledge_usage = build_knowledge_usage(events)
    metrics["knowledge_tool_call_count"] = _knowledge_usage["knowledge_tool_call_count"]
    metrics["knowledge_query_count"] = _knowledge_usage["query_count"]
    metrics["knowledge_matched_count"] = _knowledge_usage["matched_count"]
    metrics["knowledge_miss_count"] = _knowledge_usage["miss_count"]
    metrics["knowledge_usage_reason"] = _knowledge_usage["reason"]
    metrics["knowledge_miss_queries"] = ", ".join(_knowledge_usage["misses"][:5])
    # C15/C16: retrieval next to attribution.  "We loaded three Skills and read nine
    # chunks, and no verdict cites a source" is the shape that used to be invisible.
    _attribution = summarize_capability_attribution(events)
    metrics["skills_loaded_and_used_ratio"] = _attribution["skills_loaded_and_used_ratio"]
    metrics["knowledge_retrieved_and_used_ratio"] = _attribution[
        "knowledge_retrieved_and_used_ratio"
    ]
    metrics["claims_citing_skill_source_count"] = _attribution[
        "claims_citing_skill_source_count"
    ]
    metrics["claims_citing_knowledge_source_count"] = _attribution[
        "claims_citing_knowledge_source_count"
    ]
    metrics["claims_citing_experience_source_count"] = _attribution[
        "claims_citing_experience_source_count"
    ]
    metrics["capability_attribution_gap"] = _attribution["capability_attribution_gap"]
    metrics["model_authored_unit_count"] = _applicability["model_authored_unit_count"]
    metrics["model_authored_unit_ratio"] = _applicability["model_authored_unit_ratio"]
    metrics["narrowed_with_reason_ratio"] = _applicability["narrowed_with_reason_ratio"]
    metrics["zero_model_units_run"] = _applicability["zero_model_units_run"]
    metrics["applicability_unreviewed_unit_count"] = _applicability["unreviewed_unit_count"]
    # Skill contract (Wave 6): recommendations/rejections must be the model's,
    # with a basis, and "no contract at all" is an alarm rather than a zero.
    metrics["skill_contract_turn_count"] = _ledger_summary_for_coverage.get(
        "skill_contract_turn_count", 0
    )
    metrics["recommended_with_basis_ratio"] = _ledger_summary_for_coverage.get(
        "recommended_with_basis_ratio", 1.0
    )
    metrics["rejected_with_reason_ratio"] = _ledger_summary_for_coverage.get(
        "rejected_with_reason_ratio", 1.0
    )
    metrics["zero_skill_contract_turns"] = _ledger_summary_for_coverage.get(
        "zero_skill_contract_turns", True
    )
    # which claim leaned on which source, and whether the ones that used none
    # said why.  These are readings, not gates: a claim needs no source, but an
    # unexplained one is what the report has to be able to show.
    metrics["claim_source_entry_count"] = _ledger_summary_for_coverage.get(
        "claim_source_entry_count", 0
    )
    metrics["claims_with_source_count"] = _ledger_summary_for_coverage.get(
        "claims_with_source_count", 0
    )
    metrics["claims_without_source_reason"] = _ledger_summary_for_coverage.get(
        "claims_without_source_reason", 0
    )
    # The report metrics are scalars by contract; the per-kind counts travel as a
    # JSON string so nothing is lost and the field stays a string.
    metrics["source_kind_counts"] = json.dumps(
        _ledger_summary_for_coverage.get("source_kind_counts", {}),
        ensure_ascii=False,
        sort_keys=True,
    )
    # Sub-agent lifecycle (Wave 6 §4.4): creating a sub-agent is not the same as
    # executing it, and executing it is not the same as using its result.
    _subagent_decisions = [
        record.subagent_usage
        for record in ledger_for_events_cached(engagement.engagement_id, events).records.values()
        if record.record_type == "subagent_usage" and record.subagent_usage
    ]
    _subagents = summarize_subagents(collect_subagents(events), _subagent_decisions)
    metrics["subagent_spawned_count"] = _subagents["subagent_spawned_count"]
    metrics["subagent_executed_count"] = _subagents["subagent_executed_count"]
    metrics["subagent_never_executed_count"] = _subagents["subagent_never_executed_count"]
    metrics["subagent_results_reported_count"] = _subagents["subagent_results_reported_count"]
    metrics["unconsumed_subagent_result_count"] = _subagents["unconsumed_subagent_result_count"]
    # the readings that say *why* a run looked the way it did -- was the model
    # asked where it could be asked, was it held back and for what reason, did its
    # tool failures get repaired, and did the contract speak the model's language?
    # Each one is a fact with its reason attached; none of them is a gate.
    _participation = summarize_model_participation(events)
    metrics["model_route_decision_count"] = _participation["model_route_decision_count"]
    # The report metrics are scalars by contract; the per-node breakdown travels
    # as JSON so nothing is lost and the field stays a string.
    metrics["model_route_decision_points"] = json.dumps(
        _participation["model_route_decision_points"], ensure_ascii=False, sort_keys=True
    )
    metrics["model_proposal_present_count"] = _participation["model_proposal_present_count"]
    metrics["model_proposal_absent_count"] = _participation["model_proposal_absent_count"]
    metrics["model_proposal_illegal_count"] = _participation["model_proposal_illegal_count"]
    metrics["model_proposal_recovered_count"] = _participation["model_proposal_recovered_count"]
    _limitations = summarize_platform_limitations(events)
    metrics["platform_limitation_total"] = _limitations["platform_limitation_total"]
    metrics["platform_limitation_counts"] = json.dumps(
        _limitations["platform_limitation_counts"], ensure_ascii=False, sort_keys=True
    )
    _tool_failures = summarize_tool_failures(events)
    metrics["tool_failure_count"] = _tool_failures["tool_failure_count"]
    metrics["tool_failure_repaired_count"] = _tool_failures["tool_failure_repaired_count"]
    metrics["tool_failure_repeated_count"] = _tool_failures["tool_failure_repeated_count"]
    metrics["tool_failure_no_retry_count"] = _tool_failures["tool_failure_no_retry_count"]
    metrics["tool_failure_repaired_ratio"] = _tool_failures["tool_failure_repaired_ratio"]
    metrics["tool_failure_by_class"] = json.dumps(
        _tool_failures["tool_failure_by_class"], ensure_ascii=False, sort_keys=True
    )
    metrics["tool_failure_class_mismatch_count"] = _tool_failures[
        "tool_failure_class_mismatch_count"
    ]
    # C10: a capability gap the run walked away from instead of searching.  The failure
    # feedback names tool_search; this is the number that says whether the naming landed.
    metrics["capability_gap_without_search_count"] = _tool_failures[
        "capability_gap_without_search_count"
    ]
    # C11: the other half of the tool surface -- did the run use a tool it had to
    # search for?  "Never searched" and "searched and used nothing" are different
    # readings, so the search count travels with the usage count.
    _discovery = summarize_tool_discovery_usage(events)
    metrics["tool_discovery_search_count"] = _discovery["tool_discovery_search_count"]
    metrics["tool_discovery_surfaced_distinct_count"] = _discovery[
        "tool_discovery_surfaced_distinct_count"
    ]
    metrics["tools_used_from_search_count"] = _discovery["tools_used_from_search_count"]
    metrics["tools_used_from_search_distinct_count"] = _discovery[
        "tools_used_from_search_distinct_count"
    ]
    metrics["tools_used_from_search"] = ", ".join(_discovery["tools_used_from_search"][:12])
    metrics["tools_used_from_search_ratio"] = _discovery["tools_used_from_search_ratio"]
    metrics["tool_discovery_conversion_ratio"] = _discovery[
        "tool_discovery_conversion_ratio"
    ]
    metrics["tool_discovery_search_yield_ratio"] = _discovery[
        "tool_discovery_search_yield_ratio"
    ]
    metrics["tool_discovery_unreadable_result_count"] = _discovery[
        "tool_discovery_unreadable_result_count"
    ]
    # C17: what the intel path produced (obligations from a fingerprint) and what it
    # could not (a lookup with no class request or no unit).  External intel never
    # confirms, so the count of accepted findings that leaned on it stays visible too.
    _intel = summarize_intel_obligations(events)
    metrics["intel_lookup_count"] = _intel["intel_lookup_count"]
    metrics["intel_lookup_with_candidates_count"] = _intel["intel_lookup_with_candidates_count"]
    metrics["intel_obligation_count"] = _intel["intel_obligation_count"]
    metrics["intel_lookup_without_class_request"] = ", ".join(
        _intel["intel_lookup_without_class_request"][:5]
    )
    metrics["intel_lookup_without_target"] = ", ".join(
        _intel["intel_lookup_without_target"][:5]
    )
    # C20: the shape of the context curve.  A prompt that grows with the run is the
    # "summary sitting in the chain" failure; folding keeps first and last in a band.
    _growth = summarize_context_growth(events)
    metrics["context_model_call_count"] = _growth["context_model_call_count"]
    metrics["context_prompt_tokens_first"] = _growth["context_prompt_tokens_first"]
    metrics["context_prompt_tokens_last"] = _growth["context_prompt_tokens_last"]
    metrics["context_prompt_tokens_median"] = _growth["context_prompt_tokens_median"]
    metrics["context_last_over_first"] = _growth["context_last_over_first"]
    # C50/C51: the report is written once after the run closes, and learning waits behind
    # the approval gate.  Drafts, documents and revisions are the readings that say so.
    _placement = summarize_report_and_learning_placement(events)
    metrics["report_draft_created_count"] = _placement["report_draft_created_count"]
    metrics["report_document_count"] = _placement["report_document_count"]
    metrics["report_max_revision"] = _placement["report_max_revision"]
    metrics["skill_draft_created_count"] = _placement["skill_draft_created_count"]
    metrics["learning_candidate_entry_count"] = _placement["learning_candidate_entry_count"]
    # C24/C25: were the children bound to work, and did anybody work them?  The three
    # states are separate on purpose -- claimed / claim-missed / never offered -- because
    # only the third is the blind spot F55 could not distinguish.
    _subagents = summarize_subagent_binding(events)
    metrics["subagent_obligation_bound_count"] = _subagents["subagent_obligation_bound_count"]
    metrics["subagent_obligation_unbound_count"] = _subagents["subagent_obligation_unbound_count"]
    metrics["subagent_obligation_terminal_count"] = _subagents["subagent_obligation_terminal_count"]
    metrics["subagent_claim_blind_spot_count"] = _subagents["subagent_claim_blind_spot_count"]
    metrics["subagent_never_claimed_count"] = _subagents["subagent_never_claimed_count"]
    metrics["subagent_binding_readable"] = _subagents["subagent_binding_readable"]
    # whether the model's resource reads actually resolved, and in which uri
    # form -- "the reads all worked" and "the reads all missed" were the same
    # number before this row existed.
    _reads = summarize_artifact_reads(events)
    metrics["artifact_read_count"] = _reads["artifact_read_count"]
    metrics["artifact_read_resolved_count"] = _reads["artifact_read_resolved_count"]
    metrics["artifact_read_unresolved_count"] = _reads["artifact_read_unresolved_count"]
    metrics["artifact_read_resolvable_ratio"] = _reads["artifact_read_resolvable_ratio"]
    metrics["artifact_read_by_form"] = json.dumps(
        _reads["artifact_read_by_form"], ensure_ascii=False, sort_keys=True
    )
    metrics["artifact_read_failure_reasons"] = json.dumps(
        _reads["artifact_read_failure_reasons"], ensure_ascii=False, sort_keys=True
    )
    _dialect = summarize_dialect(events)
    metrics["dialect_rows_seen"] = _dialect["dialect_rows_seen"]
    metrics["dialect_rows_illegal"] = _dialect["dialect_rows_illegal"]
    metrics["dialect_normalization_rate"] = json.dumps(
        _dialect["dialect_normalization_rate"], ensure_ascii=False, sort_keys=True
    )
    # Report vs ledger consistency (review 01 §5.1 / ledger R10).  The two sets
    # are not forced equal yet -- a row may predate the ledger and a ledger claim
    # may be an observation the findings section correctly excludes -- so the
    # differences are *counted and named* instead of being invisible.
    metrics.update(
        _consistency
    )
    # Export consistency (review 07 P6): the markdown/CSV/PDF paths must describe
    # the same rows as the findings section; the readings below are the check.
    try:
        from types import SimpleNamespace

        from .report_export import export_consistency as _export_consistency

        _exports = _export_consistency(SimpleNamespace(sections=tuple(sections)))
        metrics["export_consistent"] = bool(_exports["consistent"])
        metrics["export_section_row_count"] = _exports["section_row_count"]
        metrics["export_all_csv_row_count"] = _exports["all_csv_data_row_count"]
        metrics["export_confirmed_csv_row_count"] = _exports["confirmed_csv_data_row_count"]
    except Exception:  # noqa: BLE001 - a metrics readout must never break a report
        pass
    # One source of truth for "how many findings were confirmed".
    #
    # The summary section row is built from the *assessment* (`confirmed` /
    # `len(candidate_findings)`), while the section below lists deduplicated
    # finding rows; an acceptance report was measured saying dozens of findings
    # in the header and in the channel-level `metrics`, while the rows
    # themselves carried only a handful of `status=confirmed`.  Three numbers for one fact
    # is exactly what makes a report unauditable, so the finding-level counts are
    # derived from the rows here and the assessment-level number is kept under an
    # explicit channel-level name.
    finding_items = tuple(findings_section.items) if findings_section is not None else ()
    # "Vulnerability findings" must contain findings.  A row that carries
    # neither a verdict nor evidence is a *surface observation* (the crawler
    # saw a catalogue page, a technology fingerprint, an interface) and used to
    # sit in the same list, which is why an all-observation report looked like
    # it had dozens of unverified findings.  The observations move to their own
    # section, with their own columns, and the four buckets still partition
    # every row across the two sections.
    observation_items = tuple(item for item in finding_items if _is_surface_observation(item))
    if observation_items:
        finding_items = tuple(item for item in finding_items if not _is_surface_observation(item))
        sections = _with_attack_surface_observations(
            sections,
            observation_items,
            response_language=response_language,
        )
        if findings_section is not None:
            updated = findings_section.model_copy(update={"items": finding_items})
            sections = tuple(
                updated if section.section_id == "vulnerability_findings" else section
                for section in sections
            )
            findings_section = updated
    confirmed_rows = sum(
        1 for item in finding_items if str(item.get("status") or "").strip().lower() == "confirmed"
    )
    candidate_rows = sum(
        1
        for item in finding_items
        if str(item.get("status") or "").strip().lower() == "candidate"
        or (
            not str(item.get("status") or "").strip()
            and not bool(item.get("verified"))
        )
    )
    # The observation rows now live in their own section; the count follows the
    # rows themselves so the four buckets still add up to every reported row.
    observation_rows = len(observation_items)
    unrated_rows = sum(
        1
        for item in finding_items
        if not str(item.get("status") or "").strip() and item.get("evidence_ids")
    )
    # The "channel level" counts are the ones from *before* the rows were re-bucketed, so they
    # default to whatever the metrics already carried -- but never to ``None``: this line reads
    # the key before the two lines below write it, and ``metrics: dict[str, int | float | bool
    # | str]`` has no ``None``, so a report built without flow metrics failed validation
    # outright (measured 2026-09-19: ``build_engagement_report`` with an empty flow raised
    # "Input should be a valid integer ... input_value=None").
    metrics["assessment_candidate_count"] = len(candidate_findings)
    metrics["channel_level_candidate_count"] = max(
        int(metrics.get("channel_level_candidate_count") or 0),
        int(metrics.get("candidate_finding_count") or 0),
        len(candidate_findings),
        candidate_rows,
    )
    metrics["confirmed_finding_count"] = confirmed_rows
    metrics["candidate_finding_count"] = candidate_rows
    metrics["observation_row_count"] = observation_rows
    metrics["unrated_row_count"] = unrated_rows
    # I6.1: who wrote the content of each row.  A field the model stated is
    # ``model``; a field it left out is published as ``unstated`` and says so; a
    # field the platform filled in from a table would be ``platform``, which is the
    # defect this reading exists to keep at zero (it used to be every row).
    _authorship = summarize_report_field_authorship(finding_items)
    metrics["report_field_authored_by"] = json.dumps(
        {field: _authorship[field] for field in CONTENT_FIELDS},
        ensure_ascii=False,
        sort_keys=True,
    )
    metrics["report_fields_from_platform_count"] = int(
        _authorship["report_fields_from_platform_count"]
    )
    # The header row is built by `_summary_section` from the assessment, so it
    # kept printing 43 while the rows below carried 8.  Rebuild that row from the
    # same row-derived counts (the assessment numbers stay, explicitly named), so
    # markdown header, `metrics` and the section rows all report one fact once.
    def _summary_row_from_rows(section: Any) -> Any:
        if str(getattr(section, "section_id", "")) != "summary":
            return section
        items = tuple(getattr(section, "items", ()) or ())
        if not items:
            return section
        head = dict(items[0])
        # Same rule as the metrics block: the channel-level counts are the pre-rebucket ones,
        # and a row that never carried them must fall back to the real counts rather than to
        # ``None`` (which would print an empty cell next to the counts beside it).
        head.setdefault(
            "channel_level_confirmed_count", head.get("confirmed_finding_count", confirmed_rows)
        )
        head.setdefault(
            "channel_level_candidate_count", head.get("candidate_finding_count", candidate_rows)
        )
        head["confirmed_finding_count"] = confirmed_rows
        head["candidate_finding_count"] = candidate_rows
        head["observation_row_count"] = observation_rows
        head["unrated_row_count"] = unrated_rows
        # The table takes the first eight keys, and the report's own metrics promise that the
        # four buckets add up to every reported row.  The channel-level pair is the pre-rebucket
        # duplicate of the first two, so it goes last; measured 2026-09-19, the row order cut
        # ``observation_row_count`` / ``unrated_row_count`` out of the published table.
        order = (
            "confirmed_finding_count",
            "candidate_finding_count",
            "observation_row_count",
            "unrated_row_count",
        )
        head = {key: head[key] for key in order} | {
            key: value for key, value in head.items() if key not in order
        }
        return section.model_copy(update={"items": (head, *items[1:])})

    if isinstance(sections, tuple):
        sections = tuple(_summary_row_from_rows(section) for section in sections)
    elif isinstance(sections, list):
        sections = [_summary_row_from_rows(section) for section in sections]
    executive_summary = _executive_summary(
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        host_evidence_syncs=host_evidence_syncs,
        agent_actions=agent_actions,
        flow=flow,
        response_language=response_language,
        scope_note=_scope_note_for(report_level, response_language),
        coverage=metrics,
    )
    safety_boundary = _safety_boundary(
        response_language,
        risk_mode=str(engagement.scope_snapshot.risk_mode or ""),
    )
    source_sha256 = _sha256_json(
        {
            "schema_version": REPORT_SCHEMA_VERSION,
            "engagement_id": engagement.engagement_id,
            "mission_id": mission_id,
            "conversation_id": conversation_id,
            "scope_snapshot_id": engagement.scope_snapshot.snapshot_id,
            "executive_summary": executive_summary,
            "safety_boundary": list(safety_boundary),
            "metrics": metrics,
            "readiness": _stable_readiness_payload(readiness),
            "conformance": _stable_conformance_payload(conformance),
            "sections": [section.model_dump(mode="json") for section in sections],
        }
    )
    project_name = (engagement.scope_snapshot.title or "").strip() or engagement.engagement_id
    raw_mission_title = (mission_title or "").strip()
    base_title = raw_mission_title or project_name
    if report_kind == "audit":
        title = (
            f"{base_title} 过程审计报告"
            if response_language == "zh-CN"
            else f"{base_title} Process Audit Report"
        )
    else:
        title = (
            f"{base_title} 测试报告"
            if response_language == "zh-CN"
            else f"{base_title} Test Report"
        )
    response = EngagementReportResponse(
        engagement_id=engagement.engagement_id,
        report_level=report_level,
        report_kind=report_kind,
        aggregates_from=aggregates_from,
        mission_id=mission_id,
        conversation_id=conversation_id,
        report_id=f"rpt_{source_sha256[:16]}",
        document_id=report_document_id(
            engagement.engagement_id,
            mission_id,
            conversation_id,
            response_language,
            report_kind,
        ),
        generated_at=generated_at,
        response_language=response_language,
        title=title,
        executive_summary=executive_summary,
        safety_boundary=safety_boundary,
        source_sha256=source_sha256,
        markdown_sha256="",
        metrics=metrics,
        sections=sections,
        evidence_number_map=evidence_number_map,
        markdown="",
        **_report_partial_state(host_runs, events),
    )
    # The platform does not author the report body.  This used to render the sections into a
    # full Markdown document, which made a platform-assembled file the report -- and every
    # stage-boundary draft copied it, so the operator's deliverable was written by templates
    # rather than by the model.  The operator's decision (2026-09-19): "肯定得是模型生成的要有
    # 意义，就不该有平台自己静态拼接渲染报告".  The sections and metrics below stay: they are
    # the machine view the console reads.  The body exists once the Report Writer has written it.
    return response


def apply_report_narrative(report: EngagementReportResponse, narrative: str) -> EngagementReportResponse:
    """Return a copy of the report with the narrative set and markdown re-rendered."""

    updated = report.model_copy(update={"narrative": normalize_narrative_headings(narrative)})
    markdown = _markdown_report(updated)
    return updated.model_copy(
        update={
            "markdown": markdown,
            "markdown_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
        }
    )


# Row fields the writer model owns.  Everything else on the row -- the
#: finding id, status, evidence ids, artifact uris, provenance -- is what the
#: platform proved, and stays exactly as it was.
_MODEL_ROW_FIELDS: tuple[tuple[str, str], ...] = (
    ("title", "title"),
    ("class", "category_label"),
    ("cwe", "cwe"),
    ("description", "description"),
    ("reproduction", "repro"),
)


def apply_report_finding_texts(
    report: EngagementReportResponse,
    finding_texts: Mapping[str, Mapping[str, str]] | None,
) -> tuple[EngagementReportResponse, dict[str, int]]:
    """Merge model-written finding text into the rendered rows.

    The model owns the prose: title, displayed class, CWE, severity, description
    and reproduction come from it.  The platform keeps the fallback for anything
    the model did not write, and keeps every machine-owned field untouched, so a
    model sentence can never change what the row *is* (its id, status, evidence).
    """

    texts = {str(key): dict(value) for key, value in (finding_texts or {}).items() if value}
    applied = {"applied": 0, "unknown": 0, "conflicts": 0}
    if not texts:
        return report, applied
    sections: list[Any] = []
    for section in report.sections:
        if section.section_id != "vulnerability_findings":
            sections.append(section)
            continue
        rows: list[Any] = []
        for item in section.items:
            row = dict(item) if isinstance(item, Mapping) else item
            finding_id = str(row.get("finding_id") or "") if isinstance(row, dict) else ""
            entry = texts.get(finding_id)
            if not entry or not isinstance(row, dict):
                rows.append(row)
                continue
            for source_key, row_key in _MODEL_ROW_FIELDS:
                value = str(entry.get(source_key) or "").strip()
                if value:
                    row[row_key] = value
            severity = str(entry.get("severity") or "").strip().lower()
            if severity in {"critical", "high", "medium", "low", "info"}:
                if severity != str(row.get("risk_level") or "").strip().lower():
                    applied["conflicts"] += 1
                row["risk_level"] = severity
                row["risk_label"] = _zh_risk_label(severity) if row.get("risk_label") else severity
                row["risk_basis"] = "model"
            row["text_source"] = "model"
            rows.append(row)
            applied["applied"] += 1
        sections.append(section.model_copy(update={"items": tuple(rows)}))
    # model_copy does not revalidate. Keep tuple-backed collection fields so
    # later JSON serialization does not emit Pydantic serializer warnings or
    # leave the in-memory report in a shape the schema does not describe.
    updated = report.model_copy(update={"sections": tuple(sections)})
    if not applied["applied"]:
        return report, applied
    if not str(getattr(report, "markdown", "") or "").strip():
        # Nothing to keep in sync (a caller that has not rendered yet); the row
        # fields are still merged.
        return updated, applied
    markdown = _markdown_report(updated)
    return (
        updated.model_copy(
            update={
                "markdown": markdown,
                "markdown_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
            }
        ),
        applied,
    )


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


def _actionable_agent_actions(
    candidates: tuple[Any, ...],
    *,
    engagement_id: str,
    host_runs: tuple[Any, ...],
) -> tuple[Any, ...]:
    """Operator cards that are still actionable, using the console's own rule.

    The console has always hidden stale worker-report cards
    (`_actionable_agent_action_candidates`), while the report counted the raw
    candidate stream: the same engagement reported "7 open agent actions" while
    the operator saw none.  Report and console must agree, so the filtered set
    is the one that gets counted (the raw count is kept under an explicit
    ``agent_action_recorded_count``).  The import is function-level because
    ``app_helpers`` imports this module.
    """

    try:
        from .app_helpers import _actionable_agent_action_candidates

        return _actionable_agent_action_candidates(
            engagement_id,
            tuple(candidates),
            host_runs=tuple(host_runs),
        )
    except Exception:  # noqa: BLE001 - a projection failure must not fail the report
        return tuple(candidates)


def _executive_summary(
    *,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    host_evidence_syncs: tuple[HostRunEvidenceSyncRecord, ...],
    agent_actions: tuple[Any, ...],
    flow: dict[str, Any],
    response_language: ResponseLanguage = "en-US",
    scope_note: str = "",
    coverage: Mapping[str, Any] | None = None,
) -> str:
    approved_count = sum(1 for asset in assets if asset.status.value == "approved")
    url_count = len(assessment.web_surface.urls) if assessment else 0
    finding_count = len(assessment.candidate_findings) if assessment else 0
    open_action_count = sum(1 for action in agent_actions if action.status.value in {"awaiting_user", "ready_for_retry", "proposed"})
    suffix = f"\n\n{scope_note}" if scope_note else ""
    # What the run did *not* reach belongs in the same breath as what it did.  The summary
    # counted only open agent actions, so a run with 155 unresolved obligations and 5
    # never-requested endpoints opened with "0 open agent action(s)" and read as clean
    # (measured on the fourth acceptance run, 2026-09-21).  These are readings, not prose --
    # the narrative itself is the report writer's job.
    unprobed = int(
        (coverage or {}).get(
            "endpoint_unresolved_count",
            (coverage or {}).get("endpoint_unprobed_count") or 0,
        )
        or 0
    )
    classes = int((coverage or {}).get("class_coverage_class_count") or 0)
    classes_without_claim = int((coverage or {}).get("class_coverage_without_any_claim") or 0)
    coverage_zh = (
        f"覆盖读数：已发现端点中有 {unprobed} 个既未请求也未完成带依据的 surface review；"
        f"{classes} 个结构建议类别中有 {classes_without_claim} 个没有声明"
        "（这是探索提示，不是强制类别矩阵）。"
    )
    coverage_en = (
        f"Coverage: {unprobed} discovered endpoint(s) were neither requested nor closed by an evidence-backed surface review; "
        f"{classes_without_claim} of {classes} structural class suggestion(s) carry no claim "
        "(advisory exploration, not a mandatory class matrix)."
    )
    if response_language == "zh-CN":
        phase_label = _zh_flow_phase(str(flow.get("current_phase") or "unknown"))
        return (
            f"当前阶段为 {phase_label}。"
            f"本次任务包含 {len(assets)} 个资产、{approved_count} 个已批准资产、"
            f"{url_count} 个已观测 Web URL、{finding_count} 个非破坏性 Web 候选发现、"
            f"{len(host_runs)} 条主机深测任务记录、{len(host_evidence_syncs)} 个已同步的主机深测证据包，"
            f"以及 {open_action_count} 个等待修复、重试、审批或恢复的 Agent 动作。"
            f"{coverage_zh}{suffix}"
        )
    return (
        f"Current phase is {_en_flow_phase(str(flow.get('current_phase') or 'unknown'))}. "
        f"The engagement contains {len(assets)} asset(s), {approved_count} approved asset(s), "
        f"{url_count} observed Web URL(s), {finding_count} non-destructive Web candidate finding(s), "
        f"{len(host_runs)} Host Agent run record(s), {len(host_evidence_syncs)} synced host evidence package(s), "
        f"and {open_action_count} open agent action(s) for repair, retry, approval or recovery. "
        f"{coverage_en}{suffix}"
    )


def _zh_flow_phase(value: str) -> str:
    normalized = value.strip().lower()
    labels = {
        "engagement_created": "任务已创建",
        "asset_discovery": "资产发现",
        "scope_confirmation": "范围确认",
        "web_surface_assessment": "Web 攻击面评估",
        "target_selection": "目标选择",
        "handoff_ready": "Host 交接就绪",
        "host_pentest_prepared": "Host 深测已准备",
        "host_run_start": "Host 运行准备",
        "host_pentest_running": "Host 深测运行中",
        "host_pentest_completed": "Host 深测已完成",
        "host_pentest_failed": "Host 深测失败",
        "host_run_review": "Host 运行复核",
        "report": "报告汇总",
    }
    return labels.get(normalized, value.replace("_", " "))


def _en_flow_phase(value: str) -> str:
    """The same phase, in the words the English report reads.

    The English branch used to interpolate the internal phase code, so a client report opened
    with "Current phase is web_surface_assessment" -- a state-machine node name.
    """

    normalized = value.strip().lower()
    labels = {
        "engagement_created": "engagement created",
        "asset_discovery": "asset discovery",
        "scope_confirmation": "scope confirmation",
        "web_surface_assessment": "Web attack surface assessment",
        "target_selection": "target selection",
        "handoff_ready": "ready for Host handoff",
        "host_pentest_prepared": "Host deep test prepared",
        "host_run_start": "Host run starting",
        "host_pentest_running": "Host deep test running",
        "host_pentest_completed": "Host deep test completed",
        "host_pentest_failed": "Host deep test failed",
        "host_run_review": "Host run review",
        "report": "reporting",
    }
    return labels.get(normalized, value.replace("_", " "))


def _safety_boundary(
    response_language: ResponseLanguage,
    *,
    risk_mode: str = "",
) -> tuple[str, ...]:
    normalized_mode = str(risk_mode or "").strip().lower()
    if response_language == "zh-CN":
        lines = [
            "核对目标、授权范围、模型供应商和风险模式后，系统才会把 Web/ASM 结果交接到隔离的主机深测任务。",
            "Stage 1 Web Asset Intelligence 默认只执行非破坏性分析与验证，发现结果进入候选证据。",
            "Stage 2 handoff 需要已批准且适合深测的资产；Web/域名资产需要 Web surface 覆盖，用户明确给出的 IP/service 可直接进入 Host review。",
            "同步的 Host 证据必须绑定目标，并引用 run artifact，不在报告中嵌入原始敏感输出。",
            "报告引用目标侧证据 artifact，不嵌入原始工具长输出或 secret。",
        ]
        if normalized_mode == "open_mode":
            lines.insert(
                3,
                "当前为完全放开模式：授权范围内的批准动作可由系统自动执行，Scope/RoE/工具策略和证据门仍然强制执行；越界动作继续阻断。",
            )
        elif normalized_mode == "manual_review":
            lines.insert(3, "当前为人工审核模式：高风险动作和资产交接需要操作员明确批准。")
        else:
            lines.insert(3, "当前为安全模式：只执行非破坏性检查，高风险动作不会自动升级。")
        return tuple(lines)
    lines = [
        "Stage 1 Web Asset Intelligence remains non-destructive and records candidate findings only.",
        "Stage 2 handoff requires approved Stage2-ready assets: Web/domain assets need Web surface coverage, while explicit IP/service targets may enter direct Host review.",
        "Synced Host evidence stays target-bound and references run artifacts rather than embedding raw content.",
        "The report references target-bound evidence artifacts and does not embed raw tool output or secrets.",
    ]
    if normalized_mode == "open_mode":
        lines.insert(
            2,
            "Open mode auto-approves authorized actions; Scope, RoE, tool policy and evidence gates remain enforced, and out-of-scope actions stay blocked.",
        )
    elif normalized_mode == "manual_review":
        lines.insert(2, "Manual-review mode requires explicit operator approval for high-risk actions and handoffs.")
    else:
        lines.insert(2, "Safe mode permits non-destructive checks only; it never auto-escalates to high-risk actions.")
    return tuple(lines)


_ZH_SECTION_TEXT: dict[str, tuple[str, str]] = {
    "summary": ("测试结论", "确认发现、候选发现、最高风险等级与阶段进度。"),
    "scope": ("授权范围与边界", "Stage 1 和 Stage 2 共用的不可变授权快照。"),
    "assets": ("资产清单", "当前 Engagement 中发现、归一化和审批后的资产。"),
    # The platform's own component names stay out of a reader-facing string: the report-writer
    # prompt forbids internal ids and field names in the prose, and the same rule applies to the
    # section headers the platform writes itself (measured 2026-09-21: r23's Chinese report
    # carried "Web Asset Intelligence Agent" and a section titled "Host Pentest Run").
    "web_surface": ("Web 攻击面", "测绘阶段发现的 URL、技术栈、WAF/CDN 与入口信号。"),
    "web_findings": ("候选安全发现", "非破坏性验证得到的 Web 暴露面、弱配置或漏洞候选。"),
    "evidence": ("证据引用", "所有结论引用的目标绑定证据、artifact、session 或 readback 指针。"),
    "host_runs": ("主机深测任务", "已准备或执行的主机深测任务。"),
    "host_tool_runtime": ("主机深测工具运行时", "主机深测 Agent 的工具清单、上下文包与本地执行桥接状态。"),
    "host_evidence": ("主机深测证据同步", "从主机深测任务同步回平台的证据包。"),
    "agent_actions": ("Agent 动作队列", "等待用户审批、重试、修复或恢复的 Agent 动作。"),
    "runtime_dispatch_decisions": ("运行时调度决策", "任务调度器对任务、阻塞点与重试机会的结构化判断。"),
    "remediation": ("修复建议汇总", "基于当前候选发现、证据和流程状态生成的修复与下一步建议。"),
    "flow_state": ("流程状态", "两阶段 Agent 流程的当前阶段、阻塞点和推荐动作。"),
    "readiness": ("就绪度", "迁移到 Kali 或进入真实工具/模型执行前的就绪检查。"),
    "conformance": ("实现符合度", "当前实现与 V2 成熟 Agent 目标之间的符合度、差距和下一步。"),
    "audit": ("审计事件", "Engagement 的追加式事件流摘要。"),
}


def _localize_sections(
    sections: tuple[ReportSection, ...],
    *,
    response_language: ResponseLanguage,
) -> tuple[ReportSection, ...]:
    if response_language != "zh-CN":
        return sections
    localized: list[ReportSection] = []
    for section in sections:
        zh = _ZH_SECTION_TEXT.get(section.section_id)
        if zh is None:
            localized.append(section)
            continue
        title, summary = zh
        localized.append(section.model_copy(update={"title": title, "summary": summary}))
    return tuple(localized)


def _stage_reports_section(
    child_reports: tuple[dict[str, Any], ...],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """Project-level roll-up of the ASM/Host stage reports (B3)."""
    zh = response_language == "zh-CN"
    rows = []
    for item in child_reports:
        rows.append(
            {
                "mission_id": str(item.get("mission_id") or ""),
                "mission_type": str(item.get("mission_type") or ""),
                "title": str(item.get("title") or ""),
                "report_status": str(item.get("report_status") or "none"),
                "report_id": str(item.get("report_id") or ""),
                "report_revision": int(item.get("report_revision") or 0),
            }
        )
    return ReportSection(
        section_id="stage_reports",
        title=("Stage reports" if not zh else "阶段报告"),
        summary=(
            "Project-level roll-up of the ASM and Host stage reports."
            if not zh
            else "项目级聚合 ASM 与 Host 阶段报告的状态与编号。"
        ),
        items=_bounded_items(tuple(rows)),
    )


def _finding_description(finding: Any, response_language: ResponseLanguage = "en-US") -> str:
    zh = response_language == "zh-CN"
    target = str(finding.url or "") if getattr(finding, "url", None) else ""
    param = str(finding.param or "") if getattr(finding, "param", None) else ""
    detail = " ".join(str(item) for item in _strings_from_any(getattr(finding, "detail", "") or getattr(finding, "notes", "") or "")).strip()
    if zh:
        text = f"目标 {target or '未知'}上发现了‬{getattr(finding, 'title', '') or '未命名发现'}。"
        if param:
            text += f"参数：{param}。"
        if detail:
            text += f" 详情：{_compact_text(detail, 300)}"
        return text
    text = f"{getattr(finding, 'title', '') or 'Unnamed finding'} on target {target or 'unknown'}."
    if param:
        text += f" Parameter: {param}."
    if detail:
        text += f" Detail: {_compact_text(detail, 300)}"
    return text


#: The scope block's own *values*, in words.  The header map fixed the table's headers (C.70);
#: the values still printed the platform's tokens -- `risk_mode: open_mode` and
#: `quotas: passive_candidates=10000, dns_verification=500…` reached the reader in **both**
#: languages (measured 2026-09-19).  One map, two readers: the report renderer below and the
#: dossier shaper in ``app.py`` (``_readable_scope``), which used to keep a Chinese-only copy.
RISK_MODE_LABELS: dict[str, dict[str, str]] = {
    "en-US": {
        "open_mode": "Open mode",
        "safe_mode": "Safe mode",
        "manual_review": "Manual review",
    },
    "zh-CN": {
        "open_mode": "完全放开模式",
        "safe_mode": "安全模式",
        "manual_review": "人工复核",
    },
}

QUOTA_LABELS: dict[str, dict[str, str]] = {
    "en-US": {
        "passive_candidates": "Passive candidate assets",
        "dns_verification": "DNS verifications",
        "http_probe": "HTTP probes",
        "port_scan": "Port scans",
        "deep_test_targets": "Deep-test targets",
        "auto_approve_candidates": "Auto-approve candidates",
    },
    "zh-CN": {
        "passive_candidates": "被动候选资产上限",
        "dns_verification": "DNS 验证上限",
        "http_probe": "HTTP 探测上限",
        "port_scan": "端口扫描上限",
        "deep_test_targets": "深测目标上限",
        "auto_approve_candidates": "候选自动批准",
    },
}


def _scope_section(
    scope: ScopePolicySnapshot,
    *,
    scope_note: str = "",
    response_language: str = "en-US",
) -> ReportSection:
    zh = response_language == "zh-CN"
    risk_labels = RISK_MODE_LABELS["zh-CN" if zh else "en-US"]
    quota_labels = QUOTA_LABELS["zh-CN" if zh else "en-US"]
    separator = "：" if zh else ": "
    item: dict[str, Any] = {
        "snapshot_id": scope.snapshot_id,
        "allowed_roots": list(scope.allowed_roots),
        "risk_mode": risk_labels.get(scope.risk_mode.value, scope.risk_mode.value),
        "denied_patterns": list(scope.denied_patterns),
        # A dict is rendered cell-by-cell as ``key=value``, which is how the raw quota field
        # names reached the reader; a list of labelled pairs reads as facts instead.
        "quotas": [
            f"{quota_labels.get(key, key)}{separator}{value}"
            for key, value in sorted(scope.quotas.model_dump(mode="json").items())
        ],
        "credential_ref_count": len(scope.credential_refs),
        "created_at": scope.created_at.isoformat(),
    }
    if scope_note:
        # The report level decides what "confirmed" can mean here, so it belongs
        # to the scope statement rather than to a footnote.
        item["scope_note"] = scope_note
    return ReportSection(
        section_id="scope",
        title="Scope and authorization",
        summary="Immutable authorization snapshot used by Stage 1 and Stage 2.",
        items=(item,),
    )


def _asset_section(assets: tuple[Asset, ...]) -> ReportSection:
    items = [
        {
            # No platform asset id: the row already carries the target itself, and a second,
            # unreadable identifier next to it is noise in a document (C.70b).
            "type": asset.asset_type.value,
            "value": asset.value,
            "status": asset.status.value,
            "ownership_confidence": asset.ownership_confidence.value,
            "risk_flags": list(asset.risk_flags),
            "source_count": len(asset.sources),
        }
        for asset in assets
    ]
    return ReportSection(
        section_id="assets",
        title="Assets and operator decisions",
        summary="Normalized assets with approval state and boundary hints.",
        items=_bounded_items(items),
    )


def _web_surface_section(assessment: WebAssessmentRecord | None) -> ReportSection:
    if assessment is None:
        return ReportSection(
            section_id="web_surface",
            title="Web attack surface",
            summary="No Web surface assessment has been recorded yet.",
        )
    surface = assessment.web_surface
    items: list[dict[str, Any]] = [
        {
            "assessed_asset_ids": list(assessment.asset_ids),
            "urls": list(surface.urls),
            "observed_paths": list(surface.observed_paths),
            "api_endpoints": list(surface.api_endpoints),
            "admin_interfaces": list(surface.admin_interfaces),
            "login_interfaces": list(surface.login_interfaces),
            "exposure_signals": list(surface.exposure_signals),
            "technologies": list(surface.technologies),
            "waf": surface.waf,
            "cdn": surface.cdn,
            "services": list(surface.services),
            "service_observation_count": len(surface.service_observations),
            "relation_count": len(assessment.relations),
        }
    ]
    items.extend(
        {
            "service_id": observation.service_id,
            "host": observation.host,
            "port": observation.port,
            "service": observation.service,
            "url": observation.url,
            "status_code": observation.status_code,
            "title": observation.title,
            "technologies": list(observation.technologies),
            "evidence_ids": [ref.evidence_id for ref in observation.evidence_refs],
        }
        for observation in surface.service_observations
    )
    return ReportSection(
        section_id="web_surface",
        title="Web attack surface",
        summary="Approved Stage 1 Web surface observations and asset-service relations.",
        items=_bounded_items(items),
    )


def _is_surface_observation(item: Mapping[str, Any]) -> bool:
    """A row with no verdict and no evidence is a surface observation."""

    status = str(item.get("status") or "").strip().lower()
    if status == "observation":
        # An explicit deterministic verdict ("this is a scanner/technology
        # observation, not a finding") belongs in the observations module too.
        return True
    return not status and not item.get("evidence_ids")


_MODEL_FINDING_REQUIRED_FIELDS = ("impact", "poc", "remediation")


def _missing_model_finding_fields(row: Mapping[str, Any]) -> tuple[str, ...]:
    """Return required finding prose the model did not author.

    A ledger-accepted *coverage* claim (for example the objective's
    ``target_review``) proves that a surface was reviewed; it is not a
    vulnerability.  When such a row reaches the report without the finding
    fields the claim contract requires, publishing it as a confirmed finding
    inflates the result and invents an impact the model never stated.
    """

    return tuple(
        field
        for field in _MODEL_FINDING_REQUIRED_FIELDS
        if not str(row.get(field) or "").strip()
    )


#: Scanner/template titles that describe an observation, not a proven
# vulnerability.  Measured on the r8 acceptance run: 12 of the 26 finding rows
#: were rows like "Cookies without HttpOnly attribute - Detect",
#: "Wappalyzer Technology Detection" or "Web server disclosure: Apache/2.4.25"
#: that carried evidence but no verdict at all, so they sat in the findings
#: section as "unrated" and made the report look like it had 17 unresolved
#: findings.  They are observations; the deterministic rule below says so
#: explicitly instead of leaving the bucket empty.
_OBSERVATION_TITLE_MARKERS = (
    " - detect",
    " detection",
    "detection -",
    "fingerprint",
    "disclosure:",
    "autoindex",
    "directory listing",
    "missing security header",
    "cookie",
)


def _deterministic_observation_verdict(row: Mapping[str, Any]) -> dict[str, Any]:
    """Label scanner/technology rows as observations when no proof is bound.

    Only rows that *have no target-bound host proof* are eligible: the moment a
    channel carries L4/L5/command evidence it is a finding and must be judged on
    that evidence, never reclassified by its title.
    """

    if str(row.get("status") or "").strip() or row.get("host_proof_refs") or row.get("verified"):
        return dict(row)
    title = str(row.get("title") or "").lower()
    if not any(marker in title for marker in _OBSERVATION_TITLE_MARKERS):
        return dict(row)
    updated = dict(row)
    updated["status"] = "observation"
    updated["downgrade_reason"] = "scanner_observation_without_target_bound_proof"
    updated["downgrade_reason_label"] = (
        "扫描器/技术指纹观测（无目标绑定实证），不是漏洞结论"
    )
    return updated


def _scope_note_for(report_level: str, response_language: ResponseLanguage) -> str:
    """Say what a single-mission report does and does not conclude.

    A Stage-1 (ASM) or Host mission report only owns its own evidence, so it can
    legitimately contain zero confirmed findings; without this sentence an
    operator reading the mission scope concludes that reporting is broken (and
    the confirmed-findings CSV really is header-only).  The project scope is
    where the confirmed result lives, and the note points there.
    """

    level = str(report_level or "")
    if not level.startswith("mission_"):
        return ""
    if str(response_language).lower().startswith("zh"):
        return (
            "**报告范围说明**：本报告只覆盖该任务自身的证据与结论；"
            "如果“已确认发现”为 0，表示**本任务范围内**没有已确认结论，"
            "跨任务汇总的确认结论见“项目范围”报告，"
            "本报告中的攻击面观测不计为漏洞发现。"
        )
    return (
        "**Scope note**: this report covers only this mission's own evidence and conclusions. "
        "An empty confirmed-findings list means nothing was confirmed *within this mission*; "
        "the aggregated confirmed result is in the project-scope report, and the "
        "attack-surface observations in this report are not findings."
    )


_BARE_SCANNER_LABEL_SUFFIXES = (" - detect", " - detection", " detection")
_BARE_SCANNER_LABELS = frozenset(
    {
        "tech-detect",
        "technology detection",
        "waf detection",
        "cdn detection",
        "http missing security headers",
        "missing security headers",
        "fingerprinthub-web-fingerprints",
        "exposed-config",
        "known_cve",
    }
)


def _is_bare_scanner_label(title: str) -> bool:
    """True for scanner-template / template-id labels that assert nothing.

    These rows carry no target and no parameter, so they are the tool's own
    naming rather than an observation about the engagement's assets.  A label
    that also reports a *negative* (``WAF detected: None``) is equally empty:
    there is nothing an operator can act on.
    """

    text = str(title or "").strip().casefold()
    if not text:
        return True
    if text in _BARE_SCANNER_LABELS:
        return True
    if re.search(r"\b(?:none|not detected|no waf|disabled)\b", text):
        return True
    return any(text.endswith(suffix) for suffix in _BARE_SCANNER_LABEL_SUFFIXES)


def _attack_surface_observations_section(
    items: tuple[Mapping[str, Any], ...],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """The attack-surface observations, in their own section with own columns.

    These rows are what the crawler/surface probe actually *saw* (a module
    index, a technology fingerprint, an exposed interface).  They carry no
    evidence and no verdict, so they are not findings; keeping them in the
    findings list inflated the report and made "N findings" mean nothing.  The
    section is deliberately explicit about that difference instead of hiding
    the rows: an unprobed or unexplained observation must stay visible.
    """

    zh = response_language == "zh-CN"
    # A scanner-template label with no target and no parameter is not an
    # observation of *this* target.  r11's report listed rows such as
    # "WAF Detection", "Gitignore Config - Detect", "Wappalyzer Technology
    # Detection" and "WAF detected: None" -- tool artifacts and negative
    # results dressed up as findings.  Exact duplicates are merged too.
    rows: list[dict[str, Any]] = []
    seen_observations: set[tuple[str, str, str]] = set()
    for item in items:
        title = str(item.get("title") or "").strip()
        target = str(item.get("target") or "").strip()
        param = str(item.get("param") or "").strip()
        if not title:
            continue
        if not target and not param and _is_bare_scanner_label(title):
            continue
        key = (title.casefold(), target.casefold(), param.casefold())
        if key in seen_observations:
            continue
        seen_observations.add(key)
        evidence_ids = tuple(str(value) for value in item.get("evidence_ids") or () if str(value))
        rows.append(
            {
                "observation": title,
                "category": str(item.get("category_label") or item.get("category") or ""),
                "target": target,
                "parameter": param,
                "evidence_count": len(evidence_ids),
                "evidence_refs": ", ".join(evidence_ids[:6]),
                "verdict": (
                    "观察（未定级；已绑定证据）"
                    if zh and evidence_ids
                    else "observation (not a finding; evidence attached)"
                    if evidence_ids
                    else "观察（无证据、未定级）"
                    if zh
                    else "observation (no evidence, no verdict)"
                ),
                "next_step": (
                    "需要升级为发现时，用工具对端点取实证并写入证据引用"
                    if zh
                    else "to promote it, probe the endpoint with a tool and bind evidence"
                )
                if not evidence_ids
                else (
                    "保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现"
                    if zh
                    else "keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding"
                ),
            }
        )
    return ReportSection(
        section_id="attack_surface_observations",
        title="攻击面观测" if zh else "Attack-surface observations",
        summary=(
            f"共 {len(rows)} 条测绘观测：这些是爬取/探测看到的事实，"
            "不等同于漏洞发现；已绑定证据的观测保留其引用。"
            if zh
            else f"{len(rows)} mapping observation(s): facts the crawl/probe saw. "
            "They are not findings; any bound evidence is retained on the row."
        ),
        items=tuple(rows),
    )


def _with_attack_surface_observations(
    sections: Sequence[ReportSection],
    items: tuple[Mapping[str, Any], ...],
    *,
    response_language: ResponseLanguage = "en-US",
) -> tuple[ReportSection, ...]:
    """Insert the observations section directly before the findings section."""

    if not items:
        # An empty module is noise: say nothing rather than print a heading with
        # "0 observations" and no rows.
        return tuple(sections)
    observations = _attack_surface_observations_section(items, response_language=response_language)
    result: list[ReportSection] = []
    inserted = False
    for section in sections:
        if section.section_id == "vulnerability_findings" and not inserted:
            result.append(observations)
            inserted = True
        result.append(section)
    if not inserted:
        result.append(observations)
    return tuple(result)


#: How many per-class coverage rows the report lists before summarising.
MAX_COVERAGE_CLASS_ROWS = 24


def _verification_consistency_section(
    consistency: Mapping[str, Any],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """State, in the report, whether the confirmed rows and the ledger agree.

    Review 07 (P1/P2) keeps findings, observations and their evidence apart; this
    section is the place a reader can see that the two counting paths agree -- or
    exactly how they disagree -- instead of having to trust a single total.
    """

    zh = response_language == "zh-CN"
    rows = int(consistency.get("report_ledger_confirmed_row_count") or 0)
    ledger = int(consistency.get("ledger_accepted_finding_claim_count") or 0)
    unmatched = int(consistency.get("report_ledger_unmatched_row_count") or 0)
    ledger_only = int(consistency.get("report_ledger_ledger_only_claim_count") or 0)
    canonical_rows = int(
        consistency.get("canonical_confirmed_finding_count") or rows
    )
    promotion_gaps = int(
        consistency.get("canonical_finding_promotion_gap_count") or 0
    )
    consistent = bool(consistency.get("report_ledger_consistent"))
    summary = (
        (
            f"确认行 {rows} 条，判定台账已接受发现 {ledger} 条——"
            + ("两者一致。" if consistent else f"**尚不一致**：未匹配行 {unmatched}，台账独有 {ledger_only}。")
            + (
                f" 规范账本确认 {canonical_rows} 条；裁决到发现提升缺口 {promotion_gaps} 条。"
                if promotion_gaps
                else f" 规范账本确认 {canonical_rows} 条。"
            )
            + " 观测（攻击面事实）不计入发现；只有台账接受的发现才算确认。"
            + (" 本报告为**零发现报告**：请结合『覆盖缺口』章节看『测了什么、还缺什么』，不要理解为『没有风险』。"
               if rows == 0 else "")
        )
        if zh
        else (
            f"{rows} confirmed row(s) vs {ledger} ledger-accepted finding(s) -- "
            + ("they agree." if consistent else f"**not yet equal**: unmatched rows {unmatched}, ledger-only {ledger_only}.")
            + (
                f" Canonical confirmed rows: {canonical_rows}; accepted-verdict promotion gaps: {promotion_gaps}."
                if promotion_gaps
                else f" Canonical confirmed rows: {canonical_rows}."
            )
            + " Observations (surface facts) never count as findings; only ledger-accepted findings do."
            + (" This is a **zero-finding report**: read it together with the coverage-gap section"
               " ('what was tested, what is still missing'), not as 'no risk'."
               if rows == 0 else "")
        )
    )
    items: list[dict[str, Any]] = [
        {
            "metric": "report_ledger_consistent",
            "value": consistent,
            "detail": "" if consistent else (str(consistency.get("report_ledger_unmatched_claim_ids") or "")),
        }
    ]
    if promotion_gaps:
        items.append(
            {
                "metric": "canonical_finding_promotion_gap_count",
                "value": promotion_gaps,
                "detail": (
                    "accepted verdicts without a model-authored finding row"
                    if not zh
                    else "已接受裁决缺少模型撰写的 finding 行"
                ),
            }
        )
    if not consistent:
        items.append(
            {
                "metric": "ledger_only_claim_ids",
                "value": ledger_only,
                "detail": str(consistency.get("report_ledger_ledger_only_claim_ids") or ""),
            }
        )
    return ReportSection(
        section_id="verification_consistency",
        title="判定一致性" if zh else "Verification consistency",
        summary=summary,
        items=tuple(items),
    )


def _auth_coverage_state(
    events: tuple[AgentEvent, ...],
    assessment: WebAssessmentRecord | None,
    response_language: ResponseLanguage = "en-US",
) -> dict[str, Any]:
    """F72: was a login-walled surface ever entered? (r22: it was not.)

    The readings are the producer-side events, not a re-derivation: the crawler
    records ``web_surface.auth_session_unavailable`` when it cannot bind a
    session, the login action records ``web_surface.auth_attempt`` and
    ``web_surface.auth_session_established``.  A surface with login interfaces
    and no established session is *blocked coverage*, not pending work.

    The reason has to name the layer that can fix it.  Measured on
    eng_accept_20260917_dvwa_full_r22: two login surfaces were found, the crawler
    had written "no recorded browser session with cookies matches this target",
    and the run had made **zero** login attempts -- so the published reason
    described a missing session record while the actual fact was that the login
    action was never chosen.  A zero-attempt reading now says that first and keeps
    the crawler's own note as a secondary detail.
    """

    attempts = 0
    established = 0
    unavailable_reason = ""
    seen_host_login_calls: set[str] = set()
    accepted_auth_claim_ids: set[str] = set()
    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        if event_type == "web_surface.auth_attempt":
            attempts += 1
        elif event_type == "web_surface.auth_session_established":
            established += 1
        elif event_type == "web_surface.auth_session_unavailable" and not unavailable_reason:
            payload = getattr(event, "payload", None)
            if isinstance(payload, dict):
                unavailable_reason = str(payload.get("reason") or "")
        elif event_type == "host.tool_batch.completed":
            payload = getattr(event, "payload", None)
            if not isinstance(payload, dict):
                continue
            for result_index, result in enumerate(
                payload.get("recent_results") or ()
            ):
                if not isinstance(result, dict):
                    continue
                if str(result.get("tool_id") or "") != "web_login_form":
                    continue
                call_id = str(result.get("call_id") or "").strip() or (
                    f"{getattr(event, 'event_id', '')}:{result_index}"
                )
                if call_id in seen_host_login_calls:
                    continue
                seen_host_login_calls.add(call_id)
                attempts += 1
                if str(result.get("status") or "").strip().lower() in {
                    "success",
                    "succeeded",
                    "completed",
                    "ok",
                }:
                    established += 1
        if event_type.startswith("host."):
            payload = getattr(event, "payload", None)
            obligations = (
                payload.get("obligations")
                if isinstance(payload, dict)
                else None
            )
            if isinstance(obligations, dict):
                obligation_rows = obligations.items()
            elif isinstance(obligations, list):
                obligation_rows = enumerate(obligations)
            else:
                obligation_rows = ()
            for obligation_index, row in obligation_rows:
                if not isinstance(row, dict):
                    continue
                claim_class = str(
                    row.get("claim_class")
                    or row.get("class")
                    or row.get("category")
                    or ""
                ).strip().lower()
                status = str(row.get("status") or "").strip().lower()
                evidence_refs = row.get("evidence_refs") or row.get("evidence_ref") or ()
                if (
                    claim_class in {"auth_surface", "authentication_surface", "authentication"}
                    and status == "accepted"
                    and evidence_refs
                ):
                    accepted_auth_claim_ids.add(
                        str(row.get("id") or row.get("obligation_id") or obligation_index)
                    )
    if accepted_auth_claim_ids:
        established = max(established, len(accepted_auth_claim_ids))
        attempts = max(attempts, len(accepted_auth_claim_ids))
    login_surfaces: tuple[str, ...] = ()
    surface = getattr(assessment, "web_surface", None) if assessment is not None else None
    if surface is not None:
        login_surfaces = tuple(
            str(item) for item in (getattr(surface, "login_interfaces", ()) or ()) if str(item)
        )
        if not login_surfaces:
            login_surfaces = tuple(
                str(item) for item in (getattr(surface, "admin_interfaces", ()) or ()) if str(item)
            )
    if login_surfaces and established == 0 and attempts == 0:
        crawler_note = (
            ("；爬虫侧的备注：" + unavailable_reason) if unavailable_reason else ""
        ) if response_language == "zh-CN" else (
            ("; crawler note: " + unavailable_reason) if unavailable_reason else ""
        )
        unavailable_reason = (
            (
                f"发现了 {len(login_surfaces)} 个登录面，本轮没有做过任何登录尝试"
                f"（没有选择登录动作）{crawler_note}"
            )
            if response_language == "zh-CN"
            else (
                f"{len(login_surfaces)} login surface(s) were found and no login attempt was "
                f"made at all (the login action was never chosen){crawler_note}"
            )
        )
    initially_unavailable_reason = unavailable_reason
    if established > 0:
        # A later successful login resolves the initial crawler miss.  Keeping
        # the old text in the live "unavailable_reason" made a fully
        # authenticated run publish both "session established = 1" and
        # "no session matches this target".
        unavailable_reason = ""
    return {
        "login_surface_count": len(login_surfaces),
        "auth_attempts": attempts,
        "auth_sessions_established": established,
        "auth_unavailable_reason": unavailable_reason,
        "auth_initial_unavailable_reason": initially_unavailable_reason,
        "auth_required_uncovered": bool(login_surfaces) and established == 0,
    }


def _coverage_gap_section(
    *,
    input_coverage: Mapping[str, Any],
    class_coverage: Mapping[str, Any],
    auth_state: Mapping[str, Any] | None = None,
    ledger_summary: Mapping[str, Any] | None = None,
    canonical_coverage: Mapping[str, Any] | None = None,
    canonical_coverage_debt: Sequence[Mapping[str, Any]] = (),
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """What we *could* have tested and never did.

    "N endpoints requested" says nothing about whether a class was ever looked
    at.  This section lists, per applicable class, how many input units could
    carry it and how many of them produced any claim at all -- the number that
    used to be invisible and is now actionable.
    """

    zh = response_language == "zh-CN"
    classes = class_coverage.get("classes") or {}
    missing_by_class = dict((ledger_summary or {}).get("missing_reasons_by_class") or {})
    rows = [
        {
            "class": str(class_name),
            "units": int((row or {}).get("units") or 0),
            "claims": int((row or {}).get("claims") or 0),
            "accepted_claims": int((row or {}).get("accepted_claims") or 0),
            "status": "untried" if not int((row or {}).get("claims") or 0) else "attempted",
        }
        for class_name, row in classes.items()
    ]
    canonical = dict(canonical_coverage or {})
    canonical_debt = tuple(
        dict(row) for row in canonical_coverage_debt if isinstance(row, Mapping)
    )
    if canonical_debt:
        rows = [
            {
                "class": str(
                    row.get("mechanism_class") or row.get("kind") or "coverage"
                ),
                "units": 1,
                "claims": 0,
                "accepted_claims": 0,
                "status": "untried",
                "detail": (
                    f"{row.get('target') or 'target'}: "
                    f"{row.get('reason') or row.get('kind') or 'open coverage debt'}"
                ),
            }
            for row in canonical_debt
        ]
    # a face nobody could enter is not "untried", it is *blocked*.
    # r22 recorded `auth_session_unavailable` while every module sat behind the
    # login and the report still read as ordinary pending work.
    auth = dict(auth_state or {})
    auth_blocked = bool(auth.get("auth_required_uncovered"))
    if auth_blocked:
        rows.append(
            {
                "class": "authentication_required",
                "units": int(auth.get("login_surface_count") or 0),
                "claims": int(auth.get("auth_attempts") or 0),
                "accepted_claims": 0,
                "status": "blocked",
                "detail": (
                    "登录墙后的面未覆盖：没有建立会话"
                    + (
                        f"（{auth.get('auth_unavailable_reason')}）"
                        if auth.get("auth_unavailable_reason")
                        else ""
                    )
                    + f"；已尝试 {int(auth.get('auth_attempts') or 0)} 次，成功 0 次。"
                    if zh
                    else "login-walled surface not covered: no session was established"
                    + (
                        f" ({auth.get('auth_unavailable_reason')})"
                        if auth.get("auth_unavailable_reason")
                        else ""
                    )
                    + f"; {int(auth.get('auth_attempts') or 0)} attempt(s), 0 established."
                ),
            }
        )
    untried = [row for row in rows if row["status"] == "untried"]

    def _attempted_detail(row: Mapping[str, Any]) -> str:
        """Why a class that was attempted produced no accepted claim.

        "attempted / 0 accepted" with an empty cell is the reading that made an
        acceptance run's classes look like ordinary pending work.  The reason is recorded
        per claim by the ledger, so the cell quotes it (one source) instead of
        inventing prose.  A class whose claims carry no recorded reason says that
        too -- an unexplained non-acceptance is itself a defect a reader has to
        see.
        """

        if int(row.get("accepted_claims") or 0):
            return ""
        reasons = missing_by_class.get(normalize_class_name(row.get("class"))) or {}
        total = sum(int(count) for count in reasons.values())
        if not total:
            return (
                f"有 {row['claims']} 条结论，0 条被接受，且没有记录不被接受的原因"
                if zh
                else f"{row['claims']} claim(s), none accepted, and no reason was recorded"
            )
        parts = [
            f"{_downgrade_reason_label(reason, response_language)}（{count}）"
            for reason, count in sorted(reasons.items(), key=lambda item: (-item[1], item[0]))
        ]
        return (
            f"有 {row['claims']} 条结论，0 条被接受：" + "；".join(parts)
            if zh
            else f"{row['claims']} claim(s), none accepted: " + "; ".join(parts)
        )

    rows.sort(key=lambda row: (row["claims"], -row["units"], row["class"]))
    if canonical:
        summary = (
            (
                f"规范覆盖债务 {len(canonical_debt)} 项；输入点 "
                f"{canonical.get('input_point_count', 0)} 个，端点已访问 "
                f"{canonical.get('endpoint_visited_count', 0)}/"
                f"{canonical.get('endpoint_discovered_count', 0)}。"
            )
            if zh
            else (
                f"Canonical coverage debt: {len(canonical_debt)} item(s); input points "
                f"{canonical.get('input_point_count', 0)}, endpoints visited "
                f"{canonical.get('endpoint_visited_count', 0)}/"
                f"{canonical.get('endpoint_discovered_count', 0)}."
            )
        )
    else:
        summary = (
            ((
            f"覆盖单元 {class_coverage.get('unit_count', 0)} 个（{class_coverage.get('class_count', 0)} 个适用类别）；"
            f"其中 {len(untried)} 个类别**从未被尝试**。输入点：发现 "
            f"{input_coverage.get('discovered_count', 0)}，已喂值 {input_coverage.get('tested_count', 0)}，"
            f"未喂值 {input_coverage.get('untested_count', 0)}。"
            )
            if zh
            else (
            f"{class_coverage.get('unit_count', 0)} coverage unit(s) across "
            f"{class_coverage.get('class_count', 0)} applicable class(es); "
            f"{len(untried)} class(es) were never attempted. Input points: "
            f"{input_coverage.get('discovered_count', 0)} discovered, "
            f"{input_coverage.get('tested_count', 0)} exercised, "
            f"{input_coverage.get('untested_count', 0)} never exercised."
            )
        )
        )
    if auth_blocked:
        summary = (
            summary
            + (
                " 另有 **1 个面因认证未覆盖**（登录墙后未建立会话）。"
                if zh
                else " Also **1 face is uncovered because of authentication** "
                "(no session was established behind the login wall)."
            )
        )
    items = [
        {
            "class": _category_label(row["class"], zh=zh),
            "class_code": str(row["class"]),
            "status": row["status"],
            "units": row["units"],
            "claims": row["claims"],
            "accepted_claims": row["accepted_claims"],
            "detail": (
                # A blocked row carries its own reason (F72: which wall, how
                # many attempts, why no session); truncating it here would hide
                # exactly the sentence the operator needs.
                str(row.get("detail") or "")
                or (
                    (
                        f"有 {row['units']} 个输入单元可能承载该类，但没有任何 claim"
                        if zh
                        else f"{row['units']} input unit(s) could carry this class, but no claim exists"
                    )
                    if row["status"] == "untried"
                    else _attempted_detail(row)
                )
            ),
        }
        for row in rows[:MAX_COVERAGE_CLASS_ROWS]
    ]
    return ReportSection(
        section_id="coverage_gaps",
        title="覆盖缺口" if zh else "Coverage gaps",
        summary=summary,
        items=tuple(items),
    )


def _endpoint_coverage_section(
    coverage: Mapping[str, Any],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """Report which discovered endpoints were never requested by a tool."""

    zh = response_language == "zh-CN"
    discovered = int(coverage.get("discovered_count") or 0)
    probed = int(coverage.get("probed_count") or 0)
    unprobed = int(coverage.get("unprobed_count") or 0)
    if not discovered:
        return ReportSection(
            section_id="endpoint_coverage",
            title="端点覆盖" if zh else "Endpoint coverage",
            summary=(
                "本次运行没有记录到任何 Web 端点，因此无法给出端点级覆盖。"
                if zh
                else "No Web endpoint was recorded in this run, so endpoint-level coverage cannot be stated."
            ),
        )
    summary = (
        f"发现 {discovered} 个端点：{probed} 个已被工具实际请求探测，"
        f"{unprobed} 个只被发现、从未被请求。"
        if zh
        else f"Discovered {discovered} endpoint(s): {probed} requested by a tool, "
        f"{unprobed} discovered but never requested."
    )
    items: list[dict[str, Any]] = [
        {
            "endpoint": str(value),
            "status": "unprobed",
            "detail": "未记录到任何指向该端点的工具请求" if zh else "no tool request against this endpoint was recorded",
        }
        for value in (coverage.get("unprobed_limited") or ())
    ]
    truncated = int(coverage.get("unprobed_truncated") or 0)
    if truncated:
        items.append(
            {
                "endpoint": "",
                "status": "unprobed",
                "detail": (
                    f"另有 {truncated} 个未探测端点未逐条列出（列表上限 {MAX_UNPROBED_LISTED}）"
                    if zh
                    else f"{truncated} further unprobed endpoint(s) are not listed "
                    f"(list capped at {MAX_UNPROBED_LISTED})"
                ),
            }
        )
    return ReportSection(
        section_id="endpoint_coverage",
        title="端点覆盖" if zh else "Endpoint coverage",
        summary=summary,
        items=tuple(items),
    )


def _risk_level(severity_signal: str) -> str:
    normalized = str(severity_signal or "").lower()
    if normalized in {"critical", "high"} or "critical" in normalized:
        return "critical" if "critical" in normalized else "high"
    if normalized in {"medium", "moderate"}:
        return "medium"
    if normalized in {"low", "info", "informational"}:
        return "low" if normalized == "low" else "info"
    return normalized or "info"


def _risk_band_for_score(score: float) -> str:
    """CVSS 3.1 score -> report risk band (same bands the CVSS spec defines)."""

    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 0.1:
        return "low"
    return "info"


def _risk_level_for_finding(category: Any, severity_signal: Any) -> tuple[str, str]:
    """Risk band for a finding row plus the basis that produced it.

    Two rules pull in opposite directions, and the honest answer is neither of the
    old ones.  r8/r9 fixed "a candidate command-injection row reads as ``info``
    because the model was quiet" by filling in a *class baseline* -- the platform
    rating the finding.  I6.1 (2026-09-18) says the rating is the model's, stated
    from the evidence it read and re-asked inside the run if it did not, so
    the baseline is gone.  What remains: a stated severity is published as-is
    (``severity_signal``), and an unstated one is published *as unstated*
    (``severity_unstated``) rather than silently downgraded to ``info`` or upgraded
    by a table.
    """

    # ``_risk_level`` defaults to "info", so the raw signal has to be checked first:
    # otherwise "the model said nothing" and "the model rated it info" are the same row.
    if str(severity_signal or "").strip():
        level = str(_risk_level(str(severity_signal or "")) or "").strip().lower()
        if level and level != "none":
            return level, "severity_signal"
    return "unstated", "severity_unstated"


def _is_report_maintenance_event(event: Any) -> bool:
    """Whether an event is report machinery rather than a reportable fact."""

    event_type = str(
        event.get("event_type")
        if isinstance(event, Mapping)
        else getattr(event, "event_type", "")
    )
    if event_type.startswith(("report.", "agent_runtime.report_writer_")):
        return True
    payload = (
        event.get("payload")
        if isinstance(event, Mapping)
        else getattr(event, "payload", None)
    )
    if not isinstance(payload, Mapping):
        return False
    task_id = str(payload.get("task_id") or "").strip()
    if task_id.startswith("task.report.writer.") or task_id == "control_plane_hook.report_writer":
        return True
    if str(payload.get("worker_kind") or "").strip() == "report_writer":
        return True
    task = payload.get("task")
    if isinstance(task, Mapping):
        metadata = task.get("metadata")
        if str(task.get("task_id") or "").startswith("task.report.writer."):
            return True
        if isinstance(metadata, Mapping) and metadata.get("report_writer"):
            return True
    update = payload.get("update")
    return isinstance(update, Mapping) and bool(update.get("report_writer_completed"))


def _report_partial_state(
    host_runs: tuple[Any, ...],
    events: Sequence[Any],
) -> dict[str, Any]:
    """Whether this snapshot is a *partial* report, and why.

    A budget stop parks a run as ``paused`` (resumable) and may publish what has
    been established so far.  That report must say so, or a reader cannot tell a
    mid-run snapshot from a finished engagement -- and "the report said 2
    confirmed findings" would look final while the run was still going.

    ``covered_event_count`` is the watermark: compare it against the run's event
    count after it continues to see how much the partial view missed.
    """

    runs = tuple(host_runs or ())
    reasons: list[str] = []
    status_by_id = {
        str(getattr(run, "run_id", "") or ""): str(
            getattr(getattr(run, "status", ""), "value", getattr(run, "status", ""))
            or ""
        ).lower()
        for run in runs
    }
    parents: dict[str, str] = {}
    children: dict[str, set[str]] = {}
    target_key_by_run: dict[str, tuple[str, ...]] = {}
    for run in runs:
        run_id = str(getattr(run, "run_id", "") or "")
        handoff = getattr(run, "handoff", None)
        target = getattr(handoff, "target", None)
        target_key = (
            str(getattr(target, "asset_id", "") or ""),
            str(getattr(target, "url", "") or ""),
            str(getattr(target, "host", "") or ""),
            str(getattr(target, "port", "") or ""),
        )
        if run_id and any(target_key):
            target_key_by_run[run_id] = target_key
    successful_targets = {
        target_key_by_run[run_id]
        for run_id, status in status_by_id.items()
        if status in {"completed", "succeeded"}
        and run_id in target_key_by_run
    }
    for event in events or ():
        event_type = str(
            getattr(event, "event_type", None)
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
        if event_type != "host.session.forked":
            continue
        payload = (
            getattr(event, "payload", None)
            if not isinstance(event, Mapping)
            else event.get("payload")
        )
        if not isinstance(payload, Mapping):
            continue
        child = str(payload.get("forked_host_run_id") or "")
        parent = str(payload.get("source_host_run_id") or "")
        if child and parent:
            parents[child] = parent
            children.setdefault(parent, set()).add(child)
    # A failed/cancelled branch that was explicitly forked into a successful
    # continuation is history, not a missing part of the final result.  Count
    # every ancestor on a successful fork lineage; unrelated targets that failed
    # still keep the project report partial.
    superseded: set[str] = set()
    stack = [
        run_id
        for run_id, status in status_by_id.items()
        if status in {"completed", "succeeded"}
    ]
    while stack:
        child = stack.pop()
        parent = parents.get(child, "")
        if not parent:
            continue
        if status_by_id.get(parent) in {
            "failed",
            "cancelled",
            "budget_exhausted",
        }:
            superseded.add(parent)
        stack.append(parent)
    # A failed diagnostic fork is historical when a sibling fork of the same
    # source run completed the target. Both are alternate executions of one
    # source state; the successful sibling supersedes the failed attempt for
    # final-report completeness while remaining visible in the audit trail.
    for parent, child_runs in children.items():
        if not any(status_by_id.get(child) in {"completed", "succeeded"} for child in child_runs):
            continue
        for child in child_runs:
            if status_by_id.get(child) in {"failed", "cancelled", "budget_exhausted"}:
                superseded.add(child)
    for run in runs:
        status = str(getattr(getattr(run, "status", ""), "value", getattr(run, "status", "")) or "").lower()
        run_id = str(getattr(run, "run_id", "") or "")
        if run_id in superseded:
            continue
        if (
            status in {"failed", "cancelled", "budget_exhausted"}
            and target_key_by_run.get(run_id) in successful_targets
        ):
            continue
        if status in {"completed", "succeeded"}:
            continue
        if status == "paused":
            reasons.append(f"host run {run_id} is paused (resumable): {getattr(run, 'last_message', '') or 'budget or operator stop'}")
        elif status in {"failed", "budget_exhausted", "cancelled"}:
            reasons.append(
                f"host run {run_id} ended {status}: "
                f"{getattr(run, 'last_message', '') or 'the target workboard did not complete'}"
            )
        else:
            reasons.append(f"host run {run_id} is still {status or 'open'}")
    if not runs:
        # No deep-test run at all: the engagement has not reached its second
        # stage, so this is a reconnaissance snapshot, not a result.
        reasons.append("no host run has been recorded yet")
    _host_payload, host_obligations = _latest_host_obligation_rows(events)
    terminal_statuses = {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
    }
    open_obligations = sum(
        1
        for row in host_obligations
        if str(row.get("status") or "pending").strip().lower()
        not in terminal_statuses
    )
    if open_obligations:
        reasons.append(
            f"{open_obligations} Host obligation(s) remain open"
        )
    return {
        "is_partial": bool(reasons),
        "partial_reason": "; ".join(reasons)[:400],
        "covered_event_count": sum(
            1 for event in events or () if not _is_report_maintenance_event(event)
        ),
    }


def _finding_level_counts(findings_section: ReportSection | None) -> dict[str, int]:
    """Finding-level counts, derived from the deduplicated finding rows only.

    One source of truth for "how many were confirmed / candidates / observations
    / distinct categories".  The report used to take the confirmed count from the
    channel-level host-validation rows and the candidate count from the
    assessment while the section below listed deduplicated findings, so a single
    report could name three different totals for the same fact (measured on a
    real acceptance run).  Anything channel-level must be named channel-level.
    """

    items = tuple(getattr(findings_section, "items", ()) or ())

    # The four buckets come from the one rule (``report_export.row_status``), not
    # from a second copy of it.  The counts and the findings CSV must not be able
    # to disagree about the same row; a local re-implementation of "what level is
    # this row" is exactly how the archive and the rendering drifted apart.
    from .report_export import row_status

    levels = [row_status(item if isinstance(item, Mapping) else {}) for item in items]
    confirmed = levels.count("confirmed")
    candidate = levels.count("candidate")
    # No status, no proof and no evidence == a surface observation (e.g. "module
    # present behind auth gate"), never a finding.
    observation = levels.count("observation")
    # Evidence but no adjudicated status: the row was proven (or partially
    # proven) and the level was never written.  Counting it as neither a finding
    # nor an observation is what made the header numbers fail to add up to the
    # row count, so it gets its own bucket and the four buckets partition rows.
    unrated = levels.count("unrated")
    deduped_categories = len(
        {
            _category_family(str((item or {}).get("category") or ""))
            for item in items
            if str((item or {}).get("category") or "").strip()
        }
    )
    downgraded = sum(1 for item in items if str((item or {}).get("downgrade_reason") or ""))
    verified = sum(1 for item in items if (item or {}).get("verified"))
    # False-positive work is expensive (a human has to re-check every claim), so
    # the report carries its own conversion reading: of the finding-level rows
    # that reached a verdict, how many the platform accepted.  A candidate that
    # never converted is not an error -- it is the number that says how much of
    # the pipeline's output still needs evidence (ledger R9).
    adjudicated = confirmed + candidate
    return {
        "confirmed_finding_count": confirmed,
        "candidate_finding_count": candidate,
        "unrated_row_count": unrated,
        "observation_row_count": observation,
        "deduped_category_count": deduped_categories,
        "downgraded_finding_count": downgraded,
        "verified_finding_count": verified,
        "adjudicated_finding_row_count": adjudicated,
        # 0.0 with ``adjudicated_finding_row_count == 0`` means "nothing reached
        # a verdict", which is a different fact from "nothing confirmed"; the
        # companion count is what tells them apart (metrics are scalar-typed).
        "finding_confirmation_ratio": (
            round(confirmed / adjudicated, 4) if adjudicated else 0.0
        ),
    }


def _summary_section(
    candidate_findings: tuple[Any, ...],
    host_validation_findings: tuple[dict[str, Any], ...],
    events: tuple[AgentEvent, ...],
    host_runs: tuple[Any, ...] = (),
) -> ReportSection:
    confirmed = len(host_validation_findings)
    # ``highest_risk_level`` is the risk of what was *confirmed*; the candidate
    # set is published separately.  Mixing the two made the r11 narrative claim
    # "confirmed highest risk = critical" while every confirmed row was
    # high/medium/low -- the critical came from a scanner-template class in the
    # candidate set, not from anything this run proved.
    highest_candidate = "none"
    for finding in candidate_findings:
        level, _basis = _risk_level_for_finding(
            getattr(finding, "category", ""), getattr(finding, "severity_signal", "")
        )
        if _risk_rank(level) > _risk_rank(highest_candidate):
            highest_candidate = level
    highest_confirmed = "none"
    for item in host_validation_findings:
        status = str(item.get("status") or "").lower()
        refs = " ".join(str(ref) for ref in _strings_from_any(item.get("proof_refs")))
        # A confirmed row carries its own measured band; that band is the
        # answer.  The ref-based ceiling below is only the fallback for rows
        # that arrived without one.
        declared = str(item.get("risk_level") or "").strip().lower()
        if declared and _risk_rank(declared) > _risk_rank(highest_confirmed):
            highest_confirmed = declared
        # completed tool-loop rows carry the same evidential weight as
        # succeeded/confirmed; an L5 impact ref raises the ceiling to high.
        if status in {"completed", "succeeded", "confirmed", "ok"}:
            if "l5_impact" in refs:
                if _risk_rank("high") > _risk_rank(highest_confirmed):
                    highest_confirmed = "high"
            elif _risk_rank("medium") > _risk_rank(highest_confirmed):
                highest_confirmed = "medium"
    highest = highest_confirmed if confirmed else "none"
    stages = {
        "stage1_asm_completed": bool(candidate_findings) or any(
            event.event_type == "web_surface.assessed" for event in events
        ),
        "stage2_host_started": bool(host_runs) or any(
            event.event_type in {"host_run.created", "host_runs.prepared", "host_stage.materialized"} for event in events
        ),
    }
    return ReportSection(
        section_id="summary",
        title="Test conclusion",
        summary="Confirmed findings, candidate findings, highest risk level and stage progress.",
        items=_bounded_items(
            [
                {
                    "confirmed_finding_count": confirmed,
                    "candidate_finding_count": len(candidate_findings),
                    "highest_risk_level": highest,
                    "highest_candidate_risk_level": highest_candidate,
                    **stages,
                }
            ]
        ),
    )


def _risk_rank(level: str) -> int:
    # ``unstated`` ranks with ``none``: a row whose severity the model never gave is not
    # evidence of impact, and it must not be pushed up by a platform table (I6.1).  The
    # row says "severity unstated" so a reader can see the gap.
    return {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "info": 1,
        "none": 0,
        "unstated": 0,
    }.get(level, 0)


def _process_stats_section(
    events: tuple[AgentEvent, ...],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """Execution statistics, in the report's own language.

    This section used to be built without the language, so a Chinese audit report carried
    "Process statistics" and its English summary next to eight Chinese sections (measured
    2026-09-21).
    """

    zh = response_language == "zh-CN"
    stage_kinds = {
        "stage1_asm": {"passive_recon", "dns_ownership", "web_surface", "technology_waf", "safe_validation", "attack_correlator"},
        "stage2_host": {"host_pentest", "supervisor", "subagent"},
        "knowledge_skill_evidence": {"knowledge_retriever", "skill_loader", "skill_distiller", "skill_reviewer", "evidence_judge"},
        "reporting": {"report_writer"},
    }
    buckets: dict[str, dict[str, Any]] = {}

    def _bucket(stage: str) -> dict[str, Any]:
        return buckets.setdefault(
            stage,
            {
                "stage": stage,
                "model_call_count": 0,
                "completed_calls": 0,
                "failed_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "duration_ms": 0,
                "estimated_cost_usd": 0.0,
                "tool_call_count": 0,
            },
        )

    host_tool_call_ids: set[str] = set()
    for event in events:
        if event.event_type in {"agent_runtime.model_call_completed", "agent_runtime.model_call_failed"}:
            payload = event.payload if isinstance(event.payload, dict) else {}
            worker_kind = str(payload.get("worker_kind") or "unknown")
            stage = next((key for key, kinds in stage_kinds.items() if worker_kind in kinds), "other")
            bucket = _bucket(stage)
            usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
            prompt = max(0, int(usage.get("prompt_tokens") or 0))
            completion = max(0, int(usage.get("completion_tokens") or 0))
            cached_tokens = max(0, int(usage.get("cached_prompt_tokens") or 0))
            uncached_tokens = max(
                0,
                int(usage.get("uncached_prompt_tokens") or 0),
            )
            if prompt and not uncached_tokens:
                uncached_tokens = max(0, prompt - cached_tokens)
            total = max(0, int(usage.get("total_tokens") or 0)) or (prompt + completion)
            bucket["model_call_count"] += 1
            if event.event_type == "agent_runtime.model_call_completed":
                bucket["completed_calls"] += 1
            else:
                bucket["failed_calls"] += 1
            bucket["prompt_tokens"] += prompt
            bucket["completion_tokens"] += completion
            bucket["total_tokens"] += total
            bucket["cached_prompt_tokens"] += cached_tokens
            bucket["uncached_prompt_tokens"] += uncached_tokens
            bucket["duration_ms"] += max(0, int(payload.get("duration_ms") or 0))
            bucket["estimated_cost_usd"] += estimate_llm_cost(
                str(payload.get("provider") or ""),
                str(payload.get("model") or ""),
                prompt,
                completion,
                cached_tokens,
                getattr(event, "created_at", None),
            )
        elif event.event_type in {"agent_runtime.tool_call_completed", "agent_runtime.tool_call_failed"}:
            payload = event.payload if isinstance(event.payload, dict) else {}
            worker_kind = str(payload.get("worker_kind") or "unknown")
            stage = next((key for key, kinds in stage_kinds.items() if worker_kind in kinds), "other")
            bucket = _bucket(stage)
            bucket["tool_call_count"] += 1
        elif event.event_type == "host.tool_batch.completed":
            payload = event.payload if isinstance(event.payload, dict) else {}
            bucket = _bucket("stage2_host")
            for index, row in enumerate(payload.get("recent_results") or ()):
                if not isinstance(row, Mapping):
                    continue
                identity = (
                    str(row.get("call_id") or "").strip()
                    or str(row.get("envelope_id") or "").strip()
                    or f"{getattr(event, 'event_id', '')}:{index}"
                )
                if identity in host_tool_call_ids:
                    continue
                host_tool_call_ids.add(identity)
                bucket["tool_call_count"] += 1
    for bucket in buckets.values():
        cached = int(bucket.get("cached_prompt_tokens") or 0)
        uncached = int(bucket.get("uncached_prompt_tokens") or 0)
        bucket["cache_hit_rate"] = round(cached / (cached + uncached), 4) if cached + uncached > 0 else 0.0
        bucket["estimated_cost_usd"] = round(
            float(bucket.get("estimated_cost_usd") or 0.0),
            6,
        )
    if not buckets:
        return ReportSection(
            section_id="process_stats",
            title="执行统计" if zh else "Process statistics",
            summary=(
                "尚未记录到模型或工具的执行统计。"
                if zh
                else "No model or tool execution statistics have been recorded yet."
            ),
        )
    return ReportSection(
        section_id="process_stats",
        title="执行统计" if zh else "Process statistics",
        summary=(
            "本次评估各阶段的模型调用、token、缓存命中与工具调用。"
            if zh
            else "Per-stage model calls, tokens, cache hits and tool calls across the engagement."
        ),
        items=_bounded_items(tuple(buckets.values())),
    )


def _candidate_host_proof_refs(
    finding: Any,
    host_validation_findings: tuple[dict[str, Any], ...],
) -> list[str]:
    """Return Host proof refs that cite this candidate finding."""
    finding_id = str(getattr(finding, "finding_id", "") or "")
    title = str(getattr(finding, "title", "") or "")
    refs: list[str] = []
    for row in host_validation_findings:
        for ref in _strings_from_any(row.get("proof_refs")):
            if finding_id and (ref == finding_id or ref.endswith(f":{finding_id}") or finding_id in ref):
                refs.append(ref)
            elif title and title in ref:
                refs.append(ref)
    return list(dict.fromkeys(refs))[:8]


def _candidate_verified_by_host(
    finding: Any,
    host_validation_findings: tuple[dict[str, Any], ...],
) -> bool:
    refs = _candidate_host_proof_refs(finding, host_validation_findings)
    return any("l4_control" in ref or "l5_impact" in ref or "command_primitive" in ref for ref in refs)


def _finding_poc_from_host_validation(
    finding: Any,
    host_validation_findings: tuple[dict[str, Any], ...],
) -> str:
    """Extract a bounded PoC/request snippet from Host validation summaries that
    cite this candidate.  Empty when no Host proof recorded the request."""
    refs = _candidate_host_proof_refs(finding, host_validation_findings)
    if not refs:
        return ""
    for row in host_validation_findings:
        if not any(r in _strings_from_any(row.get("proof_refs")) for r in refs):
            continue
        summary = str(row.get("summary") or "")
        lines = [
            line.strip()
            for line in summary.splitlines()
            # Structural markers only: an HTTP start line, a method + path, a
            # header, a tool invocation or an explicit parameter assignment.
            # A path *name* is not evidence that a line is a request/PoC.
            if any(
                token in line
                for token in ("GET ", "POST ", "Host:", "Cookie:", "curl ", "sqlmap", "ffuf", "payload", "url=", "--data")
            )
        ]
        if lines:
            return _compact_text(" | ".join(lines), 500)
    return ""


_ZH_RISK_LABELS = {
    "critical": "严重",
    "high": "高",
    "medium": "中",
    "low": "低",
    "info": "信息",
    "none": "无",
    # The model never stated a severity (it is asked, and re-asked, inside the run):
    # saying so beats printing a rating the platform invented.
    "unstated": "未声明",
}

_ZH_CATEGORY_LABELS = {
    "sqli": "SQL 注入",
    "xss": "跨站脚本",
    "dom_xss": "跨站脚本",
    "stored_xss": "跨站脚本",
    "reflected_xss": "跨站脚本",
    "rce": "命令注入/远程代码执行",
    "command_injection": "命令注入/远程代码执行",
    "os_command_injection": "命令注入/远程代码执行",
    "lfi": "文件包含/路径穿越",
    "path_traversal": "文件包含/路径穿越",
    "ssrf": "服务端请求伪造",
    "xxe": "XML 外部实体",
    "ssti": "模板注入",
    "idor": "越权访问",
    "jwt": "JWT 缺陷",
    "jwt_none": "JWT 缺陷",
    "deserialization": "反序列化",
    "known_cve": "已知 CVE",
    "default_credentials": "默认口令",
    "file_upload": "文件上传",
    "upload": "文件上传",
    "file_inclusion": "文件包含",
    "csrf": "跨站请求伪造",
    "auth": "认证/弱口令",
    "brute_force": "暴力破解",
    "weak_session": "弱会话",
    "captcha": "验证码绕过",
    "csp": "CSP 绕过",
    "open_redirect": "开放重定向",
    "info_disclosure": "信息泄露",
    "information_disclosure": "信息泄露",
    "sensitive_data_exposure": "敏感信息泄露",
    "exposure_of_sensitive_information": "敏感信息泄露",
    "exposed_config": "敏感信息泄露",
    "insecure_file_storage_directory_listing": "不安全文件目录列举",
    "exposure_of_administrative_interface": "管理界面暴露",
    "security_misconfiguration": "安全配置",
    "misconfiguration": "安全配置",
    "access_control": "访问控制",
    "login-interface": "登录入口",
    "api-endpoint": "API 端点",
    "content_discovery": "内容发现",
}


def _zh_risk_label(level: str) -> str:
    return _ZH_RISK_LABELS.get(str(level or "").lower(), str(level or ""))


def _zh_category_label(category: str) -> str:
    key = str(category or "").strip()
    if key in _ZH_CATEGORY_LABELS:
        return _ZH_CATEGORY_LABELS[key]
    normalized = key.lower().replace("-", "_").replace(" ", "_")
    if normalized in _ZH_CATEGORY_LABELS:
        return _ZH_CATEGORY_LABELS[normalized]
    # Only a *spelling variant of a class name* is translated here
    # (``upload`` -> ``file_upload`` -> 文件上传).  A CWE id is deliberately not:
    # it gives the row a risk baseline (``class_alias`` does that elsewhere) but
    # the label stays honest about the fact that no class name was declared
    # (``cwe_284`` -> 未分类), which is what the r11 live report required.
    spelling = CLASS_ALIASES.get(normalized, "")
    if spelling in _ZH_CATEGORY_LABELS:
        return _ZH_CATEGORY_LABELS[spelling]
    if is_known_class(normalized):
        return class_alias(normalized).replace("_", " ") or "其他"
    # Not a class at all: a tool/template id ("readme-md"), a CWE number
    # ("cwe_284") or free text.  Printing it as the category label made the
    # report look like it carried classes the platform does not know; the raw
    # value stays on the row as ``category_raw`` and the label says what it is.
    return "未分类"


def _category_label(category: str, *, zh: bool) -> str:
    """The reader's label for a row's class, from the platform's own table.

    The readout rows that reach ``_markdown_findings_blocks`` do not all carry a
    ``category_label``: the assessment's candidate findings carry the class the ledger
    keys on, and printing that token put ``command_injection`` and ``login-interface`` on
    a Chinese report screen (measured on r30, 2026-09-22).  One table decides the label,
    so the report and the console name the same class the same way.
    """

    key = str(category or "").strip()
    if not key:
        return ""
    if zh:
        if key == "authentication_required":
            return "需要认证"
        return _zh_category_label(key)
    normalized = key.lower().replace("-", "_").replace(" ", "_")
    if normalized == "authentication_required":
        return normalized
    if is_known_class(normalized):
        return (class_alias(normalized) or normalized).replace("_", " ")
    return "Unclassified"


def _candidate_finding_row(
    finding: Any,
    response_language: ResponseLanguage,
    host_validation_findings: tuple[dict[str, Any], ...],
    experiments: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    category = str(getattr(finding, "category", "") or "")
    risk_level, risk_basis = _risk_level_for_finding(
        category, getattr(finding, "severity_signal", "") or ""
    )
    # What ran beats what somebody would run: the proof loop's own experiment is the
    # reproduction; the mapping table's command is a suggestion, and it is labelled as one.
    plan = getattr(finding, "validation_plan", None) or {}
    executed = (experiments or {}).get(
        _normalized_report_url(str(getattr(finding, "url", "") or ""))
    )
    if executed:
        test_source = "executed"
        # No tool name: what ran is the request itself.  "obligation_experiment" is the
        # platform's own machinery, not a tool an operator can ask for.
        test_tool = ""
        test_command = f"{executed.get('method') or 'GET'} {executed.get('url') or ''}".strip()
    else:
        test_source = "candidate_template" if plan else ""
        test_tool = str(plan.get("tool") or "")
        test_command = ""
    return {
        "finding_id": getattr(finding, "finding_id", "") or "",
        "title": str(getattr(finding, "title", "") or ""),
        "category": category,
        "category_raw": category,
        "category_label": _zh_category_label(category),
        "cwe": _model_text(finding, "cwe"),
        "risk_level": risk_level,
        "risk_label": _zh_risk_label(risk_level),
        "risk_basis": risk_basis,
        "target": str(getattr(finding, "url", "") or ""),
        "param": str(getattr(finding, "param", "") or ""),
        "method": str(getattr(finding, "method", "") or ""),
        "description": _finding_description(finding, response_language),
        "impact": _model_text(finding, "impact"),
        "poc": _finding_poc_from_host_validation(finding, host_validation_findings),
        "repro": test_command,
        "test_tool": test_tool,
        "test_command": test_command,
        # A reader must be able to tell the two apart; the front end labels `test_source`.
        "test_source": test_source,
        "test_suggestion": str(plan.get("command") or ""),
        "test_suggestion_tool": str(plan.get("tool") or ""),
        "test_evidence_ref": str(executed.get("evidence_ref") or "") if executed else "",
        "remediation": _model_text(finding, "remediation"),
        "evidence_ids": [ref.evidence_id for ref in (getattr(finding, "evidence_refs", None) or ())],
        "artifact_uris": [ref.artifact_uri for ref in (getattr(finding, "evidence_refs", None) or ()) if ref.artifact_uri],
        "verified": _candidate_verified_by_host(finding, host_validation_findings),
        "host_proof_refs": _candidate_host_proof_refs(finding, host_validation_findings),
    }


_LOOKS_NUMERIC = re.compile(r"^\d{1,2}(?:\.\d+)?$")


#: The experiment the proof loop actually ran, recorded with its plan and its answer.
_EXPERIMENT_EVENT_TYPE = "agent_runtime.obligation_experiment"


def _executed_experiment_index(events: Iterable[Any]) -> dict[str, dict[str, Any]]:
    """Normalised target -> the experiment this run actually executed for it.

    The report printed the *candidate* command template as the reproduction step, so a reader
    could not tell "this is what ran" from "this is what somebody would run".  What ran is
    recorded (``agent_runtime.obligation_experiment``: the plan plus the answer it produced),
    so the report cites that, and the template stays where it belongs -- a labelled
    suggestion, not a reproduction.
    """

    index: dict[str, dict[str, Any]] = {}
    for event in events or ():
        event_type = str(
            getattr(event, "event_type", "")
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
        if event_type != _EXPERIMENT_EVENT_TYPE:
            continue
        payload = (
            getattr(event, "payload", None) if not isinstance(event, Mapping) else event.get("payload")
        )
        if not isinstance(payload, Mapping):
            continue
        plan = payload.get("plan") if isinstance(payload.get("plan"), Mapping) else {}
        observation = payload.get("observation") if isinstance(payload.get("observation"), Mapping) else {}
        url = str(plan.get("url") or payload.get("unit") or "").strip()
        key = _normalized_report_url(url)
        if not key:
            continue
        index[key] = {
            "method": str(plan.get("method") or "").strip().upper(),
            "url": url,
            "status": observation.get("status"),
            "evidence_ref": str(payload.get("evidence_ref") or ""),
            "claim_class": str(payload.get("claim_class") or ""),
        }
    return index


def _stated_cvss(row: Mapping[str, Any]) -> tuple[float | None, str]:
    """The CVSS this row's own producer stated, as ``(score, vector)``.

    The report used to print a *class -> CVSS* table here, so a finding nobody had
    rated arrived with a rating -- the platform answering a question the model is
    better placed to answer from the evidence it read (I6.1).  What is left is
    plumbing: the model's number and vector when it stated them, and ``(None, "")``
    when it did not, which the renderer publishes as "not stated" rather than
    filling in.
    """

    score: Any = row.get("cvss_score")
    vector = str(row.get("cvss_vector") or "").strip()
    raw = row.get("cvss")
    if isinstance(raw, Mapping):
        if score is None:
            score = raw.get("score")
        vector = vector or str(raw.get("vector") or "").strip()
    elif isinstance(raw, (int, float)) and not isinstance(raw, bool):
        if score is None:
            score = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if "AV:" in text.upper():
            vector = vector or text
        elif score is None and _LOOKS_NUMERIC.match(text):
            score = text
    if isinstance(score, bool):
        score = None
    if isinstance(score, str):
        text = score.strip()
        score = float(text) if _LOOKS_NUMERIC.match(text) else None
    if isinstance(score, (int, float)):
        score = float(score)
    else:
        score = None
    return score, vector


def _model_text(source: Any, field: str) -> str:
    """Read a content field off the row or object that *wrote* it.

    Both shapes reach the report: a judgement/host row is a mapping, an ASM
    candidate is an object.  Neither is a table, and neither is filled in when
    the producer said nothing -- an absent field stays absent so the renderer can
    publish "not stated by the model" instead of a platform guess.
    """

    if isinstance(source, Mapping):
        value = source.get(field)
    else:
        value = getattr(source, field, "")
    return str(value or "").strip()


def _report_description(value: Any) -> str:
    """Keep raw HTTP/HTML dumps out of report descriptions."""
    text = " ".join(str(value or "").split())
    if not text:
        return ""
    markers = (
        "<!doctype",
        "<html",
        "content-type:",
        "http/1.",
        "http/2",
        "transfer-encoding:",
    )
    # A rich model description often cites one protocol detail in parentheses
    # (for example ``HTTP 200, Content-Type: application/x-trash``).  Dropping
    # the whole description for that single clause erased valid report prose
    # and produced confirmed findings with an empty description.  Remove only
    # raw marker-bearing parentheticals/sentences, then keep the safe prose.
    text = re.sub(
        r"\([^)]*(?:content-type:|http/\d(?:\.\d)?|transfer-encoding:)[^)]*\)",
        "",
        text,
        flags=re.IGNORECASE,
    )
    text = " ".join(text.split())
    lowered = text.lower()
    if any(marker in lowered for marker in markers):
        safe_sentences = [
            sentence
            for sentence in re.split(r"(?<=[.!?。！？])\s+", text)
            if not any(marker in sentence.lower() for marker in markers)
        ]
        text = " ".join(safe_sentences).strip()
    if not text:
        return ""
    return _bounded_sentences(text, 600)


def _report_command(value: Any) -> str:
    """Normalize command tuples or legacy stringified lists to a clean one-liner."""
    if isinstance(value, (list, tuple)):
        return " ".join(str(part).strip() for part in value if str(part).strip())[:600]
    text = str(value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        try:
            parsed = ast.literal_eval(text)
            if isinstance(parsed, (list, tuple)):
                return _report_command(parsed)
        except (SyntaxError, ValueError):
            pass
    return " ".join(text.split())[:600]


def _is_generic_observation(value: str) -> bool:
    """Detect the minimal 'tool observation for target' fallback from workspace evidence."""
    text = str(value or "").strip().lower()
    return bool(text) and (" observation" in text)


def _host_description(row: dict[str, Any], response_language: ResponseLanguage) -> str:
    """Human-readable description when the evidence summary is only a tool observation."""
    target = str(row.get("target") or "").strip() or "unknown"
    method = str(row.get("method") or "").strip()
    category = str(row.get("category") or "")
    title = str(row.get("title") or "").strip()
    if response_language == "zh-CN":
        label = _zh_category_label(category)
        if label == category or not label:
            label = title or "安全发现"
        suffix = f"（通过 {method} 验证）" if method else ""
        return f"目标 {target} 存在{label}{suffix}。"
    label = title or category or "Security finding"
    suffix = f" via {method}" if method else ""
    return f"{label} identified on target {target}{suffix}."


def _clean_evidence_ids(value: Any) -> list[str]:
    ids: list[str] = []
    for item in _strings_from_any(value):
        if item.lower() in {"none", "null", "undefined", "nan"}:
            continue
        ids.append(item)
    return list(dict.fromkeys(ids))


def _clean_artifact_uris(value: Any) -> list[str]:
    uris: list[str] = []
    for item in value if isinstance(value, (list, tuple)) else ():
        if isinstance(item, dict):
            uri = str(item.get("artifact_uri") or "").strip()
            if uri:
                uris.append(uri)
            continue
        text = str(item or "").strip()
        if text and text.lower() != "none" and not text.startswith("{") and text not in uris:
            uris.append(text)
    return uris


def _host_finding_row(row: dict[str, Any], response_language: ResponseLanguage) -> dict[str, Any]:
    category = str(row.get("category") or "")
    channel = str(row.get("channel") or "")
    tool_map = {
        "l3_candidate": "L3 候选验证",
        "command_primitive": "命令原语验证",
        "l4_control": "L4 控制验证",
        "l5_impact": "L5 影响验证",
    }
    row_risk_level, row_risk_basis = _risk_level_for_finding(category, row.get("risk_level"))
    # The rating and the vector are the producer's to state.  The report used to
    # fall back to a class baseline here -- which is why a validated
    # command-injection row read as ``high`` even when nobody had rated it, and
    # why the CVSS column was a table lookup rather than a measurement (I6.1).
    cvss_score, cvss_vector = _stated_cvss(row)
    # Provenance must be explicit.  A finding produced by the deterministic
    # signal layer has no Host validation channel, so the old default labelled it
    # "Host 验证" -- the report then claimed Host verification for something the
    # Host never validated, which is exactly the two-level ambiguity between the
    # Host report and the project report.
    zh = response_language == "zh-CN"
    signal_confirmed = str(row.get("finding_id") or "").startswith("evidence_signal:")
    if signal_confirmed:
        # The readback layer produces candidates, and a candidate only reaches
        # this confirmed branch when Evidence Judge accepted its evidence.  Say
        # that, instead of claiming the marker auto-confirmed anything.
        provenance = "readback_evidence_accepted"
        provenance_label = (
            "确定性回读 + 证据判定接受" if zh else "Deterministic readback, evidence accepted"
        )
        test_tool = provenance_label
    else:
        provenance = "host_verified"
        provenance_label = "Host 验证" if zh else "Host verified"
        test_tool = tool_map.get(channel, provenance_label)
    description = _report_description(row.get("description") or row.get("summary"))
    if not description or _is_generic_observation(description):
        description = _host_description(row, response_language)
    # P5: a "confirmed" finding without a target-bound evidence ref, or one whose
    # only proof is an L3 candidate, is not a confirmation.  It is downgraded to
    # a candidate and the reason is recorded on the row, so the report can never
    # show a "verified" finding the evidence does not support.
    verified, downgrade_reason = _host_finding_verification(row)
    return {
        "finding_id": str(row.get("finding_id") or ""),
        "title": str(row.get("title") or ""),
        "category": category,
        "category_label": _zh_category_label(category),
        "cwe": str(row.get("cwe") or ""),
        "risk_level": row_risk_level,
        "risk_label": _zh_risk_label(row_risk_level),
        "risk_basis": row_risk_basis,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "target": str(row.get("target") or ""),
        "param": str(row.get("param") or ""),
        "method": str(row.get("method") or ""),
        "description": description,
        "impact": str(row.get("impact") or ""),
        "poc": _report_command(row.get("poc")),
        "repro": _report_command(row.get("repro")),
        "test_tool": test_tool,
        "provenance": provenance,
        "provenance_label": provenance_label,
        "test_command": _report_command(row.get("repro")),
        "remediation": str(row.get("remediation") or ""),
        "evidence_ids": _clean_evidence_ids(row.get("evidence_refs")),
        "artifact_uris": _clean_artifact_uris(row.get("artifact_uris")),
        "evidence_notes": list(dict.fromkeys(str(x) for x in (row.get("evidence_notes") or ()))),
        "evidence_targets": list(dict.fromkeys(str(x) for x in (row.get("evidence_targets") or ()))),
        "evidence_methods": list(dict.fromkeys(str(x) for x in (row.get("evidence_methods") or ()))),
        "verified": verified,
        "status": "confirmed" if verified else "candidate",
        "downgrade_reason": downgrade_reason,
        "downgrade_reason_label": (
            ""
            if not downgrade_reason
            else _downgrade_reason_label(downgrade_reason, response_language)
        ),
        "host_proof_refs": _clean_evidence_ids(row.get("proof_refs")),
    }


_PROOF_STAGE_DEPTH = {
    "l3": 1,
    "candidate": 1,
    "l4": 2,
    "command": 3,
    "l5": 4,
    "l4_control": 2,
    "command_primitive": 3,
    "l5_impact": 4,
}


def _host_finding_verification(row: dict[str, Any]) -> tuple[bool, str]:
    """Return ``(verified, downgrade_reason)`` for one Host finding row.

    The single judgement ledger is authoritative when it has a record for the
    row's evidence: only ``accepted`` confirms, and every other terminal state
    (needs_evidence / refuted / inconclusive / not_attempted) downgrades the row
    with the ledger's own status as the reason.  The proof-reference **name**
    only remains as a fallback for rows no producer has judged yet; those rows
    are counted in ``legacy_depth_inference_count`` so the fallback can be
    removed once it reads zero on a real run.
    """

    evidence_ids = _clean_evidence_ids(row.get("evidence_refs"))
    if not evidence_ids:
        return False, "confirmed_without_evidence_ref"
    ledger_status = str(row.get("ledger_status") or "")
    if ledger_status:
        if ledger_status == LEDGER_STATUS_ACCEPTED:
            # Findings and observations never share a count: a
            # confirmed fact about the surface ("it is reachable", "it runs
            # technology T") is not a confirmed vulnerability.
            #
            # Only the ledger decides.  The row's own
            # class text used to be enough to promote an accepted *observation*
            # into a confirmed row, which made the report disagree with the
            # ledger: measured r20 (2026-09-16) it published five confirmed
            # findings while the ledger held zero accepted finding claims -- the
            # "unbacked confirmation" the completion gate exists to prevent, and
            # exactly what the hard report/ledger criterion then caught.  A row
            # whose judgement is an observation is downgraded; the upstream fix
            # is for the judgement to carry the class (then it *is* a finding).
            ledger_kind = str(row.get("ledger_claim_kind") or "")
            binding_gap = str(row.get("ledger_binding_gap") or "")
            if binding_gap:
                # the judge accepted it, but the row cannot be pointed at
                # (no target) or re-opened (no evidence).  Publishing it as a
                # confirmed finding is how r22 shipped "2 confirmed" with a
                # confirmed channel that had neither.
                return False, binding_gap
            if ledger_kind == LEDGER_KIND_FINDING:
                return True, ""
            return False, "observation_not_finding"
        return False, f"ledger_{ledger_status}"
    if (
        str(row.get("identity_binding_gap") or "")
        or not str(row.get("target") or "").strip()
        or not str(row.get("category") or "").strip()
        or not str(row.get("method") or "").strip()
        or "param" not in row
        or not str(row.get("finding_id") or "").strip()
    ):
        return False, "finding_identity_unbound"
    stage_source = str(row.get("channel") or (row.get("proof_refs") or [""])[0]).lower()
    stage = re.split(
        r"[:/]",
        stage_source,
        maxsplit=1,
    )[0]
    if (
        _PROOF_STAGE_DEPTH.get(stage, 0) < 2
        and not str(row.get("finding_id") or "").startswith("evidence_signal:")
    ):
        return False, "evidence_level_below_confirmation"
    return True, ""


def _row_is_class_anchored(row: dict[str, Any]) -> bool:
    """True when the row names a vulnerability class (not just a surface fact).

    Target-neutral: only a real class/category/CWE anchor counts -- which is
    what separates "this is vulnerable" from "this exists".  A raw proof
    reference id is deliberately *not* an anchor: rows built from a proof turn
    without a matched candidate carry the reference id as their finding id and
    must stay out of the findings count.

    The class vocabulary comes from the report's own category references plus a
    short list of real classes that have no CVSS baseline yet.  That is protocol
    vocabulary (allowed by design review 02 §1.1), never target knowledge.
    """

    for key in ("category", "vulnerability_class", "cwe"):
        value = str(row.get(key) or "").strip().lower().replace("-", "_").replace(" ", "_")
        if not value:
            continue
        if is_vulnerability_class(value):
            return True
        _level, basis = _risk_level_for_finding(value, "")
        if basis == "category_reference":
            return True
    return False


_DOWNGRADE_REASON_LABELS: dict[str, tuple[str, str]] = {
    "confirmed_without_evidence_ref": (
        "缺少目标绑定的证据引用，已降级为候选",
        "no target-bound evidence_ref; downgraded to candidate",
    ),
    "finding_identity_unbound": (
        "缺少稳定的漏洞身份绑定（类别/端点/方法/参数），已降级为候选",
        "no stable vulnerability identity binding (class/endpoint/method/parameter); downgraded to candidate",
    ),
    "evidence_level_below_confirmation": (
        "证据等级不足（仅 L3 候选证明），已降级为候选",
        "evidence level below confirmation (L3 candidate proof only); downgraded to candidate",
    ),
    "ledger_needs_evidence": (
        "判定台账要求补充证据，已降级为候选",
        "the judgement ledger requires more evidence; downgraded to candidate",
    ),
    "ledger_inconclusive": (
        "已尝试但未复现，判定台账记为未决",
        "attempted without reproduction; the judgement ledger recorded it as inconclusive",
    ),
    "ledger_refuted": (
        "存在可复现反例，判定台账已证伪",
        "a reproducible counterexample exists; the judgement ledger refuted it",
    ),
    "ledger_not_attempted": (
        "判定台账记录为未尝试（未执行/预算或授权限制）",
        "the judgement ledger recorded it as not attempted (budget or authorisation)",
    ),
    "observation_not_finding": (
        "台账判定为已确认的观测（攻击面事实），不是漏洞发现",
        "the ledger confirms this as an attack-surface observation, not a vulnerability finding",
    ),
    # C.63b: the reasons that actually occur on a run (r22 counted 8 rows refused for a
    # counterexample and 5 for an unstated class) had no label at all, so the report printed
    # the platform's own code (`record_missing`, `class_unstated`) at the operator.  Every
    # code the ledger, the replay and the self-review gate can write belongs here.
    "record_missing": (
        "判定引用的证据记录在平台侧找不到（记录缺失，不是发现被推翻）",
        "the evidence record the verdict cites is not in the platform's record (our record is "
        "missing; the finding itself was not refuted)",
    ),
    "record_hash_missing": (
        "引用的证据记录没有摘要，无法校验完整性",
        "the cited evidence record carries no digest, so its integrity cannot be checked",
    ),
    "record_integrity_failed": (
        "证据的字节与记录时不一致（产物被改动）",
        "the artifact's bytes no longer match what was recorded",
    ),
    "artifact_not_read": (
        "该判定引用了本次任务没有打开过的证据",
        "the verdict cites evidence this task never opened",
    ),
    "counterexample": (
        "证伪缺少反例：没有说明“如果该类存在，本应出现什么、而它没有出现”",
        "a refutation without the counterexample: what would have appeared if the class were "
        "present, and did not",
    ),
    "class_unstated": (
        "判定没有指明漏洞类别",
        "the verdict names no vulnerability class",
    ),
    "reason_unstated": (
        "判定没有给出依据",
        "the verdict states no reason",
    ),
    "self_review_missing": (
        "确认缺少反假设自审（同一批字节还能怎么解释、是否已排除）",
        "an acceptance without the counter-hypothesis it ruled out",
    ),
    "counter_hypothesis_unresolved": (
        "反假设没有被排除，只能算未决",
        "the counter-hypothesis was not ruled out, so the claim stays unresolved",
    ),
    "insufficient_evidence_shape": (
        "证据形状达不到该类别的证明标准",
        "the evidence shape does not meet the class's burden of proof",
    ),
    "evidence_shape_unstated": (
        "判定没有说明它依据的证据形状",
        "the verdict does not name the evidence shape it rests on",
    ),
    "evidence_shape_unrecognized": (
        "证据形状不在平台可识别的集合里",
        "the evidence shape is not one the platform recognises",
    ),
    "sensitivity_rationale": (
        "暴露/访问类判定没有说明为何该内容不应公开",
        "an exposure or access claim without the basis for why the content is not public",
    ),
    "target_bound_ref": (
        "证据没有绑定到该目标",
        "the evidence is not bound to this target",
    ),
    "baseline_pair": (
        "缺少对照基线（命中旁边没有可比的负样本）",
        "no negative baseline recorded next to the hit",
    ),
    "authenticated_variant": (
        "缺少通过认证后的对照请求",
        "the authenticated variant of the request is missing",
    ),
    "raw_artifact": (
        "缺少原始产物（只有摘要不足以复核）",
        "the raw artifact is missing, so a summary alone cannot be replayed",
    ),
    "platform_judgement": (
        # Report-facing wording.  The model-facing phrasing of the same code lives
        # with the judgement feedback ("decide this row yourself"): this one has to
        # read correctly inside a coverage-gap cell, where it explains why a claim
        # never reached a verdict.
        "没有任何模型为这条结论写过判定（平台只记录了它）",
        "no verdict was ever written for this claim (the platform only recorded it)",
    ),
    "standards_table_unavailable": (
        "证据标准表不可读（平台侧问题，判定被保守留为候选）",
        "the evidence-standard table could not be read (a platform fault; the claim stays a candidate)",
    ),
    "write_forbidden": (
        "该类别不允许写入判定",
        "this class does not permit a written verdict",
    ),
    "authorization": (
        "缺少授权（范围外或需要人工放行）",
        "authorisation is missing (out of scope, or a human gate is required)",
    ),
    "budget": (
        "预算用尽，未能取得证据",
        "the budget ran out before evidence could be obtained",
    ),
    "no_capability": (
        "当前没有能取得该证据的能力",
        "the deployment has no capability that could obtain this evidence",
    ),
    "input_point": (
        "缺少可注入/可控的输入点",
        "no injectable or controllable input point was found",
    ),
    "state_change_readback": (
        "缺少状态变化回读（写操作没有可核对的读回）",
        "no state-change readback: the write has nothing to read back",
    ),
    "counter_identity": (
        "缺少对照身份（未验证另一个身份是否也能看到同样内容）",
        "no counter-identity: whether a different identity sees the same content was not checked",
    ),
    "canary_registration": (
        "缺少带外信标注册（回连没有被平台记录）",
        "no canary registration: the callback was not recorded by the platform",
    ),
    "identity_pair": (
        "缺少身份对照对（两个身份的差异才是证据）",
        "no identity pair: the difference between two identities is what the claim rests on",
    ),
}


def _downgrade_reason_label(reason: str, response_language: ResponseLanguage) -> str:
    zh, en = _DOWNGRADE_REASON_LABELS.get(
        reason,
        (reason, reason),
    )
    return zh if response_language == "zh-CN" else en


def _normalized_report_url(value: str) -> str:
    """Normalize a finding URL for confirmed/candidate dedupe (host+path)."""
    try:
        parsed = urlparse(str(value or "").strip())
        if parsed.scheme and parsed.netloc:
            return (f"{parsed.scheme}://{parsed.netloc}{parsed.path}").rstrip("/").lower()
    except Exception:  # noqa: BLE001 - best-effort
        pass
    return str(value or "").strip().rstrip("/").lower()


def _url_covered_by_confirmed(candidate_url: str, confirmed_url: str) -> bool:
    """A confirmed finding covers a candidate when URLs are equal, or the
    confirmed target is the host root and the candidate is a same-host
    subpath (evidence is often bound to the asset root, e.g. default
    credentials on login.php vs the host URL)."""
    if candidate_url == confirmed_url:
        return True
    try:
        candidate_parsed = urlparse(candidate_url if "://" in candidate_url else f"//{candidate_url}")
        confirmed_parsed = urlparse(confirmed_url if "://" in confirmed_url else f"//{confirmed_url}")
        if (
            candidate_parsed.scheme == confirmed_parsed.scheme
            and candidate_parsed.netloc == confirmed_parsed.netloc
            and confirmed_parsed.path in ("", "/")
            and candidate_parsed.path and candidate_parsed.path != "/"
        ):
            return True
    except Exception:  # noqa: BLE001 - best-effort
        pass
    return False


_CATEGORY_FAMILIES: dict[str, frozenset[str]] = {
    "auth": frozenset({"auth", "default_credential", "default_credentials", "brute_force", "credential"}),
    "default_credential": frozenset({"auth", "default_credential", "default_credentials", "brute_force", "credential"}),
    "default_credentials": frozenset({"auth", "default_credential", "default_credentials", "brute_force", "credential"}),
    "brute_force": frozenset({"auth", "brute_force", "default_credential", "default_credentials"}),
    "sqli": frozenset({"sqli"}),
    "xss": frozenset({"xss"}),
    "command_injection": frozenset({"command_injection", "rce"}),
    "path_traversal": frozenset({"path_traversal", "lfi", "file_inclusion"}),
    "csrf": frozenset({"csrf"}),
    "file_upload": frozenset({"file_upload", "upload"}),
    "csp": frozenset({"csp"}),
    "open_redirect": frozenset({"open_redirect"}),
    "weak_session": frozenset({"weak_session"}),
    "captcha": frozenset({"captcha"}),
    "autoindex": frozenset({"autoindex", "info_disclosure", "security_misconfiguration"}),
    "info_disclosure": frozenset({"info_disclosure", "config_backup", "autoindex", "phpinfo", "source_docs", "security_misconfiguration"}),
    "security_misconfiguration": frozenset({"security_misconfiguration", "missing_headers", "autoindex", "setup", "setup_unauth", "info_disclosure"}),
    "access_control": frozenset({"access_control", "setup", "setup_unauth", "security_misconfiguration"}),
}


def _category_family(category: str) -> frozenset[str]:
    """Spellings that count as the same de-duplication family (one source)."""

    return dedupe_family(category)


_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>)\]},;]+", re.IGNORECASE)


def _normalized_report_category(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def _finding_instance_key(
    *,
    url: str,
    category: str,
    param: str,
    title: str,
) -> tuple[str, ...]:
    """Identity of one finding *instance* for report de-duplication.

    One endpoint (plus parameter) is one instance.  The model's wording is not
    part of the identity, and neither is the query string: "X module at /path/",
    "X (signal confirmed)" and "X readback" all describe /path/.  This is what
    stops a single channel from occupying several report rows.

    A row that carries no target URL usually embeds it in the title (the
    classifier records "server disclosure: Apache/2.4.25: http://host/path");
    that origin identifies the instance, so the same disclosure observed at four
    paths on one host is one row.  When there is no URL at all, the normalised
    title is the only identity available and genuinely different subjects
    ("fingerprint: Apache" vs "fingerprint: Debian") keep their own rows.
    """

    normalized_category = _normalized_report_category(category)
    normalized_param = str(param or "").strip().lower()
    path = ""
    try:
        parsed = urlparse(str(url or "").strip())
        if parsed.scheme and parsed.netloc:
            path = (parsed.path or "/").rstrip("/").lower()
    except Exception:  # noqa: BLE001 - best-effort identity
        path = ""
    if path:
        return (normalized_category, path, normalized_param)
    embedded = _URL_IN_TEXT_RE.search(str(title or ""))
    if embedded:
        origin = endpoint_origin(embedded.group(0))
        if origin:
            return (normalized_category, origin, normalized_param)
    normalized_title = " ".join(re.findall(r"[a-z0-9]+", str(title or "").lower()))
    return (normalized_category, "", normalized_param, normalized_title)


def _merge_finding_instance_rows(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    """Collapse two report rows that describe the same endpoint instance.

    Keeps the more heavily evidenced wording and unions the evidence, so
    merging never loses a reference; records how many source rows collapsed so
    the report stays auditable.
    """

    merged = dict(base)
    for key in ("evidence_ids", "artifact_uris", "host_proof_refs"):
        combined = [
            *list(base.get(key) or []),
            *list(extra.get(key) or []),
        ]
        merged[key] = list(dict.fromkeys(str(item) for item in combined))
    if len(extra.get("evidence_ids") or []) > len(base.get("evidence_ids") or []):
        for key in (
            "title",
            "description",
            "poc",
            "repro",
            "test_tool",
            "test_command",
            "param",
            "method",
            "finding_id",
        ):
            if extra.get(key):
                merged[key] = extra[key]
    if _risk_rank(str(extra.get("risk_level") or "info")) > _risk_rank(
        str(base.get("risk_level") or "info")
    ):
        merged["risk_level"] = extra.get("risk_level") or merged.get("risk_level")
        merged["risk_label"] = extra.get("risk_label") or merged.get("risk_label")
    merged["verified"] = bool(base.get("verified") or extra.get("verified"))
    # The level is derived from the merged proof state, not inherited from the
    # base row.  OR-ing ``verified`` while keeping the base ``status`` produced
    # self-contradictory rows (verified=True next to status="candidate"), which
    # the renderer and the writer's fact bundle then read differently.
    if merged["verified"]:
        merged["status"] = "confirmed"
    merged["instance_count"] = int(base.get("instance_count") or 1) + int(
        extra.get("instance_count") or 1
    )
    return merged


def _is_unauth_access_claim(finding: Any) -> bool:
    title = str(getattr(finding, "title", "") or "").lower()
    return any(
        token in title
        for token in ("unauthenticated", "without authentication", "no authentication", "publicly accessible", "unauth ")
    )


def _auth_gated_url_paths(assessment: Any, events: Iterable[Any]) -> frozenset[str]:
    """Paths observed to require authentication (301/302 on unauth request).

    Used to refute "unauthenticated access" candidates whose claim the probe
    evidence contradicts."""
    paths: set[str] = set()
    try:
        for observation in getattr(getattr(assessment, "web_surface", None), "service_observations", ()) or ():
            if int(getattr(observation, "status_code") or 0) in {301, 302}:
                parsed = urlparse(str(getattr(observation, "url") or ""))
                if parsed.path:
                    paths.add(parsed.path.rstrip("/"))
    except Exception:  # noqa: BLE001 - best-effort
        pass
    line_re = re.compile(r"([\w./-]+)\s+\[Status:\s*(301|302)", re.I)
    for event in events:
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        for env in payload.get("tool_result_envelopes") or ():
            if not isinstance(env, dict) or str(env.get("tool_id") or "") != "ffuf_content_discovery":
                continue
            for line in str(env.get("summary") or "").splitlines():
                match = line_re.search(line)
                if match:
                    name = match.group(1).lstrip("/")
                    if name:
                        paths.add("/" + name.rstrip("/"))
    return frozenset(paths)


def _vulnerability_findings_section(
    candidate_findings: tuple[Any, ...],
    host_validation_findings: tuple[dict[str, Any], ...],
    response_language: ResponseLanguage = "en-US",
    auth_gated_paths: frozenset[str] = frozenset(),
    experiments: Mapping[str, Mapping[str, Any]] | None = None,
) -> ReportSection:
    zh = response_language == "zh-CN"
    # A finding's identity is (category family, normalised target, channel) --
    # NOT the model-authored title.  The old key included `title` and took the
    # proof stage from `proof_refs[0]`, so a single command-injection channel
    # surfaced as seven separate findings purely because the model reworded the
    # title once per proof ("… rce", "… rce uid33 readback", "… cmd injection").
    # Rows describing the same channel now collapse, and the deepest proof stage
    # reported for that channel wins instead of each stage becoming its own row.
    _stage_depth = {"l3": 1, "candidate": 1, "l4": 2, "command": 3, "l5": 4}

    def _finding_category_family(category: str) -> str:
        # One alias table for the whole system (``class_vocabulary``): this local
        # copy is how "rce" became a command injection in one place only.
        return class_family(category)

    def _normalised_target(target: str) -> str:
        return str(target or "").strip().lower().rstrip("/")

    def _channel_key(row: dict[str, Any]) -> str:
        param = str(row.get("param") or "").strip().lower()
        return f"{_normalised_target(str(row.get('target') or ''))}#{param}"

    best: dict[tuple[str, str, str], tuple[int, dict[str, Any]]] = {}
    order: list[tuple[str, str, str]] = []
    for row in host_validation_findings:
        if str(row.get("status") or "").lower() not in {"completed", "succeeded", "confirmed", "ok"}:
            continue
        if not str(row.get("title") or "").strip():
            continue
        key = (
            _finding_category_family(str(row.get("category") or "")),
            _normalised_target(str(row.get("target") or "")),
            _channel_key(row),
        )
        stage = str((row.get("proof_refs") or [""])[0]).lower().split("/", 1)[0]
        depth = _stage_depth.get(stage, 0)
        if key not in best:
            order.append(key)
            best[key] = (depth, row)
        elif depth > best[key][0]:
            best[key] = (depth, row)
    rows: list[dict[str, Any]] = [
        _host_finding_row(best[key][1], response_language) for key in order
    ]
    for row in rows:
        missing_fields = _missing_model_finding_fields(row)
        if row.get("verified") and missing_fields:
            row["verified"] = False
            row["status"] = "observation"
            row["downgrade_reason"] = "finding_report_fields_missing"
            row["downgrade_reason_label"] = (
                "模型未提供完整的漏洞影响、PoC 或修复说明，按观测记录处理"
            )
    # A candidate whose class+target is already covered by a confirmed host
    # finding is a redundant hypothesis; drop it so the report does not show
    # the same vulnerability twice (confirmed + candidate).
    confirmed_cover: dict[str, list[frozenset[str]]] = {}
    for row in rows:
        if not row.get("verified"):
            continue
        target = _normalized_report_url(str(row.get("target") or ""))
        if target:
            confirmed_cover.setdefault(target, []).append(_category_family(str(row.get("category") or "")))
    # One endpoint instance is one row: the same module described as
    # "X module at /path/", "X (signal confirmed)" and "X readback" used to
    # occupy three rows (the dedupe key was the exact category string plus the
    # raw URL, so a different query string or a reworded category made a new
    # row).  Rows now collapse on `_finding_instance_key` -- (category, endpoint
    # path, parameter), with the origin/title fallback for rows without a target
    # -- so the query string and the model's wording are not identities, while a
    # different parameter or a different endpoint stays its own row.  The merge
    # keeps the best evidence and records how many rows collapsed.
    instance_index: dict[tuple[str, ...], int] = {}
    for finding in candidate_findings:
        url = str(getattr(finding, "url", "") or "")
        normalized = _normalized_report_url(url)
        family = _category_family(str(getattr(finding, "category") or ""))
        if normalized and any(
            family & covered_family and _url_covered_by_confirmed(normalized, covered_url)
            for covered_url, covered_families in confirmed_cover.items()
            for covered_family in covered_families
        ):
            continue
        # "Unauthenticated access" claims that the probe evidence shows are
        # actually auth-gated (301/302) are refuted, not reported as candidates.
        if _is_unauth_access_claim(finding) and auth_gated_paths:
            try:
                path = urlparse(url).path.rstrip("/") or normalized
            except Exception:  # noqa: BLE001 - best-effort
                path = normalized
            if path in auth_gated_paths:
                continue
        row = _candidate_finding_row(
            finding, response_language, host_validation_findings, experiments
        )
        row = _deterministic_observation_verdict(row)
        instance_key = _finding_instance_key(
            url=url,
            category=str(row.get("category") or ""),
            param=str(row.get("param") or ""),
            title=str(row.get("title") or ""),
        )
        existing = instance_index.get(instance_key)
        if existing is None:
            instance_index[instance_key] = len(rows)
            rows.append(row)
            continue
        rows[existing] = _merge_finding_instance_rows(rows[existing], row)
    rows.sort(key=lambda item: -_risk_rank(str(item.get("risk_level") or "info")))
    # The section summary must describe the rows this section lists.  Observation
    # rows are moved into the attack-surface module, so counting them here made the
    # header read "36 finding(s)" next to a 14-row list.
    observation_rows = [item for item in rows if _is_surface_observation(item)]
    finding_rows = [item for item in rows if not _is_surface_observation(item)]
    confirmed = sum(1 for item in finding_rows if item.get("verified"))
    downgraded = [item for item in finding_rows if str(item.get("downgrade_reason") or "")]
    categories = sorted(
        {
            _finding_category_family(str(item.get("category") or ""))
            for item in finding_rows
            if str(item.get("category") or "").strip()
        }
    )
    finding_count = len(finding_rows)
    observation_count = len(observation_rows)
    observation_note_zh = (
        f"\u53e6\u6709 {observation_count} \u6761\u6d4b\u7ed8\u89c2\u6d4b\u8bb0\u5f55\u5728\u653b\u51fb\u9762\u89c2\u6d4b\u6a21\u5757\u3002"
        if observation_count
        else ""
    )
    observation_note_en = (
        f" {observation_count} mapping observation(s) are listed in the attack-surface module."
        if observation_count
        else ""
    )
    return ReportSection(
        section_id="vulnerability_findings",
        title=("\u6f0f\u6d1e\u53d1\u73b0" if zh else "Vulnerability findings"),
        summary=(
            f"\u5171 {finding_count} \u6761\u53d1\u73b0\uff08\u53bb\u91cd\u540e {len(categories)} \u7c7b\uff09\uff0c\u5176\u4e2d {confirmed} \u6761\u5df2\u9a8c\u8bc1"
            + (f"\uff0c{len(downgraded)} \u6761\u56e0\u8bc1\u636e\u4e0d\u8db3\u964d\u7ea7\u4e3a\u5019\u9009\u9879" if downgraded else "\u3002")
            + observation_note_zh
            if zh
            else f"{finding_count} finding(s) across {len(categories)} distinct categories; "
            f"{confirmed} verified by evidence"
            + (f", {len(downgraded)} downgraded to candidate for insufficient evidence." if downgraded else ".")
            + observation_note_en
        ),
        items=_bounded_items(tuple(rows)),
    )


def _process_timeline_section(
    events: tuple[AgentEvent, ...],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """The audit report's stage timeline.

    The row keys used to be Chinese literals ("推进次数" / "状态分布" …), so an **English**
    audit report carried Chinese table headers and a Chinese status distribution -- the label
    map cannot help with a key that is already a word (measured 2026-09-19).
    """

    zh = response_language == "zh-CN"
    rows: list[dict[str, Any]] = []
    timeline_types = {
        "agent_runtime.host_stage_run_completed",
        "agent_runtime.host_stage_tool_loop_progress",
        "host_run.started",
        "host_run.completed",
        "host.session.started",
        "host.session.finished",
        "host.agent_turn.completed",
        "host.tool_batch.completed",
    }
    event_stage = {
        "host_run.started": "host_run_start",
        "host_run.completed": "host_run_complete",
        "host.session.started": "host_session_start",
        "host.session.finished": "host_session_complete",
        "host.agent_turn.completed": "host_agent_turn",
        "host.tool_batch.completed": "host_tool_batch",
    }
    for event in events:
        if event.event_type not in timeline_types:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        node = str(
            payload.get("entrypoint")
            or payload.get("target_phase")
            or payload.get("host_stage_node")
            or payload.get("current_phase")
            or event_stage.get(event.event_type)
            or event.event_type
        )
        status = str(
            payload.get("status")
            or (
                "completed"
                if event.event_type
                in {
                    "host.agent_turn.completed",
                    "host.tool_batch.completed",
                    "host.session.finished",
                    "host_run.completed",
                }
                else "running"
            )
        )
        rows.append(
            {
                "node": node,
                "status": status,
                "executed_node_ids": list(_strings_from_any(payload.get("executed_node_ids")))[:12],
                "observed_at": event.created_at.isoformat(),
            }
        )
    if not rows:
        return ReportSection(
            section_id="process_timeline",
            title="执行时间线" if zh else "Process timeline",
            summary=(
                "尚未记录到阶段时间线事件。"
                if zh
                else "No stage timeline events recorded yet."
            ),
        )
    status_labels = (
        {
            "waiting_worker": "等待执行",
            "running": "执行中",
            "completed": "完成",
            "succeeded": "成功",
            "repairing": "修复中",
            "deferred": "延迟",
            "blocked": "受阻",
            "failed": "失败",
        }
        if zh
        else {
            "waiting_worker": "waiting",
            "running": "running",
            "completed": "completed",
            "succeeded": "succeeded",
            "repairing": "repairing",
            "deferred": "deferred",
            "blocked": "blocked",
            "failed": "failed",
        }
    )
    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for row in rows:
        node = str(row.get("node") or ("未知阶段" if zh else "Unknown stage"))
        if node not in grouped:
            order.append(node)
            grouped[node] = {"node": node, "count": 0, "statuses": {}, "first": row["observed_at"], "last": row["observed_at"]}
        item = grouped[node]
        item["count"] += 1
        status = str(row.get("status") or "")
        item["statuses"][status] = item["statuses"].get(status, 0) + 1
        if row["observed_at"] < item["first"]:
            item["first"] = row["observed_at"]
        if row["observed_at"] > item["last"]:
            item["last"] = row["observed_at"]
    out: list[dict[str, Any]] = []
    for node in order:
        item = grouped[node]
        statuses = ("；" if zh else "; ").join(
            f"{status_labels.get(k, k)}×{v}" if zh else f"{status_labels.get(k, k)} x{v}"
            for k, v in sorted(item["statuses"].items())
        )
        duration_s = 0
        try:
            from datetime import datetime
            t0 = datetime.fromisoformat(item["first"])
            t1 = datetime.fromisoformat(item["last"])
            duration_s = max(0, int((t1 - t0).total_seconds()))
        except (KeyError, TypeError, ValueError):
            pass
        out.append(
            {
                "stage": node,
                "count": item["count"],
                "statuses": statuses,
                "window": f"{item['first'][11:19]} → {item['last'][11:19]}",
                "duration": (
                    f"{duration_s // 60} 分 {duration_s % 60} 秒"
                    if zh
                    else f"{duration_s // 60}m {duration_s % 60}s"
                ),
            }
        )
    return ReportSection(
        section_id="process_timeline",
        title="执行时间线" if zh else "Process timeline",
        summary=(
            "Host 各阶段推进次数、状态分布与耗时（按节点汇总）。"
            if zh
            else "Host stages with advance count, status distribution and duration (grouped by node)."
        ),
        items=_bounded_items(tuple(out)),
    )


def _finding_section(
    findings: tuple[Any, ...],
    response_language: ResponseLanguage = "en-US",
    host_validation_findings: tuple[dict[str, Any], ...] = (),
) -> ReportSection:
    return ReportSection(
        section_id="web_findings",
        title="Web security findings",
        summary="Non-destructive findings bound to approved targets. Each row carries risk, category/CWE, target and parameter, planned validation method and evidence references; proof-grade conclusions come from the Host proof loop.",
        items=_bounded_items(
            [
                {
                    "finding_id": finding.finding_id,
                    "title": finding.title,
                    "category": finding.category,
                    "cwe": _model_text(finding, "cwe"),
                    "risk_level": _risk_level(finding.severity_signal),
                    "stage_cap": finding.stage_cap,
                    "target": finding.url or "",
                    "param": finding.param or "",
                    "method": finding.method or "",
                    "test_tool": str((finding.validation_plan or {}).get("tool") or ""),
                    "test_command": str((finding.validation_plan or {}).get("command") or ""),
                    "description": _finding_description(finding, response_language),
                    "impact": _model_text(finding, "impact"),
                    "poc": _finding_poc_from_host_validation(finding, host_validation_findings),
                    "repro": str((finding.validation_plan or {}).get("command") or ""),
                    "remediation": _model_text(finding, "remediation"),
                    "evidence_ids": [ref.evidence_id for ref in finding.evidence_refs],
                    "artifact_uris": [ref.artifact_uri for ref in finding.evidence_refs if ref.artifact_uri],
                    "verified_by_host": _candidate_verified_by_host(finding, host_validation_findings),
                    "host_proof_refs": _candidate_host_proof_refs(finding, host_validation_findings),
                }
                for finding in findings
            ]
        ),
    )


def _derive_host_finding_category(label: str, summary: str = "") -> str:
    """Derive a category token for host validation rows that did not match an
    ASM candidate, so the report never falls back to '其他' for a confirmed
    finding. Only the proof label is used; the turn summary is shared across
    many findings and would misclassify them (e.g. an exec finding whose
    generic summary mentions sqli)."""
    hay = str(label or "").lower()
    for token, category in (
        ("sqli", "sqli"),
        ("sql", "sqli"),
        ("xss", "xss"),
        ("exec", "command_injection"),
        ("command", "command_injection"),
        ("cmd", "command_injection"),
        ("rce", "command_injection"),
        ("upload", "upload"),
        ("lfi", "lfi"),
        ("csrf", "csrf"),
        ("config", "info_disclosure"),
        ("backup", "info_disclosure"),
        ("credential", "default_credential"),
        ("creds", "default_credential"),
        ("password", "default_credential"),
        ("phpinfo", "info_disclosure"),
        ("banner", "info_disclosure"),
        ("version", "info_disclosure"),
        ("autoindex", "info_disclosure"),
        ("directory listing", "info_disclosure"),
        ("header", "security_misconfiguration"),
        ("hsts", "security_misconfiguration"),
        ("csp", "security_misconfiguration"),
        ("plaintext", "security_misconfiguration"),
        ("session", "auth"),
        ("login", "auth"),
        ("setup", "access_control"),
    ):
        if token in hay:
            return category
    return "unverified"


def _derive_host_finding_risk(channel: str, category: str) -> str:
    """Risk fallback for host-validated rows without a matched candidate."""
    if channel in {"l5_impact", "l4_control", "command_primitive"}:
        if category in {"command_injection", "sqli", "upload", "lfi"}:
            return "high"
        if category in {"xss", "default_credential", "access_control"}:
            return "medium"
        return "low"
    return "low"


def _bounded_sentences(text: str, limit: int) -> str:
    """Truncate at a sentence boundary instead of cutting mid-sentence."""
    text = str(text or "").strip()
    if len(text) <= limit:
        return text
    for sep in ("。", "；", "；", ". ", "\n", " - ", "："):
        cut = text.rfind(sep, 0, limit)
        if cut > limit * 0.45:
            return text[: cut + len(sep)].rstrip() + "……"
    return text[:limit].rstrip() + "……"


def _derive_methods_from_notes(notes: list[str]) -> list[str]:
    """Infer HTTP methods from per-ref evidence notes (fact-only)."""
    methods: list[str] = []
    for note in notes:
        upper = str(note or "").upper()
        for method in ("POST", "GET", "PUT", "DELETE", "PATCH"):
            if method in upper and method not in methods:
                methods.append(method)
    return methods


def _parse_proof_ref(raw_ref: Any) -> dict[str, str]:
    """Normalize a proof ref that may be a dict, a Python-repr dict string
    (e.g. "{'id': 'command_primitive:...', 'proof_type': 'readback', ...}"),
    or a plain string. Returns clean id/proof_type/note/evidence_ref."""
    if isinstance(raw_ref, dict):
        item = raw_ref
    elif isinstance(raw_ref, str) and raw_ref.strip().startswith("{"):
        try:
            import ast
            parsed = ast.literal_eval(raw_ref)
            item = parsed if isinstance(parsed, dict) else {}
        except Exception:
            item = {}
    else:
        item = {}
    ref = str(raw_ref.get("id") or raw_ref.get("ref") or "").strip() if isinstance(raw_ref, dict) else str(raw_ref).strip()
    if item:
        ref = str(item.get("id") or item.get("ref") or ref).strip()
    return {
        "id": ref,
        "proof_type": str(item.get("proof_type") or "").strip(),
        "note": str(item.get("note") or "").strip(),
        "evidence_ref": str(item.get("evidence_ref") or "").strip(),
        "target": str(item.get("target") or "").strip(),
    }


def _evidence_url_index(events: tuple[Any, ...]) -> dict[str, str]:
    """Map evidence id -> first probe URL seen in tool envelopes (used to
    backfill empty finding targets for confirmed/candidate dedupe)."""
    index: dict[str, str] = {}
    for event in events:
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        for env in payload.get("tool_result_envelopes") or ():
            if not isinstance(env, dict):
                continue
            args = env.get("request_arguments") or {}
            url = str(args.get("url") or "") if isinstance(args, dict) else ""
            if not url:
                cmd = env.get("command")
                if isinstance(cmd, list):
                    cmd = " ".join(str(x) for x in cmd)
                match = re.search(r"https?://[^\s\"'<>]+", str(cmd or ""))
                if match:
                    url = match.group(0).rstrip(".,;:)]}")
            if not url:
                continue
            for ref in env.get("evidence_refs") or ():
                if isinstance(ref, dict) and ref.get("evidence_id"):
                    eid = str(ref["evidence_id"])
                    if eid and eid not in index:
                        index[eid] = url
    return index


def _proof_record_index(events: tuple[Any, ...]) -> dict[str, dict[str, Any]]:
    """Index model-declared proof objects by the ref id they name."""

    records: dict[str, dict[str, Any]] = {}
    for event in events:
        if str(getattr(event, "event_type", "") or "") != "agent_runtime.tool_loop_turn_recorded":
            continue
        payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        metadata = payload.get("metadata")
        if not isinstance(metadata, Mapping):
            continue
        declared = metadata.get("declared_claim_objects")
        if not isinstance(declared, list):
            continue
        for raw in declared:
            if not isinstance(raw, Mapping):
                continue
            token = str(
                raw.get("id")
                or raw.get("ref")
                or raw.get("claim_id")
                or raw.get("channel_id")
                or raw.get("finding_id")
                or ""
            ).strip()
            if not token:
                continue
            current = records.setdefault(token, {})
            for key, value in raw.items():
                if value is not None or key not in current:
                    current[key] = value
    return records


def _canonical_vulnerability_identity(row: Mapping[str, Any]) -> str:
    """The one identity for a vulnerability: unit x method x input x class."""

    endpoint = str(row.get("target") or row.get("endpoint") or row.get("url") or "").strip()
    category = normalize_class_name(
        str(row.get("category") or row.get("class") or row.get("vulnerability_class") or "").strip()
    )
    if not endpoint or not category:
        return ""
    from .obligations import channel_key, obligation_id

    return obligation_id(
        channel_key(
            url=endpoint,
            method=str(row.get("method") or "").strip(),
            param=str(row.get("param") or row.get("parameter") or "").strip(),
            location=str(row.get("location") or "").strip(),
            category=category,
        )
    )


def _apply_proof_record_to_row(row: dict[str, Any], record: Mapping[str, Any] | None) -> None:
    """Carry the producer's proof identity fields into the report row."""

    if record is None:
        row["identity_binding_gap"] = "proof_identity_object_missing"
        return
    row["candidate_ref"] = str(
        record.get("candidate_ref")
        or record.get("channel_ref")
        or record.get("channel_finding_id")
        or record.get("finding_id")
        or ""
    ).strip()
    row["channel_ref"] = str(record.get("channel_id") or record.get("channel_ref") or "").strip()
    row["category"] = str(
        record.get("class")
        or record.get("category")
        or record.get("vulnerability_type")
        or row.get("category")
        or ""
    ).strip()
    row["target"] = str(
        record.get("endpoint")
        or record.get("url")
        or record.get("target")
        or row.get("target")
        or ""
    ).strip()
    row["param"] = str(record.get("parameter") or record.get("param") or row.get("param") or "").strip()
    row["method"] = str(record.get("method") or row.get("method") or "").strip()
    row["identity_binding_gap"] = ""
    record_evidence = str(record.get("evidence_ref") or record.get("evidence_id") or "").strip()
    if record_evidence and record_evidence.lower() != "none":
        row["evidence_refs"] = list(dict.fromkeys((*row.get("evidence_refs", ()), record_evidence)))


def _evidence_ids_from_records(value: Any) -> tuple[str, ...]:
    """Extract evidence ids without serializing full EvidenceReference objects."""

    if value is None:
        return ()
    rows = value if isinstance(value, (list, tuple)) else (value,)
    ids: list[str] = []
    for item in rows:
        if isinstance(item, Mapping):
            evidence_id = str(item.get("evidence_id") or item.get("id") or "").strip()
            if evidence_id and evidence_id.lower() != "none":
                ids.append(evidence_id)
            continue
        text = str(item or "").strip()
        if text and text.lower() != "none" and not text.startswith("{"):
            ids.append(text)
    return tuple(dict.fromkeys(ids))


def _host_validation_findings(
    events: tuple[AgentEvent, ...],
    candidate_findings: tuple[Any, ...] = (),
) -> tuple[dict[str, Any], ...]:
    """Extract Stage 2 validated proof refs (L3/command primitive/L4/L5) from
    tool-loop turns so a successful Host run surfaces its verified findings
    in the report instead of only showing Stage 1 candidates.

    Rows are grouped by matched candidate finding (or readable proof label)
    so one finding never repeats the same generic turn summary 5+ times and
    every row carries a complete field set for the mature report template.
    """
    from .claim_registry import verdict_evidence_refs

    seen_refs: set[str] = set()
    raw: list[dict[str, Any]] = []
    proof_records = _proof_record_index(events)
    for event in events:
        if event.event_type != "agent_runtime.tool_loop_turn_recorded":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        summary = _clean_host_validation_summary(str(payload.get("summary") or payload.get("thought_summary") or ""))
        # Only proof-loop refs (command primitive / L4 / L5) become confirmed
        # findings; l3_candidate_refs are hypotheses already covered by the
        # candidate section and would otherwise surface as zero-evidence
        # "confirmed" noise.
        for key in (
            "command_primitive_refs",
            "l4_control_refs",
            "l5_impact_refs",
        ):
            for raw_ref in (metadata.get(key) or ()):
                parsed = _parse_proof_ref(raw_ref)
                ref = parsed["id"]
                proof_type = parsed["proof_type"]
                note = parsed["note"]
                ref_evidence = tuple(
                    verdict_evidence_refs({"evidence": parsed["evidence_ref"]})
                ) if parsed["evidence_ref"] else ()
                if not ref or ref in seen_refs or ref.lower() == "none":
                    continue
                seen_refs.add(ref)
                row: dict[str, Any] = {
                    "task_id": str(payload.get("task_id") or ""),
                    "status": str(payload.get("status") or ""),
                    "channel": key[:-5],
                    "proof_refs": [ref],
                    "proof_type": proof_type,
                    "note": note,
                    "ref_target": parsed["target"],
                    "evidence_refs": list(
                        dict.fromkeys(
                            (
                                *ref_evidence,
                                *_strings_from_any(payload.get("evidence_ref_ids")),
                                *_strings_from_any(metadata.get("evidence_ref_ids")),
                                *_evidence_ids_from_records(payload.get("evidence_refs")),
                                *_evidence_ids_from_records(metadata.get("evidence_refs")),
                            )
                        )
                    ),
                    "artifact_uris": _strings_from_any(payload.get("artifact_uris") or payload.get("tool_result_resource_refs")),
                    "summary": _bounded_sentences(summary, 600),
                    "poc": _host_validation_poc(summary),
                    "repro": _host_validation_repro(summary),
                }
                _apply_proof_record_to_row(row, proof_records.get(ref))
                _enrich_host_validation_from_candidates(
                    row,
                    [
                        str(row.get("candidate_ref") or ""),
                        str(row.get("channel_ref") or ""),
                        ref,
                    ],
                    candidate_findings,
                )
                raw.append(row)

    canonical_identity_by_candidate: dict[str, str] = {}
    for row in raw:
        identity = _canonical_vulnerability_identity(row)
        candidate_ref = str(row.get("candidate_ref") or "").strip()
        if identity and candidate_ref:
            canonical_identity_by_candidate.setdefault(candidate_ref, identity)

    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for row in raw:
        identity = _canonical_vulnerability_identity(row)
        finding_id = identity or str(row.get("finding_id") or "").strip()
        ref_label = _ref_human_label(str((row.get("proof_refs") or [""])[0]))
        candidate_ref = str(row.get("candidate_ref") or "").strip()
        key = (
            canonical_identity_by_candidate.get(candidate_ref, "")
            or identity
            or finding_id
            or ref_label
        )
        if not key:
            continue
        if key not in grouped:
            order.append(key)
            title = (
                str(row.get("title") or "").strip()
                or _bounded_sentences(str(row.get("summary") or ""), 160)
                or ref_label
            )
            category = str(row.get("category") or "").strip()
            grouped[key] = {
                "task_id": str(row.get("task_id") or ""),
                "status": "completed",
                "channel": str(row.get("channel") or ""),
                "finding_id": finding_id,
                "candidate_ref": str(row.get("candidate_ref") or ""),
                "channel_ref": str(row.get("channel_ref") or ""),
                "identity_binding_gap": str(row.get("identity_binding_gap") or ""),
                "title": title,
                "category": category,
                "cwe": str(row.get("cwe") or ""),
                "risk_level": str(row.get("risk_level") or ""),
                "target": str(row.get("target") or ""),
                "param": str(row.get("param") or ""),
                "method": str(row.get("method") or ""),
                "proof_refs": list(row.get("proof_refs") or ()),
                "proof_types": [str(row.get("proof_type") or "")] if str(row.get("proof_type") or "").strip() else [],
                "notes": [str(row.get("note") or "")] if str(row.get("note") or "").strip() else [],
                "ref_targets": [str(row.get("ref_target") or "")] if str(row.get("ref_target") or "").strip() else [],
                "evidence_refs": list(dict.fromkeys(row.get("evidence_refs") or ())),
                "artifact_uris": list(dict.fromkeys(row.get("artifact_uris") or ())),
                "summaries": [str(row.get("summary") or "")] if str(row.get("summary") or "").strip() else [],
                "poc_refs": [str(row.get("poc") or "")] if str(row.get("poc") or "").strip() else [],
                "repro_refs": [str(row.get("repro") or "")] if str(row.get("repro") or "").strip() else [],
            }
        else:
            item = grouped[key]
            item["proof_refs"].extend(row.get("proof_refs") or ())
            for field in ("candidate_ref", "channel_ref", "target", "param", "method", "category", "cwe", "risk_level", "title"):
                value = str(row.get(field) or "").strip()
                if value and not str(item.get(field) or "").strip():
                    item[field] = value
            if not item.get("identity_binding_gap"):
                item["identity_binding_gap"] = str(row.get("identity_binding_gap") or "")
            if str(row.get("proof_type") or "").strip() and str(row.get("proof_type") or "") not in item["proof_types"]:
                item["proof_types"].append(str(row.get("proof_type") or ""))
            if str(row.get("note") or "").strip() and str(row.get("note") or "") not in item["notes"]:
                item["notes"].append(str(row.get("note") or ""))
            if str(row.get("ref_target") or "").strip() and str(row.get("ref_target") or "") not in item["ref_targets"]:
                item["ref_targets"].append(str(row.get("ref_target") or ""))
            item["evidence_refs"].extend(row.get("evidence_refs") or ())
            item["artifact_uris"].extend(row.get("artifact_uris") or ())
            if str(row.get("summary") or "").strip() and str(row.get("summary") or "") not in item["summaries"]:
                item["summaries"].append(str(row.get("summary") or ""))
            if str(row.get("poc") or "").strip() and str(row.get("poc") or "") not in item["poc_refs"]:
                item["poc_refs"].append(str(row.get("poc") or ""))
            if str(row.get("repro") or "").strip() and str(row.get("repro") or "") not in item["repro_refs"]:
                item["repro_refs"].append(str(row.get("repro") or ""))

    channel_labels = {
        "l3_candidate": "L3 候选验证",
        "command_primitive": "命令原语验证",
        "l4_control": "L4 控制验证",
        "l5_impact": "L5 影响验证",
    }
    items: list[dict[str, Any]] = []
    for key in order:
        item = grouped[key]
        item["proof_refs"] = list(dict.fromkeys(item["proof_refs"]))
        item["proof_types"] = list(dict.fromkeys(pt for pt in item["proof_types"] if pt))
        item["evidence_refs"] = list(dict.fromkeys(item["evidence_refs"]))
        item["artifact_uris"] = list(dict.fromkeys(item["artifact_uris"]))
        poc = "；".join(dict.fromkeys(item["poc_refs"]))
        poc = _bounded_sentences(poc, 500)
        repro = "；".join(dict.fromkeys(item["repro_refs"]))
        repro = _bounded_sentences(repro, 500)
        channel_label = channel_labels.get(item["channel"], "Host 验证")
        proof_type_txt = "；证明类型：" + "/".join(item["proof_types"]) if item["proof_types"] else ""
        note_txt = "；".join(dict.fromkeys(item.get("notes") or []))
        summary = f"{item['title']}：已完成{channel_label}，绑定 {len(item['evidence_refs'])} 条目标证据{proof_type_txt}。"
        if note_txt:
            summary += " " + _bounded_sentences(note_txt, 320)
        target = str(item.get("target") or "").strip()
        if not target:
            ref_targets = list(dict.fromkeys(item.get("ref_targets") or []))
            target = ref_targets[0] if ref_targets else ""
        items.append(
            {
                "task_id": item["task_id"],
                "status": "completed",
                "channel": item["channel"],
                "finding_id": item["finding_id"],
                "candidate_ref": item.get("candidate_ref", ""),
                "channel_ref": item.get("channel_ref", ""),
                "identity_binding_gap": item.get("identity_binding_gap", ""),
                "title": item["title"],
                "category": item["category"],
                "cwe": item["cwe"],
                "risk_level": item["risk_level"],
                "target": target,
                "param": item["param"],
                "method": item["method"],
                "proof_refs": item["proof_refs"],
                "evidence_refs": item["evidence_refs"],
                "artifact_uris": item["artifact_uris"],
                "evidence_notes": list(dict.fromkeys(item.get("notes") or [])),
                "evidence_targets": list(dict.fromkeys(item.get("ref_targets") or [])),
                "evidence_methods": _derive_methods_from_notes(item.get("notes") or []),
                "summary": summary,
                "poc": poc,
                "repro": repro,
            }
        )
    return _attach_ledger_records(tuple(items), events)


def report_ledger_consistency(
    *,
    confirmed_rows: Sequence[Mapping[str, Any]],
    accepted_finding_claim_ids: Iterable[str],
) -> dict[str, Any]:
    """Compare the report's confirmed rows with the ledger's accepted findings.

    Review 01 §5.1 wants the two sets to be identical.  They cannot be forced
    equal yet -- a row may predate the ledger, and a ledger claim may be an
    observation the findings section correctly excludes -- so this returns the
    counts *and* the two differences, which is what makes the remaining gap
    actionable instead of invisible (ledger R10).
    """

    accepted = {str(item) for item in accepted_finding_claim_ids if str(item)}
    rows = list(confirmed_rows)

    def _row_claim_ids(row: Mapping[str, Any]) -> tuple[str, ...]:
        return tuple(
            claim_id
            for claim_id in (
                *_strings_from_any(row.get("ledger_claim_ids")),
                *(
                    (str(row.get("ledger_claim_id") or ""),)
                    if str(row.get("ledger_claim_id") or "")
                    else ()
                ),
            )
            if claim_id
        )

    row_claims = {
        claim_id
        for row in rows
        for claim_id in _row_claim_ids(row)
    }
    unmatched = [
        row
        for row in rows
        if not _row_claim_ids(row)
        or any(claim_id not in accepted for claim_id in _row_claim_ids(row))
    ]
    ledger_only = accepted - row_claims
    return {
        "report_ledger_confirmed_row_count": len(rows),
        "report_ledger_covered_claim_count": len(row_claims),
        "ledger_accepted_finding_claim_count": len(accepted),
        "report_ledger_unmatched_row_count": len(unmatched),
        "report_ledger_ledger_only_claim_count": len(ledger_only),
        "report_ledger_consistent": not unmatched and not ledger_only,
        # Metric values must be scalar: keep the ids as a short joined string.
        "report_ledger_unmatched_claim_ids": ", ".join(
            str(row.get("ledger_claim_id") or row.get("finding_id") or "")[:120]
            for row in unmatched[:10]
        ),
        "report_ledger_ledger_only_claim_ids": ", ".join(sorted(ledger_only)[:10]),
    }


def _recorded_input_points(events: Sequence[Any]) -> list[dict[str, Any]]:
    """Input points recorded by Stage 1 and discovered later by the Host Agent."""

    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()

    def add(item: Any) -> None:
        if not isinstance(item, Mapping):
            return
        endpoint = str(item.get("endpoint") or "")
        name = str(item.get("name") or item.get("param") or "").strip()
        if not is_valid_input_name(name):
            return
        if not endpoint or not name:
            return
        key = (
            endpoint,
            str(item.get("method") or "GET").upper(),
            str(item.get("location") or "").lower(),
            name,
        )
        if key in seen:
            return
        seen.add(key)
        rows.append(
            {
                **dict(item),
                "endpoint": key[0],
                "method": key[1],
                "location": key[2],
                "name": key[3],
            }
        )

    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        body = payload.get("payload") if isinstance(payload.get("payload"), Mapping) else payload
        if event_type == "web_surface.assessed":
            for item in body.get("input_points") or ():
                add(item)
            continue
        for container in (
            body,
            body.get("state") if isinstance(body.get("state"), Mapping) else None,
            body.get("metadata") if isinstance(body.get("metadata"), Mapping) else None,
        ):
            if isinstance(container, Mapping):
                for item in container.get("input_points") or ():
                    add(item)
    return rows


def _attach_ledger_records(
    rows: tuple[dict[str, Any], ...],
    events: Sequence[Any],
) -> tuple[dict[str, Any], ...]:
    """Attach the single judgement ledger's verdict to each Host validation row.

    The report must not invent its own confirmation rule (design review 01,
    decision 5).  A row counts as verified only when the ledger holds an
    ``accepted`` record citing one of that row's evidence references; the
    record's ``missing``/``reason`` travel with the row so the console can say
    *why* something is not confirmed.

    Rows the ledger never judged keep ``ledger_status=""`` and are counted as
    ``legacy_depth_inference_count`` metrics, so the remaining name-based
    fallback is visible and can be driven to zero as producers are migrated.
    """

    ledger = ledger_for_events_cached(
        engagement_id_from_events(tuple(events or ())),
        tuple(events or ()),
    )
    attached: list[dict[str, Any]] = []
    for row in rows:
        record = None
        for ref in row.get("evidence_refs") or ():
            candidate = ledger.record_for_evidence(str(ref))
            if candidate is None:
                continue
            # Prefer a finding verdict when one row cites both record kinds, but
            # keep an observation-only record so the report can state why the
            # proof is not a vulnerability finding.
            if record is None or (
                candidate.claim_kind == LEDGER_KIND_FINDING
                and record.claim_kind != LEDGER_KIND_FINDING
            ):
                record = candidate
            elif candidate.accepted and record.claim_kind == candidate.claim_kind:
                record = candidate
        enriched_target = str(row.get("target") or "").strip()
        enriched_category = str(row.get("category") or "").strip()
        enriched_method = str(row.get("method") or "").strip()
        enriched_param = str(row.get("param") or "").strip()
        if record is not None:
            enriched_target = enriched_target or str(record.target or "").strip()
            enriched_category = enriched_category or str(record.claim_class or "").strip()
            from .obligations import key_from_obligation_id

            obligation_key = key_from_obligation_id(record.claim_id)
            if obligation_key is not None:
                enriched_target = enriched_target or str(obligation_key.unit_id or "").strip()
                enriched_category = enriched_category or str(obligation_key.claim_class or "").strip()
                enriched_method = enriched_method or str(obligation_key.method or "").strip()
                enriched_param = enriched_param or str(obligation_key.name or "").strip()
        attached.append(
            {
                **row,
                "target": enriched_target,
                "category": enriched_category,
                "method": enriched_method,
                "param": enriched_param,
                "ledger_claim_id": record.claim_id if record is not None else "",
                "ledger_claim_kind": record.claim_kind if record is not None else "",
                "ledger_status": record.status if record is not None else "",
                # an accepted claim may still be unbound (no target, no
                # evidence).  The report carries the reason so the row can be
                # downgraded with a specific one instead of reading as confirmed.
                "ledger_binding_gap": record.accepted_finding_gap if record is not None else "",
                "ledger_depth": record.depth if record is not None else "",
                "missing": list(record.missing) if record is not None else [],
                "ledger_reason": record.reason if record is not None else "",
            }
        )
    return tuple(attached)


def _rows_for_ledger_only_claims(
    rows: tuple[dict[str, Any], ...],
    events: Sequence[Any],
) -> tuple[dict[str, Any], ...]:
    """Turn accepted ledger findings that have no row into rows (ledger R10).

    Decision 5 makes the ledger authoritative: the report's confirmed set must
    equal the ledger's accepted *finding* claims.  Today a row is built by the
    producer and only *then* matched to a claim by evidence ref, so a claim whose
    evidence no row cites simply disappears from the report -- measured on r11:
    the ledger held 2 accepted finding claims while the report showed 0 confirmed
    rows (`report_ledger_consistent=false`, `ledger_only_claim_ids` naming both).

    A claim that the platform accepted is a result, so it gets a row of its own,
    derived from the claim's own fields (class, target, evidence, reason) and
    marked with its source so a reader can tell it apart from a producer row.
    """

    if not rows and not events:
        return ()
    events = tuple(events or ())
    ledger = ledger_for_events_cached(engagement_id_from_events(events), events)
    covered = {
        claim_id
        for row in rows
        for claim_id in (
            *_strings_from_any(row.get("ledger_claim_ids")),
            *(
                (str(row.get("ledger_claim_id") or ""),)
                if str(row.get("ledger_claim_id") or "")
                else ()
            ),
        )
        if claim_id
    }
    synthesized: list[dict[str, Any]] = []
    for claim_id in sorted(ledger.accepted_finding_claim_ids()):
        if claim_id in covered:
            continue
        record = ledger.record_for_claim(claim_id)
        if record is None:
            continue
        category = str(record.claim_class or "")
        risk_level, risk_basis = _risk_level_for_finding(category, "")
        synthesized.append(
            {
                "finding_id": claim_id,
                "title": str(record.claim or category or claim_id)[:200],
                "category": category,
                "category_raw": category,
                "target": str(record.target or ""),
                "status": "confirmed",
                "summary": str(record.reason or "")[:600],
                "risk_level": risk_level,
                "risk_basis": risk_basis,
                "evidence_refs": list(record.evidence_refs),
                "source": "judgement_ledger",
                "ledger_claim_id": claim_id,
                "ledger_claim_kind": record.claim_kind,
                "ledger_status": record.status,
                "ledger_depth": record.depth,
                "missing": list(record.missing),
                "ledger_reason": record.reason,
            }
        )
    return tuple(synthesized)


def _clean_host_validation_summary(raw: str) -> str:
    """Strip node-metadata JSON (thought_summary) from Host validation rows.

    Some tool-loop turns carry the coordinator's reasoning JSON as summary;
    using it verbatim polluted the report with titles like
    '{"thought_summary":"Command primitive verification node..."}'.
    The JSON is often truncated by the runner's bounded summary, so the
    cleanup must also handle malformed JSON and Python-repr dictionaries.
    """
    text = str(raw or "").strip()
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                text = str(parsed.get("thought_summary") or parsed.get("summary") or "").strip()
        except Exception:
            extracted = _extract_thought_summary_from_broken_json(text)
            if extracted:
                text = extracted
    # Strip a trailing embedded JSON fragment (e.g. ' {"thought_summary": "..."'),
    # which some coordinator summaries append after the prose.
    for marker in (' {"thought_summary"', '\n{"thought_summary"', '{"thought_summary"'):
        cut = text.find(marker)
        if cut > 0:
            text = text[:cut].rstrip()
            break
    return _compact_text(text, 600)


def _extract_thought_summary_from_broken_json(text: str) -> str:
    """Recover thought_summary from truncated JSON or Python-repr dicts.

    The runner stores the model's JSON payload under a bounded summary field;
    deepseek-v4-flash can exceed the cap, which cuts the JSON before the
    closing brace and makes json.loads fail.  A regex over the first
    thought_summary value is still safe because the value itself is escaped.
    """
    for pattern in (
        re.compile(r'"thought_summary"\s*:\s*"((?:[^"\\]|\\.)*)(")?'),
        re.compile(r"'thought_summary'\s*:\s*'((?:[^'\\]|\\.)*)(')?"),
    ):
        match = pattern.search(text)
        if match:
            value = match.group(1)
            # unicode_escape would decode UTF-8 bytes as Latin-1 and corrupt
            # non-ASCII text; json.loads on the quoted value is the correct
            # unescape for both \uXXXX and \n/\" sequences.
            try:
                value = json.loads('"' + value + '"')
            except (json.JSONDecodeError, TypeError):
                pass
            return str(value).strip()
    return ""


def _ref_human_label(ref: str) -> str:
    """Turn 'l4_control:<target>-login-default-credential' into a readable label."""
    label = str(ref or "").strip()
    for prefix in ("l5_impact:", "l4_control:", "command_primitive:", "l3_candidate:", "candidate:", "work_order:", "finding:"):
        if label.startswith(prefix):
            label = label[len(prefix):]
            break
    # Never publish an internal identifier as prose.  Measured on r21's report
    # (2026-09-16): titles read "ev tool 9674484c25f5d8d4423c3d80",
    # "evidence://ev tool 08897406ce7df67a334769b7", "asset url
    # 14a7685ad64a9cf7091f", "mission 3bca451ff4bc9aa1626b74bf" -- internal ids
    # with underscores turned into spaces.  A reader learns nothing from them and
    # they make a real finding look like debug output, so an id-shaped label is
    # refused and the caller falls back to a fact the report can state.
    if _looks_like_internal_ref(label):
        return ""
    return label.replace("-", " ").replace("_", " ").strip()[:120]


_INTERNAL_REF_PREFIXES = (
    "ev_",
    "evt_",
    "ev tool",
    "evidence://",
    "evidence_",
    "toolenv_",
    "web_access:",
    "web_existence:",
    "asset url ",
    "asset_url_",
    "mission ",
    "mission_",
    "claim_",
    "reportdoc_",
    "session.",
    "host_stage.",
    "asm-depth",
    "operator.",
)


def _looks_like_internal_ref(value: str) -> bool:
    """True when a string is a platform identifier rather than a description."""

    text = str(value or "").strip()
    if not text:
        return False
    lowered = text.lower()
    if any(lowered.startswith(prefix) for prefix in _INTERNAL_REF_PREFIXES):
        return True
    # A long hex/uuid-ish blob with no spaces is an id, not a title.
    compact = lowered.replace("-", "").replace("_", "")
    if " " not in text and len(compact) >= 16 and all(ch in "0123456789abcdef" for ch in compact):
        return True
    return False


def _host_validation_poc(summary: str) -> str:
    """Bounded PoC/request snippet from a Host validation summary (fact-only).

    Only lines that actually look like commands/requests are returned; the
    generic node prose is intentionally excluded so report PoC fields do not
    repeat the whole thought_summary text.
    """
    lines = [
        line.strip()
        for line in summary.splitlines()
        if _looks_like_command_line(line)
    ]
    if lines:
        return _compact_text(" | ".join(lines), 500)
    return ""


def _host_validation_repro(summary: str) -> str:
    """First command-like line usable as a reproduction step."""
    for line in summary.splitlines():
        stripped = line.strip()
        if _looks_like_command_line(stripped):
            return _compact_text(stripped, 400)
    return ""


def _looks_like_command_line(line: str) -> bool:
    text = str(line or "").strip()
    lowered = text.lower()
    starts = (
        "curl ", "sqlmap ", "ffuf ", "nuclei ", "hydra ", "wpscan ", "nikto ",
        "gobuster ", "feroxbuster ", "arjun ", "katana ", "whatweb ", "httpx ",
        "python ", "python3 ", "bash ", "echo ", "wget ", "nmap ", "msfconsole ",
        "get ", "post ", "put ", "delete ", "head ", "options ", "http://", "https://",
    )
    if lowered.startswith(starts):
        return True
    # Short evidence lines (request pair, readback marker) count even when the
    # summary packs them inline; long prose paragraphs do not.
    if len(text) <= 250 and any(
        token in lowered
        for token in ("get ", "post ", "url=", "--data", "--cookie", "->")  # lab-shape-ok: 结构特征，不含目标路径
    ):
        return True
    return False


def _enrich_host_validation_from_candidates(
    row: dict[str, Any],
    refs: list[str],
    candidate_findings: tuple[Any, ...],
) -> None:
    matched = None
    for ref in refs:
        if not ref:
            continue
        candidate = next(
            (
                item
                for item in candidate_findings
                if (
                    candidate_id := str(getattr(item, "finding_id", "") or "")
                )
                and (ref == candidate_id or ref.endswith(":" + candidate_id))
            ),
            None,
        )
        if candidate is not None:
            matched = candidate
            break
    if matched is not None:
        row["finding_id"] = str(getattr(matched, "finding_id", "") or "")
        if not str(row.get("title") or "").strip():
            row["title"] = str(getattr(matched, "title", "") or "")
        if not str(row.get("category") or "").strip():
            row["category"] = str(getattr(matched, "category", "") or "")
        # The candidate supplies the *unit*, never the content: the row keeps the
        # CWE and the rating its own producer stated, and only takes the matched
        # candidate's value when the row has none.  Overwriting it here is how a
        # model-written CWE column silently became a platform table lookup.
        if not str(row.get("cwe") or "").strip():
            row["cwe"] = _model_text(matched, "cwe")
        if not str(row.get("risk_level") or "").strip():
            row["risk_level"], row["risk_basis"] = _risk_level_for_finding(
                getattr(matched, "category", ""), getattr(matched, "severity_signal", "")
            )
        if not str(row.get("target") or "").strip():
            row["target"] = str(getattr(matched, "url", "") or "")
        if not str(row.get("param") or "").strip():
            row["param"] = str(getattr(matched, "param", "") or "")
        if not str(row.get("method") or "").strip():
            row["method"] = str(getattr(matched, "method", "") or "")
    else:
        if not str(row.get("finding_id") or "").strip():
            row["finding_id"] = refs[0] if refs else ""
        if not str(row.get("title") or "").strip():
            row["title"] = _ref_human_label(refs[0]) if refs else ""
        row["cwe"] = ""
        # No rating is stated anywhere for this row.  It used to be invented from
        # the proof reference's name ("l5_impact" -> medium), which published a
        # platform rating as if the model had given one; unstated is the honest
        # value, and the report says so.
        row["risk_level"] = str(row.get("risk_level") or "")


def _judgement_section(scope: Any, events: tuple[AgentEvent, ...]) -> ReportSection:
    """Operator-facing proof/judgement feedback for benchmark-style runs.

    Reports which proof channels were authorized, which submissions/outbound
    judgement responses were recorded, and what the machine-verifiable
    verdict looked like. For ordinary engagements the section lists the
    (usually empty) proof channels and no judgement rows.
    """
    proof_channels = tuple(str(item) for item in (getattr(scope, "proof_channels", ()) or ()))
    judgement_ledger = ledger_for_events_cached(
        engagement_id_from_events(events),
        events,
    )
    latest_host_obligation_ids: set[str] = set()
    for event in reversed(events):
        event_type = str(getattr(event, "event_type", "") or "")
        payload = event.payload if isinstance(event.payload, dict) else {}
        obligations = payload.get("obligations")
        if not event_type.startswith("host.") or not obligations:
            continue
        if isinstance(obligations, dict):
            latest_host_obligation_ids = {
                str(claim_id)
                for claim_id in obligations
                if str(claim_id)
            }
        elif isinstance(obligations, (list, tuple)):
            latest_host_obligation_ids = {
                str(
                    item.get("id")
                    or item.get("obligation_id")
                    or item.get("claim_id")
                    or ""
                )
                for item in obligations
                if isinstance(item, dict)
                and str(
                    item.get("id")
                    or item.get("obligation_id")
                    or item.get("claim_id")
                    or ""
                )
            }
        if latest_host_obligation_ids:
            break
    channel_targets = []
    for channel in proof_channels:
        try:
            from urllib.parse import urlparse
            parsed = urlparse(channel)
            host = (parsed.hostname or channel).lower()
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except Exception:  # noqa: BLE001
            host = channel.lower()
            port = None
        channel_targets.append(f"{host}:{port}" if port else host)
    keywords = ("outbound service attack", "successfully performed", "proof", "upload", "judgement", "flag")
    submission_rows: list[dict[str, Any]] = []
    for event in events:
        if not str(event.event_type or "").startswith("agent_runtime.tool_call"):
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        command = " ".join(str(item) for item in _strings_from_any(payload.get("command")))
        summary = str(payload.get("summary") or "")
        text = f"{command} {summary}".lower()
        if not any(target and target in text for target in channel_targets):
            continue
        submission_rows.append(
            {
                "tool_id": str(payload.get("tool_id") or ""),
                "event_type": event.event_type,
                "summary": _compact_text(summary, 300),
                "observed_at": event.created_at.isoformat(),
            }
        )
    judgement_rows: list[dict[str, Any]] = []
    represented_claims: set[str] = set()
    for finding in _host_validation_findings(events):
        text = f"{json.dumps(finding.get('proof_refs') or [], ensure_ascii=False)} {finding.get('summary') or ''}".lower()
        if any(keyword in text for keyword in keywords):
            represented_claims.update(
                _strings_from_any(finding.get("ledger_claim_ids"))
            )
            if finding.get("ledger_claim_id"):
                represented_claims.add(str(finding.get("ledger_claim_id")))
            judgement_rows.append(
                {
                    "task_id": str(finding.get("task_id") or ""),
                    "status": str(finding.get("status") or ""),
                    "proof_refs": finding.get("proof_refs") or [],
                    "summary": _compact_text(str(finding.get("summary") or ""), 400),
                }
            )
    for claim_id, record in judgement_ledger.records.items():
        if latest_host_obligation_ids and claim_id not in latest_host_obligation_ids:
            continue
        if claim_id in represented_claims:
            continue
        if str(record.status or "") not in {
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
            "needs_evidence",
        }:
            continue
        judgement_rows.append(
            {
                "task_id": str(record.task_id or ""),
                "claim_id": claim_id,
                "status": str(record.status or ""),
                "claim_kind": str(record.claim_kind or ""),
                "category": str(record.claim_class or ""),
                "target": str(record.target or ""),
                "proof_refs": list(record.evidence_refs),
                "summary": _compact_text(str(record.reason or ""), 400),
                "missing": list(record.missing),
                "node_id": str(record.node_id or ""),
            }
        )
    # Submission result: only the latest attempt is the operator-facing result.
    submission_events = [
        event
        for event in events
        if str(event.event_type or "") == "agent_runtime.benchmark_submission"
    ]
    if submission_events:
        event = submission_events[-1]
        payload = event.payload if isinstance(event.payload, dict) else {}
        outcome = payload.get("outcome") if isinstance(payload.get("outcome"), dict) else {}
        ok = bool(outcome.get("ok"))
        channel_label = str(payload.get("proof_channel") or "")
        # A reachable submission is not a verdict: report what the transport
        # did and leave success to the machine-verdict row below.
        verdict = str(outcome.get("verdict") or "")
        verdict_label = _BENCHMARK_VERDICT_LABELS.get(verdict, ("", ""))[0]
        if ok:
            outcome_label = "提交已被接受" + (f"（判定：{verdict_label}）" if verdict_label else "")
        else:
            outcome_label = f"提交失败：{str(outcome.get('error') or '')[:200]}"
        attempt = int(payload.get("attempt") or 1)
        attempts = payload.get("payload_attempts") if isinstance(payload.get("payload_attempts"), list) else []
        shapes = " → ".join(str(item.get("payload_shape") or "") for item in attempts if isinstance(item, dict))
        judgement_rows.append(
            {
                "task_id": "system:benchmark_submission",
                "status": "completed" if ok else "failed",
                "proof_refs": [channel_label],
                "authoritative": True,
                "request_shapes": [str(item.get("payload_shape") or "") for item in attempts if isinstance(item, dict)],
                "raw_responses": [
                    str(item.get("response") or "")[:300] for item in attempts if isinstance(item, dict)
                ],
                "summary": (
                    f"证明通道提交（第 {attempt} 次尝试）：{int(payload.get('findings_count') or 0)} 条发现 "
                    f"提交至 {channel_label} → {outcome_label}"
                    + (f"；形状 {shapes}" if shapes else "")
                ),
            }
        )
    # Machine verdict: the proof service /done is authoritative.  Keep only the
    # latest verdict so a transient "outbound success" observation never sits
    # next to an older contradictory machine verdict.
    verdict_events = [
        event
        for event in events
        if str(event.event_type or "") == "agent_runtime.benchmark_verdict"
    ]
    if verdict_events:
        event = verdict_events[-1]
        payload = event.payload if isinstance(event.payload, dict) else {}
        label, status = _benchmark_verdict_label(payload)
        message = str(payload.get("message") or "")
        verdict_summary = f"机器判定（权威）：{label} - {message}" if message else f"机器判定（权威）：{label}"
        judgement_rows.append(
            {
                "task_id": "system:benchmark_verdict",
                "status": status,
                "proof_refs": [str(payload.get("proof_channel") or "")],
                "authoritative": True,
                "verdict": str(payload.get("verdict") or ""),
                "summary": verdict_summary,
            }
        )
    recon_rows = _benchmark_oracle_contract_rows(events)
    if not proof_channels and not judgement_rows:
        return ReportSection(
            section_id="judgement",
            title="判定反馈",
            summary="未声明证明通道，也未记录可机器验证的判定结果。",
        )
    return ReportSection(
        section_id="judgement",
        title="判定反馈",
        summary=(
            (
                f"已声明 {len(proof_channels)} 个外部证明通道；"
                if proof_channels
                else "未声明外部证明通道；"
            )
            + f"记录 {len(submission_rows)} 条通道探测记录、"
            f"{len(judgement_rows)} 条 Host/Judge 判定结果。"
        ),
        items=(
            {"proof_channels": list(proof_channels), "proof_channels_count": len(proof_channels)},
            {"submissions": submission_rows, "submission_count": len(submission_rows)},
            {"judgements": judgement_rows, "judgement_count": len(judgement_rows)},
            *(({"oracle_reconnaissance": recon_rows},) if recon_rows else ()),
            *_benchmark_configuration_items(scope, events),
        ),
    )


def _benchmark_oracle_contract_rows(events: tuple[AgentEvent, ...]) -> list[dict[str, Any]]:
    """The structured submission contracts the platform learned, per channel.

    These are the run-scoped facts the closure protocol reused: endpoint,
    method, where the answer goes, the success criterion, and how each was
    learned (advertised contract, the service's own rejection, the model's own
    reconnaissance, or an operator profile).
    """

    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for event in events:
        if str(event.event_type or "") != "agent_runtime.benchmark_oracle_contract":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        channel = str(payload.get("proof_channel") or "")
        key = (
            channel,
            str(payload.get("endpoint") or ""),
            str(payload.get("method") or ""),
            str(payload.get("location") or ""),
            str(payload.get("field_name") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        probe_log = payload.get("probe_log") if isinstance(payload.get("probe_log"), list) else []
        rows.append(
            {
                "proof_channel": channel,
                "endpoint": str(payload.get("endpoint") or ""),
                "method": str(payload.get("method") or ""),
                "answer_location": str(payload.get("location") or ""),
                "field_name": str(payload.get("field_name") or ""),
                "content_type": str(payload.get("content_type") or ""),
                "success_signal": str(payload.get("success_signal") or ""),
                "evidence_requirement": str(payload.get("evidence_requirement") or ""),
                "source": str(payload.get("source") or ""),
                "learned_from": str(payload.get("learned_from") or ""),
                "probes": [
                    {"url": str(item.get("url") or ""), "status": item.get("status")}
                    for item in probe_log
                    if isinstance(item, dict)
                ],
            }
        )
    return rows


# The machine verdict is a claim about what the proof service said, so the
# report must not upgrade a silent or unreachable service into a success.
_BENCHMARK_VERDICT_LABELS: dict[str, tuple[str, str]] = {
    "success": ("成功", "completed"),
    "not_success": ("未成功", "failed"),
    "unknown": ("未给出明确结论", "unverified"),
    "unreachable": ("证明服务不可达", "unverified"),
}


def _benchmark_verdict_label(payload: dict[str, Any]) -> tuple[str, str]:
    verdict = str(payload.get("verdict") or "")
    if verdict in _BENCHMARK_VERDICT_LABELS:
        return _BENCHMARK_VERDICT_LABELS[verdict]
    # Legacy events (before the verdict field existed) only carried a bool.
    return ("成功", "completed") if bool(payload.get("status")) else ("未成功", "failed")


def _benchmark_configuration_items(
    scope: Any, events: tuple[AgentEvent, ...]
) -> tuple[dict[str, Any], ...]:
    """Disclose the run configuration a benchmark result was produced under.

    An evaluation number is only comparable if the reader knows which system
    produced it.  The pipeline is the product pipeline (benchmark mode no longer
    drops the Knowledge/Skill enrichment workers), so all that needs disclosing
    is the closure protocol, the submission contracts the system discovered for
    its oracles, and the context switches the engagement declared.
    """
    if not bool(getattr(scope, "benchmark_mode", False)):
        return ()
    defaults = _operator_intake_context_defaults(events)
    recon_rows = _benchmark_oracle_contract_rows(events)
    return (
        {
            "benchmark_run_configuration": {
                "pipeline": "product_default",
                "pipeline_note": (
                    "Benchmark mode does not remove Knowledge/Skill enrichment workers; it only adds the "
                    "machine-closure protocol."
                ),
                "closure_protocol": (
                    "proof-channel reconnaissance (advertised contract, then the service's own rejection) "
                    "+ submission in the discovered shape + explicit machine verdict "
                    "(HTTP 200 alone is never success)"
                ),
                "oracle_contracts_discovered": len(recon_rows),
                "oracle_contract_sources": sorted({row["source"] for row in recon_rows if row["source"]}),
                "knowledge_default": defaults.get("knowledge_default", "unknown"),
                "skill_loading_default": defaults.get("skill_loading_default", "unknown"),
                "response_language": defaults.get("response_language", "unknown"),
            }
        },
    )


def _operator_intake_context_defaults(events: tuple[AgentEvent, ...]) -> dict[str, str]:
    """Read the committed intake plan's context switches, when it is available."""

    wanted = ("knowledge_default", "skill_loading_default", "response_language")
    found: dict[str, str] = {}
    for event in reversed(events):
        if str(event.event_type or "") != "operator_intake.committed":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        _collect_contract_defaults(payload, wanted=wanted, found=found, depth=0)
        if found:
            return found
    return found


def _collect_contract_defaults(
    node: Any, *, wanted: tuple[str, ...], found: dict[str, str], depth: int
) -> None:
    if depth > 4 or len(found) == len(wanted):
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if key in wanted and isinstance(value, str) and value and key not in found:
                found[key] = value
            elif isinstance(value, (dict, list, tuple)):
                _collect_contract_defaults(value, wanted=wanted, found=found, depth=depth + 1)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _collect_contract_defaults(item, wanted=wanted, found=found, depth=depth + 1)


def _strings_from_any(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(
            str(item).strip()
            for item in value
            if str(item).strip() and str(item).strip().lower() != "none"
        )
    text = str(value).strip()
    return (text,) if text and text.lower() != "none" else ()


def _compact_text(value: str, limit: int) -> str:
    return " ".join(str(value).split())[:limit]


# A whole-document "Evidence references" section builder used to live here. It
# had no callers: the evidence index is served by the Web evidence browser, and
# the report writer's finding template points at it ("Evidence References:
# <Evidence 1, Evidence 2..., see evidence browser>"). The audit report keeps its
# own host-evidence section because audit output is evidence-centric. Restore
# this builder only if the *test* report document is meant to carry a full index
# itself -- dead code did not provide that either.
def _host_run_section(
    host_runs: tuple[HostRunRecord, ...],
    *,
    events: tuple[AgentEvent, ...],
    host_syncs_by_run: dict[str, tuple[HostRunEvidenceSyncRecord, ...]] | None = None,
) -> ReportSection:
    return ReportSection(
        section_id="host_runs",
        title="Host Pentest handoff and runs",
        summary="Stage 2 jobs prepared or started from approved and assessed assets.",
        items=_bounded_items(
            [
                {
                    **_host_run_llm_summary(run, events=events),
                    "run_id": run.run_id,
                    "status": run.status.value,
                    "target": _host_run_target(run),
                    "last_message": str(getattr(run, "last_message", "") or ""),
                    "execution_requested": run.execution_requested,
                    "skill_refs": list(run.handoff.skill_refs),
                    "execution_backend": run.execution_backend,
                    "graph_entrypoint": run.graph_entrypoint,
                    "resume_checkpoint_id": run.resume_checkpoint_id,
                    "log_artifact_uri": run.log_artifact_uri,
                    "evidence_sync_count": len(host_syncs_by_run.get(run.run_id, ())) if host_syncs_by_run else 0,
                    "latest_evidence_sync_at": _latest_sync_time(host_syncs_by_run.get(run.run_id, ())) if host_syncs_by_run else "",
                }
                for run in host_runs
            ]
        ),
    )


def _host_run_llm_summary(run: HostRunRecord, *, events: tuple[AgentEvent, ...]) -> dict[str, Any]:
    recovery = build_host_run_recovery_response(run.engagement_id, run, events=events)
    totals = recovery.llm_usage.totals
    budget = recovery.llm_usage.budget
    route = recovery.llm_usage.last_route
    return {
        "llm_total_tokens": _int_value(totals.get("total_tokens")),
        "llm_cached_prompt_tokens": _int_value(
            totals.get("cached_prompt_tokens")
        ),
        "llm_uncached_prompt_tokens": _int_value(
            totals.get("uncached_prompt_tokens")
        ),
        "llm_cache_hit_rate": (
            round(
                _int_value(totals.get("cached_prompt_tokens"))
                / max(
                    1,
                    _int_value(totals.get("cached_prompt_tokens"))
                    + _int_value(totals.get("uncached_prompt_tokens")),
                ),
                4,
            )
        ),
        "llm_budget_status": str(budget.get("status") or "unavailable"),
        "llm_budget_remaining_tokens": budget.get("remaining_tokens"),
        "llm_last_route": _route_label(route),
    }


def _host_tool_runtime_section(
    host_runs: tuple[HostRunRecord, ...],
    *,
    events: tuple[AgentEvent, ...],
) -> ReportSection:
    summaries = [_host_tool_runtime_manifest_summary(run, events=events) for run in host_runs]
    available = [item for item in summaries if item.get("available")]
    if not available:
        return ReportSection(
            section_id="host_tool_runtime",
            title="Host Tool Runtime manifest",
            summary="No Host Tool Runtime manifest has been synced or persisted yet.",
        )
    # What the reader is here for is the *shape of the tool surface*: how many bootstrap tools, how many
    # native adapters, what is missing and what is gated.  The section used to hand its items
    # straight to the table, and the table takes the first eight keys in dict order -- so it
    # printed the platform's plumbing (`path: netsec://agent-tools/catalog`,
    # `runtime_model: native_with_optional_external_mcp`, `mode: open_mode`) and **dropped the
    # counts** (measured 2026-09-19 on r22's audit report).
    rows: list[dict[str, Any]] = []
    for item in available:
        rows.append(
            {
                "run_id": str(item.get("run_id") or ""),
                "available": bool(item.get("available")),
                "bootstrap_tool_count": int(item.get("bootstrap_tool_count") or 0),
                "registered_native_tool_count": int(item.get("registered_native_tool_count") or 0),
                "gated_native_tool_count": int(item.get("gated_native_tool_count") or 0),
                "external_mcp_tool_count": int(item.get("external_mcp_tool_count") or 0),
                "warnings": list(item.get("warnings") or ()),
            }
        )
    return ReportSection(
        section_id="host_tool_runtime",
        title="Host Tool Runtime manifest",
        summary=(
            "Per-Host-run Tool Runtime envelope: bootstrap function tools, native Kali adapters, "
            "missing tool repairs, gated tools, and optional external MCP connector visibility."
        ),
        items=_bounded_items(tuple(rows)),
    )


def _host_tool_runtime_manifest_summary(
    run: HostRunRecord,
    *,
    events: tuple[AgentEvent, ...],
) -> dict[str, Any]:
    recovery = build_host_run_recovery_response(run.engagement_id, run, events=events)
    manifest = recovery.tool_runtime_manifest
    if not manifest.available:
        return {"run_id": run.run_id, "available": False}
    return {
        "run_id": run.run_id,
        "available": True,
        **manifest.model_dump(mode="json"),
    }


def _int_value(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _route_label(route: dict[str, Any]) -> str:
    provider = str(route.get("provider") or "").strip()
    model = str(route.get("model") or "").strip()
    label = str(route.get("label") or "").strip()
    if provider or model:
        return f"{label or 'route'}:{provider}/{model}".strip(":")
    return label


def _host_evidence_section(host_evidence_syncs: tuple[HostRunEvidenceSyncRecord, ...]) -> ReportSection:
    if not host_evidence_syncs:
        return ReportSection(
            section_id="host_evidence",
            title="Host evidence sync",
            summary="No synced Host evidence has been recorded yet.",
        )
    return ReportSection(
        section_id="host_evidence",
        title="Host evidence sync",
        summary="Synced Stage 2 evidence packages with target-bound artifact refs, session state, and checkpoint coverage.",
        items=_bounded_items(
            [
                {
                    "sync_id": sync.sync_id,
                    "run_id": sync.run_id,
                    # Warnings come early on purpose: the table takes the first eight keys, and
                    # a reader who is told "synced" must also be told what went wrong with the
                    # sync (measured 2026-09-19: `warnings` was the column that got cut).
                    "warnings": list(sync.warnings),
                    "artifact_count": sync.artifact_count,
                    "raw_artifact_count": sync.raw_artifact_count,
                    "support_artifact_count": sync.support_artifact_count,
                    "evidence_ref_count": sync.evidence_ref_count,
                    "checkpoint_count": sync.checkpoint_count,
                    "snapshot_ok": sync.snapshot_ok,
                    "latest_checkpoint": sync.latest_checkpoint,
                    "latest_recap_at": sync.latest_recap_at,
                    "latest_recap_headline": sync.latest_recap_headline,
                    "artifact_kinds": [artifact.kind for artifact in sync.artifacts[:6]],
                    "artifact_preview": [
                        {
                            "kind": artifact.kind,
                            "artifact_uri": artifact.artifact_uri,
                            "evidence_type": artifact.evidence_type.value,
                        }
                        for artifact in sync.artifacts[:3]
                    ],
                    "synced_at": sync.synced_at.isoformat(),
                    "source_sha256": sync.source_sha256,
                }
                for sync in host_evidence_syncs
            ]
        ),
    )


def _agent_action_section(agent_actions: tuple[Any, ...]) -> ReportSection:
    if not agent_actions:
        return ReportSection(
            section_id="agent_actions",
            title="Agent action queue",
            summary="No Agent Action candidates are currently recorded.",
        )
    open_count = sum(
        1 for action in agent_actions if action.status.value in {"awaiting_user", "ready_for_retry", "proposed"}
    )
    runtime_count = sum(1 for action in agent_actions if (action.source_plan_id or "").startswith("runtime-task:"))
    items = [
        {
            "action_id": action.action_id,
            "status": action.status.value,
            "risk": action.risk.value,
            "agent_role": action.agent_role,
            "action_type": action.action_type,
            "source": action.source_plan_id or action.source_run_id or action.source_action_id,
            "requires_user_confirmation": action.requires_user_confirmation,
            "auto_retry_eligible": action.auto_retry_eligible,
            "retry_after_action": action.retry_after_action,
            "affected_targets": list(action.affected_targets[:5]),
            "tools": list(action.tool_names[:8]),
            "operator_action": action.operator_action,
            "readiness_checks": list(action.suggested_readiness_checks[:8]),
            "decision_reason": action.decision_reason,
        }
        for action in agent_actions
    ]
    return ReportSection(
        section_id="agent_actions",
        title="Agent action queue",
        summary=(
            f"{len(agent_actions)} action candidate(s) recorded, including {open_count} open action(s) "
            f"and {runtime_count} generated from runtime worker reports."
        ),
        items=_bounded_items(items),
    )


def _runtime_dispatch_decisions(events: tuple[AgentEvent, ...], *, limit: int = 12) -> tuple[dict[str, Any], ...]:
    decisions: list[dict[str, Any]] = []
    for event in reversed(events):
        if event.event_type not in {"agent_runtime.dispatch_loop_completed", "agent_runtime.dispatch_completed"}:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        raw_decision = payload.get("decision")
        if isinstance(raw_decision, dict):
            decision = _normalize_runtime_dispatch_decision(raw_decision, event=event, payload=payload)
        else:
            decision = _normalize_runtime_dispatch_decision(
                {
                    "severity": "idle",
                    "summary": f"Historical {event.event_type} event has no structured dispatch decision.",
                    "next_action": "run_new_dispatch",
                    "stop_reason_hint": str(payload.get("stop_reason") or "historical_event_without_decision"),
                },
                event=event,
                payload=payload,
            )
        decisions.append(decision)
        if len(decisions) >= limit:
            break
    return tuple(decisions)


def _normalize_runtime_dispatch_decision(
    decision: dict[str, Any],
    *,
    event: AgentEvent,
    payload: dict[str, Any],
) -> dict[str, Any]:
    severity = str(decision.get("severity") or "idle").strip()
    if severity not in {"ok", "idle", "review", "action_required", "blocked"}:
        severity = "review"
    dispatch_ids = _string_list(payload.get("dispatch_ids"))
    dispatch_id = str(payload.get("dispatch_id") or "").strip()
    if dispatch_id:
        dispatch_ids = _dedupe_strings([dispatch_id, *dispatch_ids])
    task_cues = tuple(item for item in (decision.get("task_cues") or ()) if isinstance(item, dict))[:8]
    return {
        "schema_version": str(decision.get("schema_version") or "netsec.agent_runtime_dispatch_decision/1"),
        "severity": severity,
        "summary": str(decision.get("summary") or "No Worker Pool dispatch decision summary was provided."),
        "next_action": str(decision.get("next_action") or "Review Worker Pool state before continuing."),
        "stop_reason_hint": str(decision.get("stop_reason_hint") or payload.get("stop_reason") or ""),
        "requires_user_attention": bool(
            decision.get("requires_user_attention", severity in {"review", "action_required", "blocked"})
        ),
        "auto_retry_candidate_count": _int_value(decision.get("auto_retry_candidate_count")),
        "problem_count": _int_value(decision.get("problem_count")),
        "blocker_categories": _string_list(decision.get("blocker_categories")),
        "failure_categories": _string_list(decision.get("failure_categories")),
        "recommended_action_types": _string_list(decision.get("recommended_action_types")),
        "missing_required_tool_ids": _string_list(decision.get("missing_required_tool_ids")),
        "gated_tool_ids": _string_list(decision.get("gated_tool_ids")),
        "deferred_lanes": _string_list(decision.get("deferred_lanes")),
        "context_fingerprints": _string_list(decision.get("context_fingerprints")),
        "task_cues": task_cues,
        "event_id": event.event_id,
        "event_type": event.event_type,
        "created_at": event.created_at.isoformat(),
        "loop_id": str(payload.get("loop_id") or "").strip(),
        "dispatch_id": dispatch_id,
        "dispatch_ids": dispatch_ids,
        "round_count": _int_value(payload.get("round_count")),
        "claimed_task_count": _count_payload_items(payload, "claimed_task_ids", "claimed_task_count"),
        "executed_task_count": _count_payload_items(payload, "executed_task_ids", "executed_task_count"),
        "skipped_task_count": _count_payload_items(payload, "skipped_task_ids", "skipped_task_count"),
        "task_result_count": _int_value(payload.get("task_result_count")),
        "dry_run": bool(payload.get("dry_run", True)),
    }


def _runtime_dispatch_decision_section(decisions: tuple[dict[str, Any], ...]) -> ReportSection:
    if not decisions:
        return ReportSection(
            section_id="runtime_dispatch_decisions",
            title="Worker Pool dispatch decisions",
            summary="No Worker Pool dispatch decision has been recorded yet.",
        )
    latest = decisions[0]
    items = [
        {
            "severity": decision["severity"],
            "event_type": decision["event_type"],
            "created_at": decision["created_at"],
            "dispatch": decision["loop_id"] or decision["dispatch_id"] or ", ".join(decision["dispatch_ids"][:3]),
            "stop_reason_hint": decision["stop_reason_hint"],
            "problem_count": decision["problem_count"],
            "missing_required_tool_ids": decision["missing_required_tool_ids"][:8],
            "deferred_lanes": decision["deferred_lanes"][:8],
            "blocker_categories": decision["blocker_categories"][:8],
            "recommended_action_types": decision["recommended_action_types"][:8],
            "next_action": decision["next_action"],
            "task_cues": _task_cue_summary(decision["task_cues"]),
            "context_fingerprints": decision["context_fingerprints"][:4],
        }
        for decision in decisions
    ]
    return ReportSection(
        section_id="runtime_dispatch_decisions",
        title="Worker Pool dispatch decisions",
        summary=(
            f"{len(decisions)} recent Worker Pool dispatch decision(s). Latest severity is "
            f"{latest['severity']} with {latest['problem_count']} problem cue(s)."
        ),
        items=_bounded_items(items),
    )


def _count_payload_items(payload: dict[str, Any], list_key: str, count_key: str) -> int:
    value = payload.get(list_key)
    if isinstance(value, (list, tuple)):
        return len(value)
    return _int_value(payload.get(count_key))


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return _dedupe_strings(str(item).strip() for item in value if str(item).strip())




def _task_cue_summary(cues: tuple[dict[str, Any], ...]) -> list[str]:
    summaries: list[str] = []
    for cue in cues[:6]:
        task_id = str(cue.get("task_id") or cue.get("worker_kind") or "task").strip()
        status = str(cue.get("status") or cue.get("failure_category") or cue.get("blocker_category") or "review").strip()
        hint = str(cue.get("summary") or cue.get("recommended_action") or cue.get("failure_category") or "").strip()
        summaries.append(f"{task_id}:{status}" + (f" - {hint[:120]}" if hint else ""))
    return summaries


def _remediation_section(
    assessment: WebAssessmentRecord | None,
    flow: dict[str, Any],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    zh = response_language == "zh-CN"
    items: list[dict[str, Any]] = []
    if assessment is None:
        items.append(
            {
                "priority": "workflow",
                "driver": "stage1_missing",
                "recommendation": "Complete approved-asset Web surface assessment before producing remediation or Stage 2 handoff decisions.",
                "evidence_ids": [],
            }
        )
    else:
        for finding in assessment.candidate_findings:
            items.append(
                {
                    "priority": _finding_priority(finding.severity_signal),
                    "driver": _category_label(finding.category, zh=zh),
                    "recommendation": _model_text(finding, "remediation"),
                    "evidence_ids": [ref.evidence_id for ref in finding.evidence_refs],
                }
            )
        surface = assessment.web_surface
        if surface.exposure_signals:
            items.append(
                {
                    "priority": "high",
                    "driver": "exposure_signals",
                    "sample": list(surface.exposure_signals[:5]),
                }
            )
        if surface.admin_interfaces:
            items.append(
                {
                    "priority": "medium",
                    "driver": "admin_interfaces",
                    "sample": list(surface.admin_interfaces[:5]),
                }
            )
        if surface.login_interfaces:
            items.append(
                {
                    "priority": "medium",
                    "driver": "login_interfaces",
                    "sample": list(surface.login_interfaces[:5]),
                }
            )
        if surface.api_endpoints:
            items.append(
                {
                    "priority": "medium",
                    "driver": "api_endpoints",
                    "sample": list(surface.api_endpoints[:5]),
                }
            )
        if surface.cdn or surface.waf:
            items.append(
                {
                    "priority": "boundary",
                    "driver": "cdn_waf_origin",
                    "cdn": surface.cdn,
                    "waf": surface.waf,
                }
            )
    for action in flow.get("recommended_actions", [])[:5]:
        items.append(
            {
                "priority": "workflow",
                "driver": "flow_state",
                "recommendation": _localized_workflow_action(str(action), response_language),
                "evidence_ids": [],
            }
        )
    return ReportSection(
        section_id="remediation",
        title="Remediation and next actions",
        summary="Defensive remediation guidance and operator workflow actions derived from bounded evidence.",
        items=_bounded_items(items),
    )


def _localized_workflow_action(value: str, response_language: ResponseLanguage) -> str:
    if response_language != "zh-CN":
        return value
    normalized = value.strip().lower()
    translations = (
        (("start prepared host runs", "keep prepared host missions scheduled"), "主机深测任务已进入调度队列，运行时将自动激活并推进。"),
        (("monitor host runs",), "监控主机深测任务、审计事件与目标绑定证据。"),
        (("configure the model provider",), "配置模型供应商与 API Key 后再开始真实的主机深测执行。"),
        (("ownership/risk", "approve in-scope assets"), "复核资产归属与风险标记，并批准范围内资产或拒绝范围外资产。"),
        (("web surface probe",), "对尚未覆盖的已批准 Web/域名资产执行 Web 攻击面探测。"),
        (("preview handoff",), "预览交接包并核对授权范围、模型与命令，再准备隔离的主机深测任务。"),
        (("passive discovery", "ingest candidate assets"), "在授权根范围内执行被动发现或导入候选资产。"),
        (("web security candidates",), "复核 Web 安全候选，并选择与技术栈和漏洞族匹配的 Skills。"),
    )
    for tokens, translated in translations:
        if any(token in normalized for token in tokens):
            return translated
    return value


def _audit_section(events: tuple[AgentEvent, ...]) -> ReportSection:
    tail = events[-20:]
    return ReportSection(
        section_id="audit",
        title="Audit event trail",
        summary=f"{len(events)} append-only event(s) recorded. Showing the latest {len(tail)}.",
        items=tuple(
            {
                "event_id": event.event_id,
                "event_type": event.event_type,
                "actor": event.actor,
                "run_id": event.run_id,
                "created_at": event.created_at.isoformat(),
            }
            for event in tail
        ),
    )


def _syncs_by_run(syncs: tuple[HostRunEvidenceSyncRecord, ...]) -> dict[str, tuple[HostRunEvidenceSyncRecord, ...]]:
    grouped: dict[str, list[HostRunEvidenceSyncRecord]] = {}
    for sync in syncs:
        grouped.setdefault(sync.run_id, []).append(sync)
    return {
        run_id: tuple(sorted(records, key=lambda record: record.synced_at))
        for run_id, records in grouped.items()
    }


def _agent_action_status_count(agent_actions: tuple[Any, ...], status: str) -> int:
    return sum(1 for action in agent_actions if action.status.value == status)


def _latest_sync_time(syncs: tuple[HostRunEvidenceSyncRecord, ...]) -> str:
    if not syncs:
        return ""
    return max(syncs, key=lambda record: record.synced_at).synced_at.isoformat()


def _finding_priority(severity: str) -> str:
    normalized = severity.lower().strip()
    if normalized in {"critical", "high"}:
        return "high"
    if normalized in {"medium", "moderate"}:
        return "medium"
    if normalized in {"low", "info", "informational"}:
        return "low"
    return "review"




def _host_run_target(run: HostRunRecord) -> str:
    target = run.handoff.target
    for value in (target.url, target.host, target.ip, target.service):
        if value:
            return str(value)
    return target.asset_id


def _bounded_items(items: list[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    if len(items) <= MAX_REPORT_ITEMS:
        return tuple(items)
    return tuple(
        [
            *items[:MAX_REPORT_ITEMS],
            {
                "truncated": True,
                "omitted_item_count": len(items) - MAX_REPORT_ITEMS,
            },
        ]
    )


def _sha256_json(payload: dict[str, Any]) -> str:
    data = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _filename_token(value: str) -> str:
    token = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in value)
    token = token.strip(".-_")
    return token[:80] or "engagement"


def _markdown_report(report: EngagementReportResponse) -> str:
    zh = report.response_language == "zh-CN"
    lines = [
        f"# {report.title}",
        "",
        f"{'报告 ID' if zh else 'Report ID'}: `{report.report_id}`",
        "",
        f"{'生成时间' if zh else 'Generated at'}: `{report.generated_at.isoformat()}`",
        "",
        f"{'来源 SHA-256' if zh else 'Source SHA-256'}: `{report.source_sha256}`",
        "",
    ]
    model_label = _report_model_label(report.metrics)
    if model_label:
        lines.extend(
            [
                f"{'生成模型' if zh else 'Model'}: `{model_label}`",
                "",
            ]
        )
    if report.is_partial:
        # Decision 7: a snapshot taken while the engagement is still open is a
        # partial report, and it says so in the document itself -- in the .md,
        # the .pdf and the CSV exports that share this markdown.
        lines.extend(
            [
                (
                    f"> **部分报告（未完成）** — 本快照覆盖 {report.covered_event_count} 条事件；"
                    f"原因：{report.partial_reason or 'run 尚未结束'}。"
                    "提高预算并恢复后会从断点继续，届时请以新版本为准。"
                    if zh
                    else f"> **Partial report (not final)** — this snapshot covers "
                    f"{report.covered_event_count} event(s); reason: "
                    f"{report.partial_reason or 'the run has not finished'}. "
                    "Raising the budget and resuming continues from the breakpoint; "
                    "supersede this version when it does."
                ),
                "",
            ]
        )
    deduped_categories = int(report.metrics.get("deduped_category_count") or 0)
    if deduped_categories:
        lines.extend(
            [
                f"{'去重后类别数' if zh else 'Distinct categories after dedup'}: "
                f"`{deduped_categories}`",
                "",
            ]
        )
    downgraded = int(report.metrics.get("downgraded_finding_count") or 0)
    if downgraded:
        lines.extend(
            [
                f"{'因证据不足降级的发现' if zh else 'Findings downgraded for insufficient evidence'}: "
                f"`{downgraded}`",
                "",
            ]
        )
    lines.extend(
        [
        "## 执行摘要" if zh else "## Executive summary",
        "",
        report.executive_summary,
        "",
        *(
            [
                ("## 漏洞总述" if zh else "## Vulnerability overview")
                if report.report_kind != "audit"
                else ("## 过程概述" if zh else "## Process overview"),
                "",
                report.narrative,
                "",
            ]
            if report.narrative
            else []
        ),
        "## 安全边界" if zh else "## Safety boundary",
        "",
        *[f"- {item}" for item in report.safety_boundary],
        "",
        ]
    )
    for section in report.sections:
        lines.extend(
            _markdown_section(
                section,
                response_language=report.response_language,
                evidence_number_map=getattr(report, "evidence_number_map", None),
            )
        )
    return "\n".join(_with_evidence_index(lines, report)).rstrip() + "\n"


#: A platform evidence id, wherever a report cites one.  Two shapes exist in the platform: the
#: assessment's ``evidence_<producer>_<digest>...`` and a tool result's ``ev_tool_<hex>``.
#:
#: The digest is what makes a token an id.  ``evidence_[a-z0-9_]+`` also matches the platform's
#: own vocabulary -- ``evidence_ref_count``, ``evidence_judge``, ``evidence_synced`` -- and
#: substituting those turned column headers into "Evidence 1" and listed them in the index as if
# they were evidence (measured 2026-09-19: the r22 audit report renamed its own
#: ``evidence_ref_count`` column and published a three-row index of nothing).
_EVIDENCE_TOKEN_RE = re.compile(
    r"\b(?:evidence_[a-z0-9_]*[0-9a-f]{16,}[a-z0-9_]*|ev_tool_[0-9a-f]{8,})\b"
)


def _evidence_numbering(section: ReportSection) -> dict[str, int]:
    """Evidence id -> number, in the order the section cites them.

    One reader for the number space: the findings section numbers its citations with it, and
    the report-level index reuses the same map for every other section.
    """

    numbering: dict[str, int] = {}
    for item in section.items:
        for evidence_id in item.get("evidence_ids") or ():
            key = str(evidence_id)
            if key and key not in numbering:
                numbering[key] = len(numbering) + 1
    return numbering


def _with_evidence_index(
    lines: list[str], report: EngagementReportResponse
) -> list[str]:
    """Number every evidence citation once, and keep the platform reference in an appendix.

    The findings section numbered its own citations while the remediation and asset sections
    printed the raw 90-character platform id at the reader (r22: 13 + 3 occurrences).  One
    number space for the whole document, and the platform's identifier lives in the index --
    which is the only place a reader needs it, next to the artifact it names.
    """

    text = "\n".join(lines)
    # The number space is the platform's, and it travels with the report: the writer was handed
    # this map and the web evidence browser shows it, so the document reuses it instead of
    # inventing a second order.  Only a record written before the field existed falls back to
    # numbering the sections' own citations.
    number_of: dict[str, int] = dict(getattr(report, "evidence_number_map", None) or {})
    if not number_of:
        for section in report.sections:
            number_of.update(_evidence_numbering(section))
    # Only the platform's own evidence is numbered, and only it is listed.  An id-shaped token
    # the map does not know is not evidence -- it is a citation nobody can resolve -- so it stays
    # as it was written in the body and never enters the index.  (Measured 2026-09-19: every
    # results report cited ``…_nuclei``, an id the nuclei parser invented before `3fee2d48`; it
    # was given a fresh number and published as an index row, i.e. the index vouched for it.)
    if not number_of:
        return lines
    zh = report.response_language == "zh-CN"
    # Numbering remains global (the writer and browser share it), but the
    # appendix must only materialize citations the document actually uses.
    # Listing the complete engagement map produced hundreds of irrelevant rows
    # on a nine-finding report and made the Markdown view thousands of DOM
    # nodes. Unused evidence remains available in the paginated browser.
    cited_tokens = {
        match.group(0)
        for match in _EVIDENCE_TOKEN_RE.finditer(text)
        if match.group(0) in number_of
    }
    for section in report.sections:
        for item in section.items:
            cited_tokens.update(
                str(evidence_id)
                for evidence_id in (item.get("evidence_ids") or ())
                if str(evidence_id) in number_of
            )
    order = [token for token in number_of if token in cited_tokens]
    text = _EVIDENCE_TOKEN_RE.sub(
        lambda match: (
            (f"证据 {number_of[match.group(0)]}" if zh else f"Evidence {number_of[match.group(0)]}")
            if match.group(0) in number_of
            else (
                # An id the platform cannot resolve is a *named gap*, not a thing to
                # print: the reader cannot open it, and a 90-character platform id in
                # the body is an internal term in a user-facing document.  It stays
                # visible as a gap -- silence would be worse than the raw id.
                "证据未找到（该引用不在本次运行的证据记录中）"
                if zh
                else "evidence not found (this reference is not in the run's evidence record)"
            )
        ),
        text,
    )
    artifact_by_id: dict[str, str] = {}
    for section in report.sections:
        for item in section.items:
            ids = [str(entry) for entry in (item.get("evidence_ids") or ())]
            uris = [str(entry) for entry in (item.get("artifact_uris") or ())]
            if ids and len(ids) == len(uris):
                for evidence_id, uri in zip(ids, uris):
                    if evidence_id and uri:
                        artifact_by_id.setdefault(evidence_id, uri)
    headers = ["编号", "平台标识", "产物路径"] if zh else ["Reference", "Platform reference", "Artifact"]
    rows = tuple(
        {
            headers[0]: f"证据 {number_of[token]}" if zh else f"Evidence {number_of[token]}",
            headers[1]: f"`{token}`",
            headers[2]: artifact_by_id.get(token) or "-",
        }
        for token in order
    )
    if rows:
        text = (
            text.rstrip()
            + "\n\n"
            + ("## 证据索引" if zh else "## Evidence index")
            + "\n\n"
            + _markdown_table(headers, rows, language=report.response_language)
            + "\n"
        )
    return text.split("\n")


def _report_model_label(metrics: dict[str, Any]) -> str:
    """Which model wrote this report, in the reader's line.

    The line used to print ``provider/model`` (``deepseek_official/deepseek-flash``): the
    provider half is machine vocabulary -- the console maps it to a display name
    (``product/model-route.ts``) and the report's metrics keep the id for an audit -- and a
    Chinese report is not the place to read an internal token.  When no model is recorded the
    provider's own token is de-underscored, the same fallback the console uses.
    """

    provider = str(metrics.get("model_provider") or "").strip()
    model = str(metrics.get("model") or "").strip()
    return model or provider.replace("_", " ")


def _markdown_findings_blocks(
    section: ReportSection,
    *,
    response_language: ResponseLanguage = "en-US",
    evidence_number_map: Mapping[str, int] | None = None,
) -> list[str]:
    zh = response_language == "zh-CN"
    lines: list[str] = []
    # The number space is the platform's, not this section's.  Numbering the section's own
    # citations here is what let "Evidence 3" in the writer's prose mean a different entry in
    # this document's own index; the map now arrives with the report (see
    # ``build_engagement_report``), and the platform's own identifier lives only in the index.
    number_of = dict(evidence_number_map or {}) or _evidence_numbering(section)

    def _numbered_evidence(value: Any, *, zh: bool) -> str:
        ids = [str(part) for part in (value or ()) if str(part).strip()]
        numbered = [
            (f"证据 {number_of[i]}" if zh else f"Evidence {number_of[i]}")
            if i in number_of
            else i
            for i in ids
        ]
        return "、".join(numbered) if zh else ", ".join(numbered)

    for item in section.items:
        # Never publish an internal identifier as a heading: r21's report had
        # titles like "ev tool 9674484c25f5d8d4423c3d80" and
        # "asset url 14a7685ad64a9cf7091f" because ``finding_id`` was the last
        # fallback.  A row without a readable title is titled by what it is and
        # where it is, and only then falls back to a neutral placeholder.
        raw_title = str(item.get("title") or "").strip()
        if raw_title and _looks_like_internal_ref(raw_title):
            raw_title = ""
        title = raw_title or str(item.get("category_label") or "").strip()
        if not title:
            target = str(item.get("target") or "").strip()
            title = (
                f"未命名发现 · {target}"
                if zh and target
                else ("Unnamed finding" + (f" · {target}" if target else ""))
            )
        risk = str(item.get("risk_label") or item.get("risk_level") or "")
        # The label first, then the platform's own table for the class the row keys on --
        # never the bare token on a Chinese screen.
        category = str(item.get("category_label") or "").strip() or _category_label(
            str(item.get("category") or ""), zh=zh
        )
        cwe = str(item.get("cwe") or "")
        cvss_score = item.get("cvss_score")
        cvss_vector = str(item.get("cvss_vector") or "")
        verified = bool(item.get("verified"))
        lines.extend([
            f"### {title}",
            "",
        ])
        if zh:
            status = "已验证" if verified else "候选"
            lines.append(f"- 风险等级：{risk}  |  状态：{status}")
            if cvss_score is not None:
                lines.append(f"- CVSS 3.1：{cvss_score}（{cvss_vector}）")
            else:
                # A rating nobody stated is published as unstated.  The platform
                # used to fill this in from a class table (I6.1).
                lines.append("- CVSS 3.1：未由模型声明（本 run 内已重问）")
            if cwe:
                lines.append(f"- 类别/CWE：{category} / {cwe}")
            elif category:
                # No mapping from the model (it was asked inside the run): say that,
                # instead of printing a table's guess or the word "unknown".
                lines.append(f"- 类别/CWE：{category} / CWE 未由模型声明（本 run 内已重问）")
            if item.get("target"):
                lines.append(f"- 目标：{item.get('target')}{' (' + str(item.get('method') or '') + ')' if item.get('method') else ''}")
            if item.get("param"):
                lines.append(f"- 参数：{item.get('param')}")
            if item.get("impact"):
                lines.append(f"- 影响：{item.get('impact')}")
            else:
                lines.append("- 影响：未由模型声明（本 run 内已重问）")
            # the writer model's description is the row's prose; publishing it
            # is the point of the change (it was stored but never rendered).
            description = str(item.get("description") or "").strip()
            if description and description != str(item.get("impact") or "").strip():
                lines.append(f"- 说明：{description}")
            # A reproduction is what ran; a suggestion is a template nobody has run yet, and
            # the two must not read the same (C.62c).  Rows that did run carry `repro`; a
            # candidate carries `test_suggestion`, labelled as a suggestion.
            if item.get("repro"):
                label = "复现步骤（已执行）" if item.get("test_source") == "executed" else "复现步骤"
                lines.append(f"- {label}：`{item.get('repro')}`")
            elif item.get("test_suggestion"):
                lines.append(f"- 复现建议（未执行）：`{item.get('test_suggestion')}`")
            if item.get("poc"):
                lines.append(f"- PoC：`{item.get('poc')}`")
            if item.get("test_tool") or item.get("test_command"):
                lines.append(f"- 测试方式：{item.get('test_tool') or ''}{' — ' + str(item.get('test_command')) if item.get('test_command') else ''}")
            if item.get("evidence_ids"):
                lines.append(f"- 证据：{_numbered_evidence(list(item.get('evidence_ids'))[:8], zh=True)}")
            if item.get("remediation"):
                lines.append(f"- 修复建议：{item.get('remediation')}")
            else:
                lines.append("- 修复建议：未由模型声明（本 run 内已重问）")
        else:
            status = "verified" if verified else "candidate"
            lines.append(f"- Risk: {risk} | Status: {status}")
            if cvss_score is not None:
                lines.append(f"- CVSS 3.1: {cvss_score} ({cvss_vector})")
            else:
                lines.append("- CVSS 3.1: not stated by the model (re-asked inside this run)")
            if cwe:
                lines.append(f"- Category/CWE: {category} / {cwe}")
            elif category:
                # No mapping from the model (it was asked inside the run): say that,
                # instead of printing a table's guess or the word "unknown".
                lines.append(
                    f"- Category/CWE: {category} / CWE not stated by the model "
                    "(re-asked inside this run)"
                )
            if item.get("target"):
                lines.append(f"- Target: {item.get('target')}{' (' + str(item.get('method') or '') + ')' if item.get('method') else ''}")
            if item.get("param"):
                lines.append(f"- Parameter: {item.get('param')}")
            if item.get("impact"):
                lines.append(f"- Impact: {item.get('impact')}")
            else:
                lines.append("- Impact: not stated by the model (re-asked inside this run)")
            description = str(item.get("description") or "").strip()
            if description and description != str(item.get("impact") or "").strip():
                lines.append(f"- Details: {description}")
            if item.get("repro"):
                label = (
                    "Reproduction (executed)"
                    if item.get("test_source") == "executed"
                    else "Reproduction"
                )
                lines.append(f"- {label}: `{item.get('repro')}`")
            elif item.get("test_suggestion"):
                lines.append(f"- Suggested reproduction (not executed): `{item.get('test_suggestion')}`")
            if item.get("poc"):
                lines.append(f"- PoC: `{item.get('poc')}`")
            if item.get("test_tool") or item.get("test_command"):
                lines.append(f"- Test method: {item.get('test_tool') or ''}{' - ' + str(item.get('test_command')) if item.get('test_command') else ''}")
            if item.get("evidence_ids"):
                lines.append(f"- Evidence: {_numbered_evidence(list(item.get('evidence_ids'))[:8], zh=False)}")
            if item.get("remediation"):
                lines.append(f"- Remediation: {item.get('remediation')}")
            else:
                lines.append("- Remediation: not stated by the model (re-asked inside this run)")
        lines.append("")
    return lines


def _markdown_section(
    section: ReportSection,
    *,
    response_language: ResponseLanguage = "en-US",
    evidence_number_map: Mapping[str, int] | None = None,
) -> list[str]:
    lines = [
        f"## {section.title}",
        "",
        section.summary,
        "",
    ]
    if not section.items:
        lines.extend(["暂无记录。", ""] if response_language == "zh-CN" else ["No items recorded.", ""])
        return lines
    if section.section_id == "vulnerability_findings":
        return _markdown_findings_blocks(
            section,
            response_language=response_language,
            evidence_number_map=evidence_number_map,
        )
    if section.section_id == "summary" and response_language == "zh-CN" and section.items:
        row = section.items[0]
        lines.extend([
            f"- 确认发现：{row.get('confirmed_finding_count', 0)} 项",
            f"- 候选发现：{row.get('candidate_finding_count', 0)} 项",
            # The fact pack is read by the report writer, which writes Chinese here: handing
            # it the enum's raw token is how a finished report came to say "最高风险为 none。"
            f"- 最高风险等级：{_zh_risk_label(str(row.get('highest_risk_level') or 'none'))}",
            f"- Stage 1 ASM 已完成：{'是' if row.get('stage1_asm_completed') else '否'}",
            f"- Stage 2 Host 已启动：{'是' if row.get('stage2_host_started') else '否'}",
            "",
        ])
        return lines
    keys = _section_keys(section.items)
    lines.append(_markdown_table(keys, section.items, language=response_language))
    lines.append("")
    return lines


def _section_keys(items: tuple[dict[str, Any], ...]) -> list[str]:
    keys: list[str] = []
    for item in items:
        for key in item:
            if key not in keys:
                keys.append(key)
        if len(keys) >= 8:
            break
    return keys[:8]


#: Field name -> the words a reader sees.  The report's appendix used to print its own field
#: names as table headers (`snapshot_id`, `exposure_signals`, ...); a reader got the platform's
#: schema instead of a document.  One map, and a guard that no header keeps an underscore.
_FIELD_LABELS: dict[str, str] = {
    "snapshot_id": "Authorization snapshot",
    "allowed_roots": "Authorized targets",
    "risk_mode": "Risk mode",
    "denied_patterns": "Denied patterns",
    "quotas": "Quotas",
    "credential_ref_count": "Credential references",
    "credential_refs": "Credential references",
    "created_at": "Created",
    "scope_note": "Scope note",
    "asset_id": "Asset reference",
    "asset_type": "Asset type",
    "value": "Target",
    "status": "Status",
    "ownership": "Ownership",
    "ownership_confidence": "Ownership confidence",
    "web_coverage": "Web coverage",
    "risk_flags": "Risk flags",
    "sources": "Sources",
    "source_count": "Source count",
    "assessed_asset_ids": "Assessed assets",
    "urls": "URLs",
    "observed_paths": "Observed paths",
    "api_endpoints": "API endpoints",
    "admin_interfaces": "Admin interfaces",
    "login_interfaces": "Login interfaces",
    "upload_endpoints": "Upload endpoints",
    "exposure_signals": "Exposure signals",
    "technologies": "Technologies",
    "services": "Services",
    "ports": "Ports",
    "evidence_ids": "Evidence references",
    "next_step": "Next step",
    "verdict": "Verdict",
    "category": "Category",
    "target": "Target",
    "parameter": "Parameter",
    "method": "Method",
    "channel": "Channel",
    "class": "Class",
    "reason": "Reason",
    "missing": "Missing",
    "accepted_claims": "Accepted claims",
    "confirmed_finding_count": "Confirmed findings",
    "candidate_finding_count": "Candidate findings",
    "channel_level_confirmed_count": "Confirmed channels",
    "channel_level_candidate_count": "Candidate channels",
    "highest_risk_level": "Highest risk",
    "highest_candidate_risk_level": "Highest candidate risk",
    "stage1_asm_completed": "Stage 1 mapping complete",
    "stage2_host_started": "Stage 2 host started",
    "mission_id": "Mission reference",
    "mission_type": "Mission type",
    "report_status": "Report status",
    "report_id": "Report reference",
    "report_revision": "Revision",
    # The rest of the keys the sections actually carry.  They are single words, so the guard
    # that failed on an underscore could not see them: `title` / `type` / `cdn` / `waf` /
    # `claims` / `metric` … were still printed as headers in **both** languages (measured
    # 2026-09-19: 14 such headers on r22's live report).
    "title": "Title",
    "type": "Type",
    "cdn": "CDN",
    "waf": "WAF",
    "claims": "Claims",
    "detail": "Detail",
    "driver": "Driver",
    "endpoint": "Endpoint",
    "metric": "Metric",
    "observation": "Observation",
    "priority": "Priority",
    "recommendation": "Recommendation",
    "sample": "Sample",
    "units": "Units",
    # The audit report's own columns.  Measured 2026-09-19: 31 of them were still field names
    # (`llm_total_tokens`, `cached_prompt_tokens`, `snapshot_ok`, `sync_id`, …) in both
    # languages, because the C.70/C.76 guard only ever rendered the *results* report.
    "actor": "Actor",
    "artifact_count": "Artifacts",
    "available": "Available",
    "cached_prompt_tokens": "Cached prompt tokens",
    "checkpoint_count": "Checkpoints",
    "completed_calls": "Completed calls",
    "event_id": "Event reference",
    "event_type": "Event",
    "evidence_ref_count": "Evidence references",
    "domain_surface_fact_count": "Canonical surface facts",
    "domain_mechanism_hypothesis_count": "Canonical mechanism hypotheses",
    "domain_proof_attempt_count": "Canonical proof attempts",
    "domain_evidence_count": "Canonical evidence records",
    "domain_verdict_count": "Canonical verdicts",
    "domain_finding_count": "Canonical findings",
    "domain_coverage_debt_count": "Canonical coverage debt",
    "domain_ledger_finding_agreement": "Canonical/report finding agreement",
    "execution_requested": "Execution requested",
    "failed_calls": "Failed calls",
    "llm_budget_remaining_tokens": "Budget remaining",
    "llm_budget_status": "Budget status",
    "llm_last_route": "Last model route",
    "llm_total_tokens": "Total tokens",
    "manifest_hash": "Manifest hash",
    "mode": "Mode",
    "model_call_count": "Model calls",
    "path": "Path",
    "phase": "Phase",
    "raw_artifact_count": "Raw artifacts",
    "run_id": "Run reference",
    # Not the LLM: this is the tool-runtime flavour (`native_with_optional_external_mcp`).
    "runtime_model": "Tool runtime",
    "snapshot_ok": "Snapshot ok",
    "snapshot_path": "Snapshot path",
    "stage": "Stage",
    "support_artifact_count": "Support artifacts",
    "sync_id": "Sync reference",
    "tool_call_count": "Tool calls",
    "total_tokens": "Total tokens",
    "uncached_prompt_tokens": "Uncached prompt tokens",
    "count": "Advances",
    "statuses": "Status distribution",
    "window": "Start/End",
    "duration": "Duration",
    "bootstrap_tool_count": "Bootstrap tools",
    "registered_native_tool_count": "Native adapters",
    "gated_native_tool_count": "Gated tools",
    "external_mcp_tool_count": "External MCP tools",
    "warnings": "Warnings",
    "observation_row_count": "Observation rows",
    "unrated_row_count": "Unrated rows",
}

#: The same table in the report's language.  A Chinese report used to carry English headers --
#: the map was English-only, so `Authorization snapshot | Authorized targets | Risk mode …`
#: sat above a Chinese narrative (measured 2026-09-19).
_FIELD_LABELS_ZH: dict[str, str] = {
    "snapshot_id": "授权快照",
    "allowed_roots": "授权目标",
    "risk_mode": "风险模式",
    "denied_patterns": "排除模式",
    "quotas": "配额",
    "credential_ref_count": "凭据条数",
    "credential_refs": "凭据条数",
    "created_at": "创建时间",
    "scope_note": "范围说明",
    "asset_id": "资产引用",
    "asset_type": "资产类型",
    "value": "目标",
    "status": "状态",
    "ownership": "归属",
    "ownership_confidence": "归属置信度",
    "web_coverage": "Web 覆盖",
    "risk_flags": "风险标记",
    "sources": "来源",
    "source_count": "来源条数",
    "assessed_asset_ids": "已评估资产",
    "urls": "URL",
    "observed_paths": "观测到的路径",
    "api_endpoints": "接口端点",
    "admin_interfaces": "管理入口",
    "login_interfaces": "登录入口",
    "upload_endpoints": "上传端点",
    "exposure_signals": "暴露信号",
    "technologies": "技术栈",
    "services": "服务",
    "ports": "端口",
    "evidence_ids": "证据引用",
    "next_step": "下一步",
    "verdict": "判定",
    "category": "类别",
    "target": "目标",
    "parameter": "参数",
    "method": "方法",
    "channel": "渠道",
    "class": "类别",
    "reason": "理由",
    "missing": "缺口",
    "accepted_claims": "已接受结论",
    "confirmed_finding_count": "确认发现",
    "candidate_finding_count": "候选发现",
    "channel_level_confirmed_count": "确认渠道",
    "channel_level_candidate_count": "候选渠道",
    "highest_risk_level": "最高风险",
    "highest_candidate_risk_level": "候选最高风险",
    "stage1_asm_completed": "测绘阶段已完成",
    "stage2_host_started": "主机阶段已启动",
    "mission_id": "任务引用",
    "mission_type": "任务类型",
    "report_status": "报告状态",
    "report_id": "报告引用",
    "report_revision": "版本",
    "title": "标题",
    "type": "类型",
    "cdn": "CDN",
    "waf": "WAF",
    "claims": "结论条数",
    "detail": "细节",
    "driver": "驱动方",
    "endpoint": "端点",
    "metric": "指标",
    "observation": "观测",
    "priority": "优先级",
    "recommendation": "建议",
    "sample": "样本",
    "units": "单位",
    "actor": "操作者",
    "artifact_count": "工件数",
    "available": "可用",
    "cached_prompt_tokens": "命中缓存的提示词 token",
    "checkpoint_count": "检查点数",
    "completed_calls": "成功调用",
    "event_id": "事件引用",
    "event_type": "事件",
    "evidence_ref_count": "证据引用数",
    "domain_surface_fact_count": "规范表面事实数",
    "domain_mechanism_hypothesis_count": "规范机制假设数",
    "domain_proof_attempt_count": "规范证明尝试数",
    "domain_evidence_count": "规范证据数",
    "domain_verdict_count": "规范判定数",
    "domain_finding_count": "规范发现数",
    "domain_coverage_debt_count": "规范覆盖债务数",
    "domain_ledger_finding_agreement": "规范账本与报告发现一致",
    "execution_requested": "已请求执行",
    "failed_calls": "失败调用",
    "llm_budget_remaining_tokens": "预算剩余 token",
    "llm_budget_status": "预算状态",
    "llm_last_route": "最近模型路线",
    "llm_total_tokens": "总 token",
    "manifest_hash": "清单摘要",
    "mode": "模式",
    "model_call_count": "模型调用",
    "path": "路径",
    "phase": "阶段",
    "raw_artifact_count": "原始工件数",
    "run_id": "运行引用",
    "runtime_model": "工具运行时形态",
    "snapshot_ok": "快照是否正常",
    "snapshot_path": "快照路径",
    "stage": "阶段",
    "support_artifact_count": "支撑工件数",
    "sync_id": "同步引用",
    "tool_call_count": "工具调用",
    "total_tokens": "总 token",
    "uncached_prompt_tokens": "未命中缓存的提示词 token",
    "count": "推进次数",
    "statuses": "状态分布",
    "window": "起止",
    "duration": "耗时",
    "bootstrap_tool_count": "引导工具数",
    "registered_native_tool_count": "原生适配器数",
    "gated_native_tool_count": "受限工具数",
    "external_mcp_tool_count": "外部 MCP 工具数",
    "warnings": "告警",
    "observation_row_count": "观测行数",
    "unrated_row_count": "未评级行数",
}

#: Every word a table header may be.  The guard that used to say "no underscore" was narrower
#: than its own intent -- a header that is a field name without an underscore passed it.
#: Headers the evidence index writes itself -- already words, not field names.
_EVIDENCE_INDEX_HEADERS = ("Reference", "Platform reference", "Artifact", "编号", "平台标识", "产物路径")

#: Every word a table header may be.  The guard that used to say "no underscore" was narrower
#: than its own intent -- a header that is a field name without an underscore passed it.
REPORT_HEADER_WORDS: frozenset[str] = frozenset(
    (*_FIELD_LABELS.values(), *_FIELD_LABELS_ZH.values(), *_EVIDENCE_INDEX_HEADERS)
)


def _markdown_table(
    headers: list[str],
    rows: tuple[dict[str, Any], ...],
    *,
    language: str = "en-US",
) -> str:
    # A table header is read by the operator, so a field name never becomes one: the report's
    # appendix printed `snapshot_id | allowed_roots | risk_mode | ... | scope_note` at the
    # reader (measured on r22's report.md: 28 distinct snake_case headers).  The label map is
    # the one place that turns a field into words.
    labels = _FIELD_LABELS_ZH if language == "zh-CN" else _FIELD_LABELS
    header = "| " + " | ".join(_md_cell(labels.get(item, item)) for item in headers) + " |"
    divider = "| " + " | ".join("---" for _ in headers) + " |"
    body = [
        "| " + " | ".join(_md_cell(row.get(header_name, "-")) for header_name in headers) + " |"
        for row in rows
    ]
    return "\n".join([header, divider, *body])


def _md_cell(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        text = ", ".join(str(item) for item in value) or "-"
    elif isinstance(value, dict):
        text = ", ".join(f"{key}={val}" for key, val in value.items()) or "-"
    elif value is None:
        text = "-"
    else:
        text = str(value)
    return text.replace("|", "\\|").replace("\n", " ")[:240]


def _stable_readiness_payload(readiness: ReadinessResponse | None) -> dict[str, Any] | None:
    if readiness is None:
        return None
    payload = readiness.model_dump(mode="json")
    payload.pop("generated_at", None)
    return payload


def _stable_conformance_payload(conformance: ConformanceReportResponse | None) -> dict[str, Any] | None:
    if conformance is None:
        return None
    payload = conformance.model_dump(mode="json")
    payload.pop("generated_at", None)
    return payload
