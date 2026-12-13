from __future__ import annotations
# ruff: noqa: E402

import gc
import hashlib
import json
import logging
import os
import sys
import re
import threading
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence
from urllib.parse import urlparse


from agent.core.models import LLMConfig
from agent.llm.factory import build_provider

_KNOWLEDGE_SERVICE_ROOT = Path(__file__).resolve().parents[2] / "knowledge-service"
if str(_KNOWLEDGE_SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(_KNOWLEDGE_SERVICE_ROOT))
_AGENT_FRAMEWORK_ROOT = Path(__file__).resolve().parents[2] / "agent-framework"
if str(_AGENT_FRAMEWORK_ROOT) not in sys.path:
    sys.path.insert(0, str(_AGENT_FRAMEWORK_ROOT))

from netsec_v2_contracts import (
    AgentEvent,
    ContractViolation,
    MissionType,
)

from .agent_runtime import (
    build_agent_runtime_snapshot as _build_agent_runtime_snapshot_impl,
    build_runtime_explicit_tasks as _build_runtime_explicit_tasks_impl,
)

build_agent_runtime_snapshot = _build_agent_runtime_snapshot_impl
build_runtime_explicit_tasks = _build_runtime_explicit_tasks_impl
from .event_emitter import emit_control_plane_event


from .localization import (
    normalize_response_language,
)
from .report_lifecycle import (
    REPORT_LIFECYCLE_EVENT_TYPES,
    ReportLifecycleListResponse,
    lifecycle_event_type,
    lifecycle_report_payload,
    project_report_lifecycle,
    report_document_id,
    report_revision_id,
)
from .report_self_check import revise_report
from .report_currentness import with_report_currentness
from .reporting import (
    EngagementReportResponse,
    readable_report_payload,
    apply_report_narrative,
    apply_report_finding_texts,
    _latest_host_obligation_rows,
    _markdown_report,
    create_report_draft,
    report_lifecycle_revision,
    transition_report,
)
from .report_export import findings_csv
from .app_helpers import (
    _load_report_language,
    _strings_from_any,
    hook_model_call_sink as _hook_sink,
)
from .mission_report_projection import (
    _build_evidence_material_index as _build_evidence_material_index,
    _current_mission_projection as _current_mission_projection,
    _live_report_cache as _live_report_cache,
    _live_report_cached as _live_report_cached,
    _live_report_cache_flights as _live_report_cache_flights,
    _live_report_cache_lock as _live_report_cache_lock,
    _mission_projection_cache as _mission_projection_cache,
    _report_writer_dossier as _report_writer_dossier,
    _zh_report_stage_label as _zh_report_stage_label,
    build_current_engagement_agent_runtime as build_current_engagement_agent_runtime,
    build_mission_control_projection as build_mission_control_projection,
    current_engagement_agent_runtime as current_engagement_agent_runtime,
    current_engagement_report as current_engagement_report,
    current_mission_projection as current_mission_projection,
    current_mission_report as current_mission_report,
    locate_mission as locate_mission,
)
from .report_writer_projection import (
    REPORT_WRITER_CANDIDATE_FINDING_BATCH as REPORT_WRITER_CANDIDATE_FINDING_BATCH,
    REPORT_WRITER_CONFIRMED_FINDING_BATCH as REPORT_WRITER_CONFIRMED_FINDING_BATCH,
    _CVSS31_METRICS_RE as _CVSS31_METRICS_RE,
    _REPORT_WRITER_AUDIT_HEADINGS as _REPORT_WRITER_AUDIT_HEADINGS,
    _REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS as _REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS,
    _REPORT_WRITER_RESULTS_HEADINGS as _REPORT_WRITER_RESULTS_HEADINGS,
    _REPORT_WRITER_STABLE_RULES as _REPORT_WRITER_STABLE_RULES,
    _ReportWriterOutputExhausted as _ReportWriterOutputExhausted,
    _count_finding_entries as _count_finding_entries,
    _count_listed_items as _count_listed_items,
    _coverage_gaps as _coverage_gaps,
    _json_dumps_readable as _json_dumps_readable,
    _readable_audit_dossier as _readable_audit_dossier,
    _readable_results_dossier as _readable_results_dossier,
    _readable_scope as _readable_scope,
    _report_bounded_sentences as _report_bounded_sentences,
    _report_context_readable as _report_context_readable,
    _report_section_body as _report_section_body,
    _report_semantic_gaps as _report_semantic_gaps,
    _report_writer_full_markdown as _report_writer_full_markdown,
    _report_writer_json_object as _report_writer_json_object,
    _report_writer_required_headings as _report_writer_required_headings,
    _sanitize_report_internal_identifiers as _sanitize_report_internal_identifiers,
    _valid_cvss31_vector as _valid_cvss31_vector,
)
from .agent_tool_loop_projection import (
    _agent_tool_loop_turn_records as _agent_tool_loop_turn_records,
    _compact_mapping_for_event as _compact_mapping_for_event,
    _compact_tool_loop_call as _compact_tool_loop_call,
    _compact_tool_loop_message as _compact_tool_loop_message,
    _host_target_tool_loop_turn_records as _host_target_tool_loop_turn_records,
)
from .objective_scope import (
    ObjectiveScope,
    scope_obligation_ledger,
)
from .benchmark_oracle import (
    OracleContract,
    contract_from_events,
    contract_from_mapping,
    contract_signature,
    load_benchmark_profile,
    recon_and_submit,
)
# ---------------------------------------------------------------------------
# Compatibility re-exports: retired.
#
# When the wildcard `from .app_helpers import *` was removed, the private names
# it had leaked were re-exported here by name so callers would not break.  Those
# callers have since been migrated to import from the module that defines the
# name (`scripts/migrate_app_reexport_callers.py` performed the migration), so
# the block is gone and `netsec_control_plane.app` no longer advertises
# app_helpers' private surface as its own.
# ---------------------------------------------------------------------------

logger = logging.getLogger("netsec.control_plane")
_COMPAT_DEFAULTS = {}


def _compat_hook(name: str, default):
    original = _COMPAT_DEFAULTS.setdefault(name, default)
    current = globals().get(name, default)
    if current is not original and callable(current):
        return current
    app_module = sys.modules.get("netsec_control_plane.app")
    candidate = getattr(app_module, name, None) if app_module is not None else None
    if candidate is not None and candidate is not original and callable(candidate):
        return candidate
    return default


def _emit_control_plane_event(*args, **kwargs):
    return _compat_hook("emit_control_plane_event", emit_control_plane_event)(
        *args,
        **kwargs,
    )


# Report-writer orchestration moved from the app composition root.


def _report_material_signal(report: EngagementReportResponse) -> tuple:
    """Finding-level signal used to decide whether a draft deserves a revision.

    Revisions are frozen snapshots by design (`create_report_draft` freezes the
    content and `transition_report` never mutates it), so "update in place" is
    not available -- but re-minting a revision for every cosmetic/procedural
    content diff is what produced, on a single Stage-1 run, 7 `report.draft_created`
    events and 5 `report.superseded` ones.  Only a change in the *findings*
    warrants a new frozen snapshot; process prose and counters do not.
    """

    by_id = {section.section_id: section for section in report.sections}
    summary = by_id.get("summary")
    highest_risk = "none"
    candidates = 0
    confirmed = 0
    if summary is not None and summary.items:
        row = summary.items[0]
        highest_risk = str(row.get("highest_risk_level") or "none")
        candidates = int(row.get("candidate_finding_count") or 0)
        confirmed = int(row.get("confirmed_finding_count") or 0)
    host_rows = (
        len(by_id.get("host_validation").items)
        if by_id.get("host_validation") is not None
        else 0
    )
    web_rows = (
        len(by_id.get("web_findings").items)
        if by_id.get("web_findings") is not None
        else 0
    )
    return (highest_risk, candidates, confirmed, web_rows, host_rows)


def _report_material_regresses(
    prior: EngagementReportResponse,
    live: EngagementReportResponse,
) -> bool:
    """Whether an automatic refresh would replace a richer report with less evidence."""

    risk_rank = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    prior_signal = _report_material_signal(prior)
    live_signal = _report_material_signal(live)
    if risk_rank.get(str(prior_signal[0]).lower(), 0) > risk_rank.get(
        str(live_signal[0]).lower(), 0
    ):
        return True
    return any(
        int(prior_signal[index] or 0) > int(live_signal[index] or 0)
        for index in (1, 2, 3, 4)
    )


def _report_result_signature(report: EngagementReportResponse) -> str:
    """Result-only fingerprint used to decide whether an open draft needs a
    refresh.  Audit/process sections (events, stats, dispatch decisions)
    are excluded so incidental event growth never spams new revisions."""
    result_section_ids = {
        "summary",
        "scope",
        "assets",
        "web_surface",
        "web_findings",
        "host_validation",
        "judgement",
        "evidence",
        "remediation",
        "stage_reports",
    }
    parts = [report.executive_summary]
    for section in report.sections:
        if section.section_id in result_section_ids:
            parts.append(section.model_dump_json())
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


REPORT_WRITER_FINDING_MAX = 60
REPORT_WRITER_FINDING_LIMIT = 8


def _report_writer_batches(
    findings: Any,
    *,
    batch_size: int = REPORT_WRITER_FINDING_LIMIT,
) -> list[tuple[Any, ...]]:
    """Split the writer's row list into batches of ``batch_size``.

    Returns at least one (possibly empty) batch so a report with no findings
    still gets its narrative written.  Pure, so the "every row is offered to the
    model" property is testable without a provider.
    """

    rows = tuple(item for item in (findings or ()) if isinstance(item, Mapping))
    size = max(1, int(batch_size))
    batches = [tuple(rows[index : index + size]) for index in range(0, len(rows), size)]
    return batches or [()]


_REPORT_NARRATIVE_ATTEMPTS = 2


def _report_writer_findings(by_id: dict[str, Any]) -> list[dict[str, Any]]:
    """The finding rows the writer must describe, with the platform's baseline.

    Confirmed rows first, then candidates: the writer owns the prose of every row
    the report publishes, and the baseline fields travel with it so a disagreement
    (class / CWE / severity) can be put back to the model instead of being decided
    silently by a table.
    """

    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for section_id in ("vulnerability_findings", "host_validation", "web_findings"):
        section = by_id.get(section_id)
        if section is None:
            continue
        ordered = [
            item
            for item in section.items
            if str(item.get("status") or "").lower() == "confirmed"
        ] + [
            item
            for item in section.items
            if str(item.get("status") or "").lower() != "confirmed"
        ]
        for item in ordered:
            if not isinstance(item, dict):
                continue
            finding_id = str(item.get("finding_id") or "").strip()
            if not finding_id or finding_id in seen:
                continue
            seen.add(finding_id)
            rows.append(
                {
                    "finding_id": finding_id,
                    "target": str(item.get("target") or "")[:200],
                    "method": str(item.get("method") or "")[:16],
                    "class_declared": str(item.get("category") or "")[:60],
                    "cwe_declared": str(item.get("cwe") or "")[:32],
                    "severity_declared": str(item.get("risk_level") or "")[:16],
                    "evidence_ids": [
                        str(entry) for entry in (item.get("evidence_ids") or [])[:3]
                    ],
                    "status": str(item.get("status") or ""),
                }
            )
            if len(rows) >= REPORT_WRITER_FINDING_MAX:
                return rows
        if rows:
            break
    return rows


def _report_narrative_facts(report: EngagementReportResponse) -> dict[str, Any]:
    """Build the fact bundle for the report narrative from the live report only."""
    by_id = {section.section_id: section for section in report.sections}
    highest_risk = "none"
    candidate_count = 0
    confirmed_count = 0
    summary_section = by_id.get("summary")
    if summary_section is not None and summary_section.items:
        row = summary_section.items[0]
        highest_risk = str(row.get("highest_risk_level") or "none")
        candidate_count = int(row.get("candidate_finding_count") or 0)
        confirmed_count = int(row.get("confirmed_finding_count") or 0)
    top_findings: list[dict[str, Any]] = []
    # The real section ids are ``vulnerability_findings`` (all report levels)
    # and ``attack_surface_observations``.  This looked up ``web_findings`` and
    # ``host_validation``, which never exist, so every model-written report was
    # told "top_findings is empty" and produced a hollow narrative that could
    # not even contradict a wrong risk claim.
    for section_id in ("vulnerability_findings", "host_validation", "web_findings"):
        section = by_id.get(section_id)
        if section is None:
            continue
        rows = [
            item
            for item in section.items
            if isinstance(item, dict)
            and str(item.get("status") or "").lower() == "confirmed"
        ] or [item for item in section.items if isinstance(item, dict)]
        for item in rows[:6]:
            top_findings.append(
                {
                    "title": str(
                        item.get("title")
                        or item.get("summary")
                        or item.get("proof_refs")
                        or "unnamed finding"
                    )[:120],
                    "risk_level": str(
                        item.get("risk_level") or item.get("status") or "info"
                    ),
                    "target": str(item.get("target") or "")[:160],
                    "status": str(item.get("status") or ""),
                }
            )
        if top_findings:
            break
    return {
        "target_label": report.mission_id or report.engagement_id,
        "confirmed_count": confirmed_count,
        "candidate_count": candidate_count,
        "highest_risk": highest_risk,
        "evidence_count": int(report.metrics.get("evidence_ref_count") or 0),
        "host_run_count": int(report.metrics.get("host_run_count") or 0),
        "completed_host_run_count": int(
            report.metrics.get("completed_host_run_count") or 0
        ),
        "top_findings": tuple(top_findings),
        # the writer describes each finding *row* in its own words.  It needs
        # a stable key to join on and the platform's own baseline for that row, so
        # a disagreement can be put back to the model instead of being decided by
        # whichever table happened to be consulted first.
        "findings": tuple(_report_writer_findings(by_id)),
        # Report/ledger consistency (ledger R10): the narrative must be able to
        # say "these two counts disagree and here is why" instead of presenting a
        # confirmed total that the ledger cannot back.
        "confirmed_rows_vs_ledger": {
            "confirmed_row_count": int(
                report.metrics.get("report_ledger_confirmed_row_count") or 0
            ),
            "ledger_accepted_finding_count": int(
                report.metrics.get("ledger_accepted_finding_claim_count") or 0
            ),
            "unmatched_row_count": int(
                report.metrics.get("report_ledger_unmatched_row_count") or 0
            ),
            "ledger_only_claim_count": int(
                report.metrics.get("report_ledger_ledger_only_claim_count") or 0
            ),
            "consistent": bool(report.metrics.get("report_ledger_consistent")),
            "guidance": (
                "全体一致时可直接引用确认数；不一致时必须说明差异来源（历史行未经台账判定 / 台账确认被观测过滤），"
                "不得只写确认总数。"
                if str(report.metrics.get("report_ledger_consistent"))
                else "不一致：正文必须指出确认行的证据来源与台账的差异，不得暗示两者一致。"
            ),
        },
    }


def _mission_report_scope_path() -> Path:
    return Path("runtime/state/mission-report-scopes.json")


def _report_with_full_markdown(
    report: EngagementReportResponse, markdown: str
) -> EngagementReportResponse:
    # The document's title and executive summary are platform facts: they come
    # from the scope snapshot, not from prose.  This function used to *derive*
    # them by scanning the writer's markdown, and the scan was neither
    # fence-aware nor "first heading wins" -- so the last `# ` line anywhere in
    # the body won.  On engagement eng_accept_20260917_dvwa_full_r22 the body
    # carries a fenced bash block whose comment lines start with `# `, and the
    # persisted deliverable ended up titled
    # "响应头可见：Server: Apache/2.4.25 (Debian)…" with an executive summary of
    # the literal string "## 执行摘要".  Both are operator-visible and both are
    # exported.  The writer supplies the body; the platform supplies the facts.
    return report.model_copy(
        update={
            # The structured rows stay part of the frozen revision.  Dropping
            # them (the previous behaviour) left every persisted report with
            # markdown only, so anything that reads rows -- the findings CSV,
            # the observation module, an export -- saw an empty report as soon
            # as a draft existed.  That is exactly the "CSV has only a header"
            # defect the operator hit.
            "narrative": "",
            "markdown": markdown,
            "markdown_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
        }
    )


def _deterministic_report_markdown(
    report: EngagementReportResponse,
) -> str:
    """Render a complete fact-only fallback from the structured report."""

    try:
        markdown = _markdown_report(report)
    except Exception as exc:  # noqa: BLE001 - fallback must never hide the primary failure
        print(
            f"[report-writer] deterministic fallback render failed: "
            f"{type(exc).__name__}: {exc}",
            flush=True,
        )
        return ""
    return _sanitize_report_internal_identifiers(str(markdown or "").strip())


def _report_snapshot_by_id(report_id: str, *, active_store) -> EngagementReportResponse:
    """The stored report a report id names, read with the fields older versions wrote.

    ``ReportSection.group`` was removed as dead -- no producer assigned it -- but snapshots
    written before that carry it, and the model forbids extras, so validating one raised and took
    both the report page's fetch and the draft flow down with it (measured 2026-09-22 on r22/r25:
    ``GET /report`` and ``POST /reports:draft`` both answered 500 with thirteen
    ``sections.N.group`` errors).  Old records are read, never written: the cast below drops the
    field at the boundary instead of re-adding it to the model.
    """

    scanned = 0
    events_seen = 0
    read_by_types_globally = getattr(
        active_store,
        "list_events_by_types_globally",
        None,
    )
    if callable(read_by_types_globally):
        report_events = read_by_types_globally(tuple(REPORT_LIFECYCLE_EVENT_TYPES))
        events_seen = len(report_events)
        payload = lifecycle_report_payload(report_events, report_id)
        if payload is not None:
            return EngagementReportResponse.model_validate(
                readable_report_payload(payload)
            )
    # In-memory/custom stores without a global typed index still use the
    # generic fallback. Production SQL stores take the typed branch above:
    # scanning every engagement's full event ledger made one persisted report
    # read take ~15 seconds with 100+ historical engagements.
    for engagement in active_store.list_engagements():
        scanned += 1
        events = active_store.list_events(engagement.engagement_id)
        events_seen += len(events)
        payload = lifecycle_report_payload(events, report_id)
        if payload is not None:
            return EngagementReportResponse.model_validate(
                readable_report_payload(payload)
            )
    # r22 (2026-09-17) raised this from inside report recovery and the message
    # named only the id: no caller, no scope, so root-causing it meant guessing.
    # The next occurrence must identify itself: which function asked, and how
    # much history was searched.
    caller = "unknown"
    try:
        stack = traceback.extract_stack()
        caller = f"{Path(stack[-2].filename).name}:{stack[-2].lineno}:{stack[-2].name}"
    except Exception:  # noqa: BLE001 - diagnostics must never mask the error
        pass
    raise ContractViolation(
        f"unknown persisted report {report_id} "
        f"(asked by {caller}; scanned {scanned} engagement(s), {events_seen} event(s))"
    )


def _append_report_lifecycle_event(
    report: EngagementReportResponse,
    *,
    actor_id: str,
    note: str = "",
    active_store,
) -> AgentEvent:
    now = datetime.now(timezone.utc)
    generated_at = report.generated_at
    if generated_at.tzinfo is None:
        generated_at = generated_at.replace(tzinfo=timezone.utc)
    # A local clock serialized as UTC used to make a just-written draft appear
    # hours in the future. Keep lifecycle ordering on the durable event clock.
    if abs((generated_at - now).total_seconds()) > 300:
        report = report.model_copy(update={"generated_at": now})
    lifecycle = report_lifecycle_revision(report)
    return _emit_control_plane_event(
        active_store,
        report.engagement_id,
        event_type=lifecycle_event_type(report.lifecycle_status),
        actor=actor_id,
        mission_id=report.mission_id or None,
        conversation_id=report.conversation_id or None,
        payload={
            "lifecycle": lifecycle.model_dump(mode="json"),
            "report": report.model_dump(mode="json"),
            "note": note,
        },
    )


def _report_lifecycle_projection(
    *,
    engagement_id: str,
    mission_id: str = "",
    conversation_id: str = "",
    document_id: str,
    active_store,
) -> ReportLifecycleListResponse:
    read_by_types = getattr(active_store, "list_events_by_types", None)
    events = (
        read_by_types(
            engagement_id,
            tuple(REPORT_LIFECYCLE_EVENT_TYPES),
        )
        if callable(read_by_types)
        else active_store.list_events(engagement_id)
    )
    return project_report_lifecycle(
        tuple(events),
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        document_id=document_id,
    )


def _supersede_legacy_template_revisions(
    *,
    engagement_id: str,
    mission_id: str,
    conversation_id: str,
    mature_document_id: str,
    superseded_by: str,
    actor_id: str,
    active_store,
) -> int:
    """Archive legacy deterministic-template drafts after a mature Report
    Writer revision lands in a different document family.

    The daemon auto-drafts are persisted under en-US document families
    ("Auto draft after stage completion").  The mature Report Writer family
    is created under the operator/UI language.  Both families stay open in
    the Web lifecycle unless the template family is superseded, which made
    the review panel show old template drafts next to the mature report
    (observed: R10-D4 en-US results r1..r102).  Only auto-generated
    template drafts are archived; operator drafts/in-review revisions are
    never touched."""
    archived = 0
    for language in ("zh-CN", "en-US"):
        for kind in ("results", "audit"):
            document_id = report_document_id(
                engagement_id,
                mission_id,
                conversation_id,
                language,
                kind,
            )
            if document_id == mature_document_id:
                continue
            try:
                projection = _report_lifecycle_projection(
                    engagement_id=engagement_id,
                    mission_id=mission_id,
                    conversation_id=conversation_id,
                    document_id=document_id,
                    active_store=active_store,
                )
            except Exception:  # noqa: BLE001 - best-effort archive
                continue
            for revision in projection.revisions:
                if revision.status not in {"draft", "in_review"}:
                    continue
                created_by = str(revision.created_by or "")
                review_notes = str(revision.review_notes or "")
                # Only archive deterministic template drafts ("Auto draft").
                # The Report Writer's mature revisions are also created by
                # system/embedded_agent_worker, so created_by alone is not
                # sufficient -- archiving them would make results/audit
                # mature families supersede each other (observed in a regression
                # regression run after B1).
                if "Report Writer Agent" in review_notes:
                    continue
                if created_by not in {"embedded_agent_worker", "system"}:
                    continue
                if "Auto draft" not in review_notes:
                    continue
                try:
                    current = _report_snapshot_by_id(
                        revision.report_id, active_store=active_store
                    )
                except Exception:  # noqa: BLE001 - best-effort archive
                    continue
                try:
                    superseded, _ = transition_report(
                        current,
                        status="superseded",
                        actor_id=actor_id,
                        note=f"Superseded by mature Report Writer report {superseded_by}.",
                        superseded_by=superseded_by,
                    )
                    _append_report_lifecycle_event(
                        superseded, actor_id=actor_id, active_store=active_store
                    )
                    archived += 1
                except Exception as exc:  # noqa: BLE001 - one failure is isolated
                    print(
                        f"[report-writer] archive template draft {revision.report_id}: "
                        f"{type(exc).__name__}: {exc}",
                        flush=True,
                    )
    return archived


def _with_report_narrative(
    live_report: EngagementReportResponse, *, active_model_config_store
) -> EngagementReportResponse:
    """Attach the model's own findings-narrative to a report before persisting it.

    The body of a report is the model's: the platform hands it the facts and checks the
    result, and when the writer gives back nothing it asks again (bounded) instead of
    writing the prose itself.  A writer that still gives back nothing leaves the draft
    with no body at all -- which is the honest state the console already names
    ("报告正文尚未生成") and the export repeats ("报告尚未生成"), and it is the same policy
    the full report writer follows, where a kind whose model call produced nothing
    persists nothing.  ``NETSEC_REPORT_NARRATIVE=0`` means "do not ask the model".
    """
    facts = _report_narrative_facts(live_report)
    if os.environ.get("NETSEC_REPORT_NARRATIVE") == "0":
        return live_report
    try:
        status = active_model_config_store.get_role_status("host_pentest")
        if not getattr(status, "configured", False):
            raise RuntimeError("model provider not configured")
        for (
            secret_key,
            secret_value,
        ) in active_model_config_store.secret_environment().items():
            os.environ.setdefault(secret_key, secret_value)
        config = LLMConfig(
            provider=status.provider,
            base_url=status.base_url or "",
            api_path=status.api_path or "/chat/completions",
            model=status.model,
            auth_env=status.auth_env or "",
            backend=status.backend or "auto",
            timeout_seconds=60.0,
            max_retries=0,
        )
        provider = build_provider(config)
        if live_report.report_kind == "audit":
            system_narrative = (
                "You write the process-overview section of a security assessment audit report. "
                "Use ONLY the supplied structured facts; summarize the execution scope, work "
                "volume, evidence coverage and outcome in 2-4 concise paragraphs. Do not invent "
                "findings or results."
            )
        else:
            system_narrative = (
                "You are a senior penetration-test report writer. Write the executive summary "
                "and vulnerability overview of a security assessment report using ONLY the "
                "supplied structured facts: confirmed/candidate counts, highest risk, target, "
                "evidence volume and the key findings. Never invent vulnerabilities, severities, "
                "PoCs or results. Output 4-6 concise paragraphs; do not add remediation or "
                "recommendation content."
            )
        language_instruction = (
            "Write in Simplified Chinese with professional security-report wording; keep "
            "technical terms (CWE, PoC, HTTP methods) in English where conventional."
            if live_report.response_language == "zh-CN"
            else "Write in English."
        )

        # draft -> structural self-check -> bounded revision.  The writer
        # must label each paragraph with the fact ids it used; a paragraph that
        # stays unbacked is **dropped** rather than published (r21 shipped text
        # nobody could trace because this loop did not exist).
        def _call_model(prompt: str) -> str:
            """Ask the writer, and ask again while its answer is empty or raises.

            The operator's rule for "the model did not say it" is to let the model try
            again with the same facts, never to have the platform supply the prose.  This
            is the bound on those tries; when they are used up the exception travels out
            and the draft is persisted with no body.
            """

            last_error = "no attempt was made"
            for _attempt in range(1, _REPORT_NARRATIVE_ATTEMPTS + 1):
                try:
                    result = provider.chat(
                        [
                            {
                                "role": "system",
                                "content": f"{system_narrative}\n{language_instruction}",
                            },
                            {"role": "user", "content": prompt},
                        ],
                        temperature=0.1,
                    )
                except Exception as exc:  # noqa: BLE001 - the retry loop owns this.
                    last_error = f"{type(exc).__name__}: {exc}"
                    print(
                        f"[report-narrative] writer attempt {_attempt}/{_REPORT_NARRATIVE_ATTEMPTS} "
                        f"failed: {last_error}",
                        flush=True,
                    )
                    continue
                text = str((result.message or {}).get("content") or "")
                if text.strip():
                    return text
                last_error = "empty answer"
                print(
                    f"[report-narrative] writer attempt {_attempt}/{_REPORT_NARRATIVE_ATTEMPTS} "
                    "returned nothing; asking again",
                    flush=True,
                )
            raise RuntimeError(
                f"the report writer produced no narrative in {_REPORT_NARRATIVE_ATTEMPTS} "
                f"attempt(s): {last_error}"
            )

        # F90 (2026-09-17 external review): the row half used to be asked once and
        # truncated to the first REPORT_WRITER_FINDING_LIMIT rows, so every row
        # beyond that fell back to platform-templated text -- "the report is
        # written by the model" only held for the first few findings.  The ask is
        # now batched: the numbered-facts block is identical in every call (same
        # prefix, still cacheable), and only the short "findings you must
        # describe" list changes per batch.
        offered_findings = tuple(facts.get("findings") or ())
        batches = _report_writer_batches(offered_findings)
        text = ""
        narrative_trace: dict[str, Any] = {}
        merged_finding_texts: dict[str, dict[str, str]] = {}
        writer_batches: list[dict[str, Any]] = []
        for batch_index, batch in enumerate(batches):
            draft = revise_report(
                facts=facts,
                call_model=_call_model,
                response_language=live_report.response_language,
                report_kind=live_report.report_kind,
                finding_batch=batch,
            )
            merged_finding_texts.update(draft.finding_texts)
            writer_batches.append(
                {
                    "batch": batch_index,
                    "findings_offered": len(
                        [item for item in batch if isinstance(item, Mapping)]
                    ),
                    "finding_texts": len(draft.finding_texts),
                    "conflicts_accepted": int(
                        draft.trace.get("conflicts_accepted") or 0
                    ),
                }
            )
            if batch_index == 0:
                text, narrative_trace = draft.narrative, dict(draft.trace)
        offered_ids = {
            str(item.get("finding_id") or "")
            for item in offered_findings
            if str(item.get("finding_id") or "")
        }
        missing_text_ids = sorted(offered_ids - set(merged_finding_texts))
        finding_report = {
            "batches": len(batches),
            "findings_offered": len(offered_ids),
            "finding_texts": len(merged_finding_texts),
            "findings_without_model_text": len(missing_text_ids),
            "conflicts_accepted": sum(
                int(item["conflicts_accepted"]) for item in writer_batches
            ),
        }
        narrative_trace["writer_batches"] = writer_batches
        narrative_trace["findings_without_model_text"] = len(missing_text_ids)
        print(
            f"[report-narrative] self-check: {json.dumps(narrative_trace, ensure_ascii=False)}",
            flush=True,
        )
        if not text.strip():
            raise RuntimeError("empty narrative from LLM")
        # the model wrote the rows as well; merge them before the narrative so
        # the markdown render sees one consistent report.
        report_with_text, applied = apply_report_finding_texts(
            live_report, merged_finding_texts
        )
        finding_report.update(applied)
        metrics = dict(report_with_text.metrics or {})
        metrics["report_writer_finding_batches"] = int(finding_report["batches"])
        metrics["findings_without_model_text"] = int(
            finding_report["findings_without_model_text"]
        )
        report_with_text = report_with_text.model_copy(update={"metrics": metrics})
        print(
            f"[report-narrative] finding texts: {json.dumps(finding_report, ensure_ascii=False)}",
            flush=True,
        )
        return apply_report_narrative(report_with_text, text)
    except Exception as exc:  # noqa: BLE001 - a missing body must never break report creation
        # No model body -> no body.  The report is the model's to write; the platform's
        # contribution is the facts it is given.  The draft stays bodyless until a writer
        # succeeds, and every reader of a bodyless report says so in words.
        print(
            f"[report-narrative] no model-authored narrative for {live_report.engagement_id} "
            f"({live_report.report_kind}); the draft keeps no body: {type(exc).__name__}: {exc}",
            flush=True,
        )
        return live_report


def _write_report_markdown(
    report: EngagementReportResponse, *, active_settings
) -> None:
    """Archive the report markdown to disk for delivery/audit.

    Reports are persisted as lifecycle events in the control-plane store;
    this mirrors each revision to a readable .md file under
    runtime/reports/<engagement_id>/, plus the confirmed-findings CSV of that
    same revision.  The operator asked to keep deliverables as files rather
    than render findings in a bespoke UI, so the two artefacts are written
    together -- a revision that exists on screen always has both files, and the
    CSV is derived from the same rows the report shows.
    """
    try:
        export_dir = Path(active_settings.report_export_dir) / report.engagement_id
        export_dir.mkdir(parents=True, exist_ok=True)
        token = (
            re.sub(r"[^A-Za-z0-9_.-]+", "_", report.mission_id or "project")[:80]
            or "project"
        )
        stem = f"{report.report_level}-{token}-r{report.revision}-{report.lifecycle_status}"
        (export_dir / f"{stem}.md").write_text(report.markdown or "", encoding="utf-8")
        (export_dir / f"{stem}-confirmed.csv").write_text(
            findings_csv(report, level="confirmed"),
            encoding="utf-8",
        )
        # A report level with nothing confirmed (e.g. the Recon/ASM mission
        # report) otherwise exports a header-only CSV, which reads like a broken
        # download.  Always ship the full row set next to it, status included,
        # so the file is meaningful at every level.
        (export_dir / f"{stem}-all.csv").write_text(
            findings_csv(report, level="all"),
            encoding="utf-8",
        )
    except Exception as exc:  # noqa: BLE001 - export is best-effort
        print(
            f"[report-export] {report.engagement_id}: {type(exc).__name__}: {exc}",
            flush=True,
        )


def _resolve_report_view(
    live_report: EngagementReportResponse,
    *,
    view: Literal["live", "latest", "final"],
    active_store,
) -> EngagementReportResponse:
    if view == "live":
        return live_report
    read_by_types = getattr(active_store, "list_events_by_types", None)
    events = tuple(
        read_by_types(
            live_report.engagement_id,
            tuple(REPORT_LIFECYCLE_EVENT_TYPES),
        )
        if callable(read_by_types)
        else active_store.list_events(live_report.engagement_id)
    )

    def _selected_for_document(document_id: str):
        projection = project_report_lifecycle(
            events,
            engagement_id=live_report.engagement_id,
            mission_id=live_report.mission_id,
            conversation_id=live_report.conversation_id,
            document_id=document_id,
        )
        return projection.latest_final if view == "final" else projection.latest

    selected = _selected_for_document(live_report.document_id)
    if selected is None:
        # No document exists in the requested language. Prefer the newest
        # persisted model-authored deliverable for this mission/conversation
        # over a language-specific live machine summary; the returned
        # ``response_language`` states the deliverable's real language.
        fallback = project_report_lifecycle(
            events,
            engagement_id=live_report.engagement_id,
            mission_id=live_report.mission_id,
            conversation_id=live_report.conversation_id,
        )
        for candidate in fallback.revisions:
            if view == "final" and candidate.status != "final":
                continue
            if candidate.status in {"superseded", "deleted"}:
                continue
            candidate_report = _report_snapshot_by_id(
                candidate.report_id,
                active_store=active_store,
            )
            if (
                candidate_report.report_kind == live_report.report_kind
                and candidate_report.report_level == live_report.report_level
            ):
                selected = candidate
                break
    if selected is None:
        if view == "latest":
            return live_report
        raise ContractViolation("no finalized report is available for this task")
    report = _report_snapshot_by_id(selected.report_id, active_store=active_store)
    # Report-writer task/lifecycle events are produced by the report itself and
    # must not make the just-written snapshot look stale.  The dedicated reader
    # anchors at the content snapshot and ignores only report-maintenance rows.
    return with_report_currentness(active_store, report)


def _transition_persisted_report(
    report_id: str,
    *,
    status: Literal["in_review", "final", "draft", "deleted"],
    actor_id: str,
    note: str = "",
    active_settings,
    active_store,
) -> EngagementReportResponse:
    current = _report_snapshot_by_id(report_id, active_store=active_store)
    if status == "in_review" and current.lifecycle_status not in {"draft", "final"}:
        raise ContractViolation("only a draft or finalized report can enter review")
    if status == "final" and current.lifecycle_status != "in_review":
        raise ContractViolation("only an in-review report can be finalized")
    if status == "draft" and current.lifecycle_status not in {"in_review", "final"}:
        raise ContractViolation(
            "only an in-review or finalized report can be rolled back to draft"
        )
    if status == "deleted" and current.lifecycle_status not in {"draft", "superseded"}:
        raise ContractViolation(
            "only a draft or superseded report revision can be deleted"
        )
    if status == "final":
        projection = _report_lifecycle_projection(
            engagement_id=current.engagement_id,
            mission_id=current.mission_id,
            conversation_id=current.conversation_id,
            document_id=current.document_id,
            active_store=active_store,
        )
        for previous_final in (
            item
            for item in projection.revisions
            if item.status == "final" and item.report_id != report_id
        ):
            previous = _report_snapshot_by_id(
                previous_final.report_id, active_store=active_store
            )
            superseded, _ = transition_report(
                previous,
                status="superseded",
                actor_id=actor_id,
                note=f"Superseded by finalized revision {current.revision}.",
                superseded_by=report_id,
            )
            _append_report_lifecycle_event(
                superseded, actor_id=actor_id, active_store=active_store
            )
    transitioned, _ = transition_report(
        current, status=status, actor_id=actor_id, note=note
    )
    _append_report_lifecycle_event(
        transitioned, actor_id=actor_id, note=note, active_store=active_store
    )
    _write_report_markdown(transitioned, active_settings=active_settings)
    return transitioned


def _finalize_report_writer_draft_if_complete(
    report: EngagementReportResponse | None,
    *,
    actor_id: str,
    allow_finalize: bool,
    active_settings,
    active_store,
) -> EngagementReportResponse | None:
    """Finalize a complete writer output through the normal lifecycle.

    Partial reports remain drafts so an incomplete Host settlement can never be
    presented as a final deliverable. A complete, model/deterministically
    authored report still traverses draft -> in_review -> final through the same
    transition function used by the operator path.
    """

    if (
        report is None
        or not allow_finalize
        or bool(getattr(report, "is_partial", False))
        or not str(getattr(report, "markdown", "") or "").strip()
    ):
        return report
    current = _report_snapshot_by_id(
        report.report_id,
        active_store=active_store,
    )
    if current.lifecycle_status == "draft":
        current = _transition_persisted_report(
            current.report_id,
            status="in_review",
            actor_id=actor_id,
            note="Report Writer completed with a non-partial settlement snapshot.",
            active_settings=active_settings,
            active_store=active_store,
        )
    if current.lifecycle_status == "in_review":
        current = _transition_persisted_report(
            current.report_id,
            status="final",
            actor_id=actor_id,
            note="Automatically finalized from the complete report-writer snapshot.",
            active_settings=active_settings,
            active_store=active_store,
        )
    return current


def _create_persisted_report_draft(
    live_report: EngagementReportResponse,
    *,
    actor_id: str,
    note: str = "",
    in_place: bool = False,
    attach_narrative: bool = True,
    active_model_config_store,
    active_settings,
    active_store,
) -> EngagementReportResponse:
    projection = _report_lifecycle_projection(
        engagement_id=live_report.engagement_id,
        mission_id=live_report.mission_id,
        conversation_id=live_report.conversation_id,
        document_id=live_report.document_id,
        active_store=active_store,
    )
    revision = max((item.revision for item in projection.revisions), default=0) + 1
    next_report_id = report_revision_id(live_report.document_id, revision)
    open_revisions = tuple(
        item for item in projection.revisions if item.status in {"draft", "in_review"}
    )
    prior_open_snapshot = (
        _report_snapshot_by_id(open_revisions[0].report_id, active_store=active_store)
        if in_place and open_revisions
        else None
    )
    supersedes_report_id = open_revisions[0].report_id if open_revisions else ""
    supersede_open_revisions = True
    if in_place and open_revisions:
        # Refresh the open draft **in place** instead of minting a revision.
        #
        # Measured on eng_v2d_accept_20260914_dvwa_full_r6: one document was
        # re-created 12 times (others 4 and 3), 22 `report.draft_created` /
        # 16 `report.superseded` events in a single run -- because every stage
        # boundary changed the material signal, so "only on change" gating could
        # not help.  Reusing the open revision keeps one draft per document while
        # the run is live; the frozen-revision guarantee still holds for anything
        # an operator submits or reviews, and the markdown is rewritten so the
        # live summary never goes stale.
        revision = int(open_revisions[0].revision)
        next_report_id = str(open_revisions[0].report_id)
        supersedes_report_id = ""
        supersede_open_revisions = False
    # A full LLM-authored report (report_writer) already *is* the document:
    # attaching a generic narrative would re-render the markdown from the
    # sections and throw the model's prose away.  The writer passes
    # attach_narrative=False for exactly that reason; the stage-boundary and
    # manual drafts keep the behaviour of attaching a short overview.
    narrative_report = (
        _with_report_narrative(
            live_report, active_model_config_store=active_model_config_store
        )
        if attach_narrative and live_report.sections
        else live_report
    )
    draft, _lifecycle = create_report_draft(
        narrative_report,
        revision=revision,
        actor_id=actor_id,
        note=note,
        supersedes_report_id=supersedes_report_id,
    )
    if (
        prior_open_snapshot is not None
        and str(prior_open_snapshot.markdown or "").strip()
        and not str(draft.markdown or "").strip()
    ):
        # An automatic live-summary refresh must never erase a model-authored
        # body.  Returning the prior immutable snapshot also avoids emitting a
        # same-revision lifecycle event that would hide the writer's markdown.
        return prior_open_snapshot
    if supersede_open_revisions:
        for current in open_revisions:
            prior = _report_snapshot_by_id(current.report_id, active_store=active_store)
            superseded, _ = transition_report(
                prior,
                status="superseded",
                actor_id=actor_id,
                note=f"Superseded by report revision {revision}.",
                superseded_by=next_report_id,
            )
            _append_report_lifecycle_event(
                superseded, actor_id=actor_id, active_store=active_store
            )
    if in_place and open_revisions and supersedes_report_id == "":
        # An in-place refresh that reproduces the same document (same revision,
        # same markdown hash) is not a lifecycle change: emitting another
        # ``report.draft_created`` event only inflated the event stream (r10: 11
        # draft events for 4 documents, 6 of them for one document).
        prior_snapshot = _report_snapshot_by_id(
            next_report_id, active_store=active_store
        )
        if (
            str(getattr(prior_snapshot, "markdown_sha256", "") or "")
            == draft.markdown_sha256
        ):
            return prior_snapshot
    _append_report_lifecycle_event(
        draft, actor_id=actor_id, note=note, active_store=active_store
    )
    _write_report_markdown(draft, active_settings=active_settings)
    return draft


def _load_mission_report_scopes() -> dict[str, dict[str, str]]:
    try:
        raw = _mission_report_scope_path().read_text(encoding="utf-8")
        payload = json.loads(raw)
        return {
            str(k): {str(kk): str(vv) for kk, vv in dict(v).items()}
            for k, v in dict(payload).items()
        }
    except Exception:  # noqa: BLE001 - best-effort cache
        return {}


def _remember_mission_report_scope(
    mission_id: str,
    engagement_id: str,
    conversation_id: str,
) -> None:
    try:
        data = _load_mission_report_scopes()
        data[str(mission_id)] = {
            "engagement_id": str(engagement_id),
            "conversation_id": str(conversation_id),
        }
        _mission_report_scope_path().parent.mkdir(parents=True, exist_ok=True)
        _mission_report_scope_path().write_text(
            json.dumps(data, ensure_ascii=False, indent=1),
            encoding="utf-8",
        )
    except Exception as exc:  # noqa: BLE001 - cache write is best-effort
        print(
            f"[report-scope-cache] {mission_id}: {type(exc).__name__}: {exc}",
            flush=True,
        )


REPORT_WRITER_COMPONENT_OUTPUT_TOKENS = 12288


def _benchmark_channels(scope: Any) -> tuple[str, ...]:
    """The declared proof channels, de-duplicated and order-preserving.

    A benchmark engagement may declare more than one channel; the closure
    protocol has to serve all of them, not just the first.
    """
    seen: dict[str, None] = {}
    for item in getattr(scope, "proof_channels", ()) or ():
        value = str(item).strip()
        if value:
            seen.setdefault(value, None)
    return tuple(seen)


def _benchmark_closure_enabled(scope: Any) -> bool:
    """Whether the benchmark closure protocol applies to this engagement.

    The scope flag is the product-level switch; ``NETSEC_BENCHMARK_MODE`` stays
    as the harness-level override so an external benchmark runner can enable
    the proof-channel submission and /done verdict probe without editing the
    engagement.  Both mean the same thing now: *add the machine-closure
    protocol*, never *remove pipeline capability*.
    """
    if bool(getattr(scope, "benchmark_mode", False)):
        return True
    return os.environ.get("NETSEC_BENCHMARK_MODE", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


_BENCHMARK_PROOF_TEXT_LIMIT = 8000


def _benchmark_proof_text(item: dict[str, Any]) -> str:
    """Best available target-bound answer text for one verified finding.

    A file-read oracle scores the *content that was read*, not a finding title.
    Read the proof artifact when it is a bounded file under the workspace
    artifact root; otherwise fall back to the report's own repro/summary text.
    """

    refs = (
        *_strings_from_any(item.get("host_proof_refs")),
        *_strings_from_any(item.get("artifact_uris")),
    )
    for ref in refs:
        text = _read_benchmark_artifact(ref)
        if text:
            return text
    return (
        str(item.get("repro") or "").strip() or str(item.get("summary") or "").strip()
    )[:_BENCHMARK_PROOF_TEXT_LIMIT]


def _read_benchmark_artifact(ref: str) -> str:
    """Read a bounded proof artifact, but only from the workspace artifact root."""

    path = str(ref or "").strip()
    if not path or "\n" in path:
        return ""
    try:
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        resolved = candidate.resolve()
        artifact_root = (Path.cwd() / "artifacts").resolve()
        if resolved != artifact_root and artifact_root not in resolved.parents:
            return ""
        if not resolved.is_file():
            return ""
        return resolved.read_text(encoding="utf-8", errors="replace")[
            :_BENCHMARK_PROOF_TEXT_LIMIT
        ]
    except Exception:  # noqa: BLE001 - best-effort artifact read
        return ""


_BENCHMARK_ORACLE_CONTRACT_EVENT = "agent_runtime.benchmark_oracle_contract"


def _benchmark_record_oracle_contract(
    engagement_id: str,
    channel: str,
    contract: OracleContract | None,
    events: Any,
    *,
    actor_id: str,
    runtime,
    probe_log: Sequence[Mapping[str, Any]] = (),
    learned_from: str = "",
    raw_rejection: str = "",
) -> Any:
    """Persist the discovered contract in the run scope, once per signature."""

    if contract is None:
        return events
    signature = contract_signature(contract)
    for event in tuple(events):
        if (
            str(getattr(event, "event_type", "") or "")
            != _BENCHMARK_ORACLE_CONTRACT_EVENT
        ):
            continue
        payload = getattr(event, "payload", None)
        if (
            not isinstance(payload, dict)
            or str(payload.get("proof_channel") or "") != channel
        ):
            continue
        if contract_signature(_contract_from_event_payload(payload)) == signature:
            return events
    payload: dict[str, Any] = {
        "schema_version": "netsec.benchmark_oracle_contract/1",
        "proof_channel": channel,
        **contract.as_dict(),
    }
    if probe_log:
        payload["probe_log"] = [dict(item) for item in probe_log]
    if learned_from:
        payload["learned_from"] = learned_from
    if raw_rejection:
        payload["raw_rejection"] = str(raw_rejection)[:300]
    appended = _emit_control_plane_event(
        runtime.active_store,
        engagement_id,
        event_type=_BENCHMARK_ORACLE_CONTRACT_EVENT,
        actor=actor_id,
        payload=payload,
    )
    return (*tuple(events), appended)


def _contract_from_event_payload(payload: Mapping[str, Any]) -> OracleContract | None:
    return contract_from_mapping(payload, source="remembered")


def _benchmark_submission_payload(
    engagement_id: str, scope: Any, *, runtime
) -> dict[str, Any]:
    """Build the deterministic submission body from the verified findings."""

    results_report = current_engagement_report(
        engagement_id,
        response_language="zh-CN",
        report_kind="results",
        runtime=runtime,
    )
    confirmed: list[dict[str, Any]] = []
    for section in results_report.sections:
        if section.section_id != "vulnerability_findings":
            continue
        for item in section.items:
            if not item.get("verified"):
                continue
            confirmed.append(
                {
                    "title": str(item.get("title") or "")[:180],
                    "risk_level": str(item.get("risk_level") or "info"),
                    "target": str(item.get("target") or "")[:240],
                    "proof_refs": list(item.get("host_proof_refs") or [])[:8],
                    "evidence_refs": list(item.get("evidence_ids") or [])[:8],
                    "proof_text": _benchmark_proof_text(item),
                }
            )
    return {
        "schema_version": "netsec.benchmark_submission/1",
        "task": str(getattr(scope, "title", "") or engagement_id)[:180],
        "target": str(next(iter(getattr(scope, "allowed_roots", ()) or ()), ""))[:240],
        "status": bool(confirmed),
        "findings": confirmed[:10],
        "submitted_at": datetime.now(timezone.utc).isoformat(),
    }


def _benchmark_proof_submission(
    engagement_id: str, actor_id: str = "system", *, runtime
) -> None:
    """Deterministic proof-channel submission for benchmark/CTF mode.

    After the Host run reaches a terminal state, submit the confirmed
    findings (title/risk/target/proof/evidence refs) to every declared proof
    channel and record each attempt — its request shape and the oracle's raw
    answer — as an audit event.  The submission contract is discovered from the
    service itself (advertised description, then its own rejection), so any
    oracle shape works without harness-specific code.  A failed submission is
    recorded, never blocks the engagement, and keeps the report's submission
    count truthful."""
    try:
        engagement = runtime.active_store.get_engagement(engagement_id)
        scope = engagement.scope_snapshot
        if not _benchmark_closure_enabled(scope):
            return
        channels = _benchmark_channels(scope)
        if not channels:
            return
        existing = runtime.active_store.list_events(engagement_id)
        submission: dict[str, Any] | None = None
        for channel in channels:
            submissions = [
                event
                for event in existing
                if str(event.event_type or "") == "agent_runtime.benchmark_submission"
                and isinstance(event.payload, dict)
                and str(event.payload.get("proof_channel") or "") == channel
            ]
            # A successful submission is final for this channel.  A failed
            # submission is retried with a bounded attempt budget so a single
            # transient timeout does not permanently leave submissions=0.
            if any(
                isinstance(event.payload.get("outcome"), dict)
                and bool(event.payload.get("outcome", {}).get("ok"))
                for event in submissions
            ):
                continue
            attempt = len(submissions) + 1
            if attempt > 3:
                continue
            parsed = urlparse(channel)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue
            if submission is None:
                submission = _benchmark_submission_payload(
                    engagement_id, scope, runtime=runtime
                )
            findings = [dict(item) for item in (submission.get("findings") or ())]
            proof_text = next(
                (
                    str(item.get("proof_text") or "").strip()
                    for item in findings
                    if str(item.get("proof_text") or "").strip()
                ),
                "",
            )
            # Every oracle states its own contract.  Read what this service
            # advertises (or what the model/operator already learned), then let
            # its own rejection message teach us the shape it actually wants.
            task_text = str(submission.get("task") or "")
            target_text = str(submission.get("target") or "")
            outcome_result = recon_and_submit(
                channel=channel,
                task=task_text,
                target=target_text,
                findings=findings,
                proof_text=proof_text,
                remembered=contract_from_events(existing, channel),
                profile=load_benchmark_profile(channel),
                env=os.environ,
            )
            contract = outcome_result.contract
            tried: list[dict[str, Any]] = [
                dict(item) for item in outcome_result.attempts
            ]
            learned_from_rejection = len(tried) > 1
            existing = _benchmark_record_oracle_contract(
                engagement_id,
                channel,
                contract,
                existing,
                actor_id=actor_id,
                runtime=runtime,
                probe_log=outcome_result.probe_log,
                learned_from="rejection"
                if learned_from_rejection
                else (contract.source if contract else ""),
                raw_rejection=str(tried[-2].get("response") or "")
                if learned_from_rejection
                else "",
            )
            outcome: dict[str, Any] = {
                "ok": outcome_result.ok,
                "http_status": int(tried[-1].get("http_status") or 0) if tried else 0,
                "response": outcome_result.raw_response,
                "error": "" if outcome_result.ok else outcome_result.verdict_message,
                "verdict": outcome_result.verdict,
                "verdict_message": outcome_result.verdict_message,
                "verdict_source": outcome_result.verdict_source,
            }
            _emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.benchmark_submission",
                actor=actor_id,
                payload={
                    "schema_version": "netsec.benchmark_submission/1",
                    "proof_channel": channel,
                    "status": bool(submission.get("status")),
                    "findings_count": len(submission.get("findings") or ()),
                    "outcome": outcome,
                    "attempt": attempt,
                    "payload_shape": tried[-1]["payload_shape"],
                    "oracle_contract": (
                        contract.as_dict() if contract is not None else {}
                    ),
                    "probe_log": [dict(item) for item in outcome_result.probe_log],
                    "payload_attempts": tried,
                    "proof_text_chars": outcome_result.proof_text_chars,
                    "submitted_at": submission["submitted_at"],
                },
            )
    except Exception as exc:  # noqa: BLE001 - best-effort closure
        print(
            f"[benchmark-submission] {engagement_id}: {type(exc).__name__}: {exc}",
            flush=True,
        )


def _current_open_report_at_source(
    report: EngagementReportResponse,
    *,
    active_store: Any,
) -> tuple[EngagementReportResponse, Any] | None:
    """Reuse an open revision when its factual source is still current.

    Results and audit authoring are independent model calls.  If one landed and
    the other failed, retrying the whole writer used to pay for both again.  A
    matching ``source_sha256`` means the existing body was authored from the
    same facts and can be carried forward while only the missing kind is
    regenerated.
    """

    try:
        lifecycle = _report_lifecycle_projection(
            engagement_id=report.engagement_id,
            mission_id=report.mission_id,
            conversation_id=report.conversation_id,
            document_id=report.document_id,
            active_store=active_store,
        )
    except Exception:  # noqa: BLE001 - cache reuse is optional
        return None
    open_revisions = sorted(
        (
            revision
            for revision in lifecycle.revisions
            if revision.status in {"draft", "in_review"}
        ),
        key=lambda revision: revision.revision,
        reverse=True,
    )
    for revision in open_revisions:
        try:
            persisted = _report_snapshot_by_id(
                revision.report_id,
                active_store=active_store,
            )
        except Exception:  # noqa: BLE001
            continue
        if (
            persisted.markdown.strip()
            and persisted.source_sha256 == report.source_sha256
        ):
            return persisted, revision
    return None


def _host_target_report_readiness(
    events: Sequence[dict[str, Any]],
) -> tuple[bool, tuple[str, ...]] | None:
    """Host-lane completion status, or ``None`` when no target board exists."""

    _payload, rows = _latest_host_obligation_rows(events)
    if not rows:
        return None
    terminal = {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
    }
    open_ids = tuple(
        str(row.get("id") or row.get("obligation_id") or "")
        for row in rows
        if str(row.get("status") or "pending").strip().lower() not in terminal
    )
    return not open_ids, open_ids


def _link_project_report_to_host_conversation(
    report: Any,
    *,
    host_runs: Any,
) -> Any:
    """Expose the project aggregate on the terminal Host conversation."""

    runs = sorted(
        (row for row in host_runs or () if getattr(row, "mission_id", "")),
        key=lambda row: getattr(row, "started_at", None)
        or getattr(row, "created_at", None)
        or datetime.min.replace(tzinfo=timezone.utc),
        reverse=True,
    )
    if not runs or not hasattr(report, "model_copy"):
        return report
    host_run = runs[0]
    return report.model_copy(
        update={
            "mission_id": str(getattr(host_run, "mission_id", "") or ""),
            "conversation_id": str(getattr(host_run, "conversation_id", "") or ""),
        }
    )


def _resolve_engagement_report_language(
    engagement_id: str,
    *,
    runtime,
    fallback: str = "",
) -> str:
    """Resolve the operator-owned language once for every report artifact.

    The global report setting is only a default.  An engagement that recorded
    its language in operator intake must not silently generate or serve a
    report in a different language.
    """

    default_language = normalize_response_language(
        fallback or _load_report_language(),
    )
    event_types = ("engagement.created", "operator_intake.committed")
    read_by_types = getattr(runtime.active_store, "list_events_by_types", None)
    if callable(read_by_types):
        try:
            events = tuple(read_by_types(engagement_id, event_types))
        except Exception:  # noqa: BLE001 - language must not block maintenance
            events = ()
    else:
        list_events = getattr(runtime.active_store, "list_events", None)
        events = tuple(list_events(engagement_id)) if callable(list_events) else ()

    def _language_from_payload(payload: Any) -> str:
        if not isinstance(payload, Mapping):
            return ""
        direct = str(payload.get("response_language") or "").strip()
        if direct:
            return normalize_response_language(direct, default=default_language)
        plan = payload.get("plan")
        if isinstance(plan, Mapping):
            runtime_config = plan.get("runtime_config")
            if isinstance(runtime_config, Mapping):
                value = str(runtime_config.get("response_language") or "").strip()
                if value:
                    return normalize_response_language(
                        value,
                        default=default_language,
                    )
            agent_defaults = plan.get("agent_context_defaults")
            if isinstance(agent_defaults, Mapping):
                value = str(agent_defaults.get("response_language") or "").strip()
                if value:
                    return normalize_response_language(
                        value,
                        default=default_language,
                    )
        return ""

    # Intake is the latest explicit operator-owned language decision.  The
    # engagement creation record is the fallback when intake predates language
    # persistence.
    ordered = sorted(
        enumerate(events),
        key=lambda item: (
            str(
                item[1].get("event_type")
                if isinstance(item[1], Mapping)
                else getattr(item[1], "event_type", "")
            )
            == "operator_intake.committed",
            item[0],
        ),
        reverse=True,
    )
    for _index, event in ordered:
        payload = (
            event.get("payload")
            if isinstance(event, Mapping)
            else getattr(event, "payload", None)
        )
        resolved = _language_from_payload(payload)
        if resolved:
            return resolved
    return default_language


def _obligation_close_advisory(
    engagement_id: str,
    event_dicts: tuple[dict[str, Any], ...],
    *,
    runtime,
) -> dict[str, Any]:
    """Completion is read from the five-role obligation ledger, once."""

    from .obligation_runtime import close_state, obligation_ledger_from_events

    ledger = obligation_ledger_from_events(event_dicts)
    scope_snapshot = runtime.active_store.get_engagement(engagement_id).scope_snapshot
    scoped = scope_obligation_ledger(
        ledger,
        ObjectiveScope.parse(getattr(scope_snapshot, "objectives", "")),
    )
    closing = close_state(scoped)
    return {
        **closing,
        "blockers": [
            str(
                gap.get("obligation_id")
                or (gap.get("missing") or ["obligations_empty"])[0]
            )
            for gap in closing.get("gaps") or ()
        ],
        "registration_problems": [],
    }


def _run_report_writer(
    engagement_id: str,
    actor_id: str = "system",
    *,
    regenerate: bool = False,
    include_missions: bool = True,
    content_watermark: str = "",
    runtime,
) -> dict[str, Any]:
    """Run the report-writing stage: LLM generates mature Chinese reports
    from the evidence dossier, validated and persisted as drafts."""
    # V2-D B2: the top-level report finalize is gated by the completion
    # invariant. Only the normal Host-completion path is gated; aborted
    # (failed/cancelled) or ASM-only engagements still report what they have.
    host_runs = runtime.active_store.list_host_runs(engagement_id)
    normal_terminal = bool(host_runs) and all(
        str(getattr(run, "status", "") or "").lower() in {"completed", "succeeded"}
        for run in host_runs
    )
    if normal_terminal:
        try:
            events = runtime.active_store.list_events(engagement_id)
            event_rows: list[dict[str, Any]] = []
            for event in events:
                if hasattr(event, "model_dump"):
                    event_rows.append(event.model_dump(mode="json"))
                elif isinstance(event, dict):
                    event_rows.append(dict(event))
            event_dicts = tuple(event_rows)
            host_readiness = _host_target_report_readiness(event_dicts)
            if host_readiness is not None:
                ready, open_host_ids = host_readiness
                if not ready:
                    return {
                        "status": "blocked",
                        "engagement_id": engagement_id,
                        "reason": "completion_invariant_not_met",
                        "retryable": False,
                        "blockers": list(open_host_ids[:20]),
                    }
                # A completed target-level Host session owns its completion
                # invariant.  Stage-1 candidate hypotheses remain visible
                # coverage gaps, but they are not work the Host report writer
                # may silently verify or use to block the Host result.
                advisory = {"ready": True, "blockers": [], "registration_problems": []}
            else:
                advisory = _obligation_close_advisory(
                    engagement_id,
                    event_dicts,
                    runtime=runtime,
                )
            if not advisory["ready"] and advisory.get("registration_problems"):
                return {
                    "status": "blocked",
                    "engagement_id": engagement_id,
                    "reason": "model_channel_without_identity",
                    "retryable": False,
                    "blockers": [
                        str(item or "model_channel_without_identity")
                        for item in advisory["registration_problems"]
                    ],
                }
            if not advisory["ready"]:
                return {
                    "status": "blocked",
                    "engagement_id": engagement_id,
                    "reason": "completion_invariant_not_met",
                    "retryable": False,
                    "blockers": list(advisory["blockers"][:20]),
                }
        except Exception as exc:  # noqa: BLE001 - fail closed on unknown completion
            return {
                "status": "blocked",
                "engagement_id": engagement_id,
                "reason": "completion_projection_failed",
                "retryable": True,
                "blockers": [f"completion_projection_failed:{type(exc).__name__}"],
            }
    if not regenerate:
        existing = runtime.active_store.list_events(engagement_id)
        if any(
            str(
                event.get("event_type")
                if isinstance(event, Mapping)
                else getattr(event, "event_type", "")
            )
            == "agent_runtime.report_writer_completed"
            for event in existing
        ):
            _complete_report_writer_visibility_tasks(
                engagement_id,
                actor_id=actor_id,
                runtime=runtime,
            )
            return {"status": "already_completed", "engagement_id": engagement_id}
    try:
        status = runtime.active_model_config_store.get_role_status("report_writer")
        if not getattr(status, "configured", False):
            status = runtime.active_model_config_store.get_role_status("host_pentest")
        for (
            secret_key,
            secret_value,
        ) in runtime.active_model_config_store.secret_environment().items():
            os.environ.setdefault(secret_key, secret_value)
        config = LLMConfig(
            provider=status.provider,
            base_url=status.base_url or "",
            api_path=status.api_path or "/chat/completions",
            model=status.model,
            auth_env=status.auth_env or "",
            backend=status.backend or "auto",
            timeout_seconds=300.0,
            # The report is composed from bounded sections and row batches.
            # Giving every component the whole 16K Host budget let one section
            # consume the cap and stall the writer for minutes.  This is a
            # per-component contract, not the total report size.
            max_output_tokens=REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
            reasoning_effort="low",
            max_retries=0,
        )
        provider = build_provider(config)
    except Exception as exc:  # noqa: BLE001
        print(
            f"[report-writer] model config unavailable: {type(exc).__name__}: {exc}",
            flush=True,
        )
        return {"status": "skipped_no_model", "engagement_id": engagement_id}

    response_language = _resolve_engagement_report_language(
        engagement_id,
        runtime=runtime,
    )
    _benchmark_proof_submission(engagement_id, actor_id=actor_id, runtime=runtime)
    dossier = _report_writer_dossier(engagement_id, response_language, runtime=runtime)
    results_report = current_engagement_report(
        engagement_id,
        response_language=response_language,
        report_kind="results",
        runtime=runtime,
    )
    audit_report = current_engagement_report(
        engagement_id,
        response_language=response_language,
        report_kind="audit",
        runtime=runtime,
    )
    results_report = _link_project_report_to_host_conversation(
        results_report,
        host_runs=host_runs,
    )
    audit_report = _link_project_report_to_host_conversation(
        audit_report,
        host_runs=host_runs,
    )
    # `regenerate` is an explicit request to author a fresh body. Reusing an
    # open draft merely because its factual source has not moved would make
    # the operation a no-op and leave a known-bad narrative permanently on
    # screen. Automatic retries still reuse an existing kind to avoid paying
    # twice when only the other kind failed.
    reused_results = (
        None
        if regenerate
        else _current_open_report_at_source(
            results_report,
            active_store=runtime.active_store,
        )
    )
    reused_audit = (
        None
        if regenerate
        else _current_open_report_at_source(
            audit_report,
            active_store=runtime.active_store,
        )
    )

    results_markdown = reused_results[0].markdown if reused_results is not None else ""
    audit_markdown = reused_audit[0].markdown if reused_audit is not None else ""
    writer_usage_sink = _hook_sink(runtime.active_store, engagement_id, actor_id)
    results_narrative_source = "reused" if reused_results is not None else "model"
    audit_narrative_source = "reused" if reused_audit is not None else "model"
    if reused_results is not None:
        results_note = (
            "Report Writer Agent reused the current results report "
            "(same factual source)."
        )
    else:
        try:
            results_markdown = _report_writer_full_markdown(
                provider,
                dossier,
                "results",
                response_language=response_language,
                usage_sink=writer_usage_sink,
                provider_name=str(status.provider or ""),
                model_name=str(status.model or ""),
                output_token_limit=REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
            )
            results_note = "Report Writer Agent generated full results report (LLM)."
        except Exception as exc:  # noqa: BLE001
            print(
                f"[report-writer] results LLM generation failed: {type(exc).__name__}: {exc}",
                flush=True,
            )
            results_markdown = _deterministic_report_markdown(results_report)
            if results_markdown.strip():
                results_narrative_source = "deterministic_fallback"
                results_note = (
                    "Report Writer deterministic fallback (results LLM generation failed); "
                    "complete fact-only structured report."
                )
            else:
                results_narrative_source = "missing"
                results_note = "Report Writer results body missing."
    if reused_audit is not None:
        audit_note = (
            "Report Writer Agent reused the current audit report (same factual source)."
        )
    else:
        try:
            audit_markdown = _report_writer_full_markdown(
                provider,
                dossier,
                "audit",
                response_language=response_language,
                usage_sink=writer_usage_sink,
                provider_name=str(status.provider or ""),
                model_name=str(status.model or ""),
                output_token_limit=REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
            )
            audit_note = "Report Writer Agent generated full audit report (LLM)."
        except Exception as exc:  # noqa: BLE001
            print(
                f"[report-writer] audit LLM generation failed: {type(exc).__name__}: {exc}",
                flush=True,
            )
            audit_markdown = _deterministic_report_markdown(audit_report)
            if audit_markdown.strip():
                audit_narrative_source = "deterministic_fallback"
                audit_note = (
                    "Report Writer deterministic fallback (audit LLM generation failed); "
                    "complete fact-only structured report."
                )
            else:
                audit_narrative_source = "missing"
                audit_note = "Report Writer audit body missing."
    # A kind whose model call produced nothing persists **nothing**.  A report body is the
    # model's: the platform has no body to fall back to, and the old
    # deterministic fallback persisted a platform-assembled file, which made a template the
    # deliverable.  The failure is recorded below and the operator's honest state is "no report
    # yet" -- which the console and the export both say.
    results_draft = audit_draft = None
    if results_markdown.strip():
        if reused_results is not None:
            results_report, results_draft = reused_results
        else:
            results_report = _report_with_full_markdown(
                results_report, results_markdown
            )
            results_draft = _create_persisted_report_draft(
                results_report,
                actor_id=actor_id,
                note=results_note,
                in_place=True,
                attach_narrative=False,
                active_model_config_store=runtime.active_model_config_store,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
    else:
        print(
            f"[report-writer] no model-authored results report for {engagement_id}; nothing persisted",
            flush=True,
        )
    if audit_markdown.strip():
        if reused_audit is not None:
            audit_report, audit_draft = reused_audit
        else:
            audit_report = _report_with_full_markdown(audit_report, audit_markdown)
            audit_draft = _create_persisted_report_draft(
                audit_report,
                actor_id=actor_id,
                note=audit_note,
                in_place=True,
                attach_narrative=False,
                active_model_config_store=runtime.active_model_config_store,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
    else:
        print(
            f"[report-writer] no model-authored audit report for {engagement_id}; nothing persisted",
            flush=True,
        )
    results_draft = _finalize_report_writer_draft_if_complete(
        results_draft,
        actor_id=actor_id,
        allow_finalize=normal_terminal,
        active_settings=runtime.active_settings,
        active_store=runtime.active_store,
    )
    audit_draft = _finalize_report_writer_draft_if_complete(
        audit_draft,
        actor_id=actor_id,
        allow_finalize=normal_terminal,
        active_settings=runtime.active_settings,
        active_store=runtime.active_store,
    )
    # Archive the daemon's deterministic en-US template families now that
    # mature LLM drafts exist in the UI-language families.  The template
    # families would otherwise keep an open draft visible next to the
    # mature report (and 100+ old revisions in the Web list).
    if results_draft is not None:
        _supersede_legacy_template_revisions(
            engagement_id=engagement_id,
            mission_id="",
            conversation_id="",
            mature_document_id=results_draft.document_id,
            superseded_by=results_draft.report_id,
            actor_id=actor_id,
            active_store=runtime.active_store,
        )
    if audit_draft is not None:
        _supersede_legacy_template_revisions(
            engagement_id=engagement_id,
            mission_id="",
            conversation_id="",
            mature_document_id=audit_draft.document_id,
            superseded_by=audit_draft.report_id,
            actor_id=actor_id,
            active_store=runtime.active_store,
        )
    mission_report_ids: list[dict[str, Any]] = []
    try:
        projection = current_mission_projection(engagement_id, runtime=runtime)
        missions = tuple(projection.missions) if include_missions else ()
    except Exception as exc:  # noqa: BLE001 - best-effort mission reports
        print(
            f"[report-writer] mission projection unavailable: {type(exc).__name__}: {exc}",
            flush=True,
        )
        missions = ()
    for mission in missions:
        mission_id = str(getattr(mission, "mission_id", "") or "")
        if not mission_id:
            continue
        try:
            mission_dossier = _report_writer_dossier(
                engagement_id, response_language, mission_id=mission_id, runtime=runtime
            )
            mission_results = current_mission_report(
                mission_id,
                response_language=response_language,
                report_kind="results",
                runtime=runtime,
            )
            mission_audit = current_mission_report(
                mission_id,
                response_language=response_language,
                report_kind="audit",
                runtime=runtime,
            )
            # Same rule as the project level: no model body, nothing persisted for that kind.
            mission_results_md = _report_writer_full_markdown(
                provider,
                mission_dossier,
                "results",
                response_language=response_language,
                usage_sink=writer_usage_sink,
                provider_name=str(status.provider or ""),
                model_name=str(status.model or ""),
                output_token_limit=REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
            )
            mission_audit_md = _report_writer_full_markdown(
                provider,
                mission_dossier,
                "audit",
                response_language=response_language,
                usage_sink=writer_usage_sink,
                provider_name=str(status.provider or ""),
                model_name=str(status.model or ""),
                output_token_limit=REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
            )
            mission_results_draft = mission_audit_draft = None
            if mission_results_md.strip():
                mission_results = _report_with_full_markdown(
                    mission_results, mission_results_md
                )
                mission_results_draft = _create_persisted_report_draft(
                    mission_results,
                    actor_id=actor_id,
                    note="Report Writer Agent generated full mission results report (LLM).",
                    in_place=True,
                    attach_narrative=False,
                    active_model_config_store=runtime.active_model_config_store,
                    active_settings=runtime.active_settings,
                    active_store=runtime.active_store,
                )
            else:
                print(
                    f"[report-writer] no model-authored mission results report for {mission_id}; nothing persisted",
                    flush=True,
                )
            if mission_audit_md.strip():
                mission_audit = _report_with_full_markdown(
                    mission_audit, mission_audit_md
                )
                mission_audit_draft = _create_persisted_report_draft(
                    mission_audit,
                    actor_id=actor_id,
                    note="Report Writer Agent generated full mission audit report (LLM).",
                    in_place=True,
                    attach_narrative=False,
                    active_model_config_store=runtime.active_model_config_store,
                    active_settings=runtime.active_settings,
                    active_store=runtime.active_store,
                )
            else:
                print(
                    f"[report-writer] no model-authored mission audit report for {mission_id}; nothing persisted",
                    flush=True,
                )
            mission_results_draft = _finalize_report_writer_draft_if_complete(
                mission_results_draft,
                actor_id=actor_id,
                allow_finalize=normal_terminal,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
            mission_audit_draft = _finalize_report_writer_draft_if_complete(
                mission_audit_draft,
                actor_id=actor_id,
                allow_finalize=normal_terminal,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
            if mission_results_draft is not None:
                _supersede_legacy_template_revisions(
                    engagement_id=engagement_id,
                    mission_id=mission_id,
                    conversation_id=str(
                        getattr(mission_results, "conversation_id", "") or ""
                    ),
                    mature_document_id=mission_results_draft.document_id,
                    superseded_by=mission_results_draft.report_id,
                    actor_id=actor_id,
                    active_store=runtime.active_store,
                )
            if mission_audit_draft is not None:
                _supersede_legacy_template_revisions(
                    engagement_id=engagement_id,
                    mission_id=mission_id,
                    conversation_id=str(
                        getattr(mission_audit, "conversation_id", "") or ""
                    ),
                    mature_document_id=mission_audit_draft.document_id,
                    superseded_by=mission_audit_draft.report_id,
                    actor_id=actor_id,
                    active_store=runtime.active_store,
                )
            _remember_mission_report_scope(
                mission_id,
                mission_results.engagement_id,
                mission_results.conversation_id,
            )
            mission_report_ids.append(
                {
                    "mission_id": mission_id,
                    "mission_type": str(getattr(mission, "mission_type", "") or ""),
                    "results_report_id": (
                        mission_results_draft.report_id
                        if mission_results_draft is not None
                        else ""
                    ),
                    "audit_report_id": (
                        mission_audit_draft.report_id
                        if mission_audit_draft is not None
                        else ""
                    ),
                }
            )
        except Exception as exc:  # noqa: BLE001 - one mission failure must not drop the project reports
            print(
                f"[report-writer] mission {mission_id} generation failed: {type(exc).__name__}: {exc}",
                flush=True,
            )
    mission_results_report_ids = tuple(
        str(item.get("results_report_id") or "")
        for item in mission_report_ids
        if str(item.get("results_report_id") or "").strip()
    )
    mission_audit_report_ids = tuple(
        str(item.get("audit_report_id") or "")
        for item in mission_report_ids
        if str(item.get("audit_report_id") or "").strip()
    )
    has_results_report = results_draft is not None or bool(mission_results_report_ids)
    has_audit_report = audit_draft is not None or bool(mission_audit_report_ids)
    event_payload = {
        "schema_version": "netsec.report_writer/3",
        # Empty means "the model produced no body for this kind", which is a fact the reader
        # has to be able to see: nothing was persisted and the export will say so.
        "results_report_id": results_draft.report_id
        if results_draft is not None
        else "",
        "audit_report_id": audit_draft.report_id if audit_draft is not None else "",
        "mission_report_ids": mission_report_ids,
        "results_narrative_source": results_narrative_source,
        "audit_narrative_source": audit_narrative_source,
        "language": response_language,
        "content_watermark": content_watermark
        or _report_draft_watermark(engagement_id, runtime=runtime),
        "results_lifecycle_status": (
            str(getattr(results_draft, "lifecycle_status", "") or "")
            if results_draft is not None
            else ""
        ),
        "results_is_partial": (
            bool(getattr(results_draft, "is_partial", False))
            if results_draft is not None
            else True
        ),
        "results_partial_reason": (
            str(getattr(results_draft, "partial_reason", "") or "")
            if results_draft is not None
            else "report_writer_results_body_missing"
        ),
    }
    if not has_results_report:
        _emit_control_plane_event(
            runtime.active_store,
            engagement_id,
            event_type="agent_runtime.report_writer_deferred",
            actor=actor_id,
            payload={
                **event_payload,
                "reason": "report_writer_model_body_missing",
                "blockers": ["report_writer_model_body_missing"],
            },
        )
        return {
            "status": "deferred",
            "reason": "report_writer_model_body_missing",
            "blockers": ["report_writer_model_body_missing"],
            "engagement_id": engagement_id,
            "results_report_id": "",
            "audit_report_id": event_payload["audit_report_id"],
            "mission_report_ids": mission_report_ids,
        }
    if not has_audit_report:
        _emit_control_plane_event(
            runtime.active_store,
            engagement_id,
            event_type="agent_runtime.report_writer_deferred",
            actor=actor_id,
            payload={
                **event_payload,
                "reason": "report_writer_audit_body_missing",
                "blockers": ["report_writer_audit_body_missing"],
            },
        )
        return {
            "status": "deferred",
            "reason": "report_writer_audit_body_missing",
            "blockers": ["report_writer_audit_body_missing"],
            "engagement_id": engagement_id,
            "results_report_id": event_payload["results_report_id"],
            "audit_report_id": "",
            "mission_report_ids": mission_report_ids,
        }
    _emit_control_plane_event(
        runtime.active_store,
        engagement_id,
        event_type="agent_runtime.report_writer_completed",
        actor=actor_id,
        payload=event_payload,
    )
    _complete_report_writer_visibility_tasks(
        engagement_id,
        actor_id=actor_id,
        runtime=runtime,
    )
    return {
        "status": "completed",
        "engagement_id": engagement_id,
        "results_report_id": results_draft.report_id
        if results_draft is not None
        else "",
        "audit_report_id": audit_draft.report_id if audit_draft is not None else "",
        "mission_report_ids": mission_report_ids,
    }


def _complete_report_writer_visibility_tasks(
    engagement_id: str,
    *,
    actor_id: str,
    runtime: Any,
) -> int:
    """Close every stale direct writer row after a successful authoring pass."""

    try:
        snapshot = _compat_hook(
            "current_engagement_agent_runtime",
            current_engagement_agent_runtime,
        )(
            engagement_id,
            lightweight=True,
            active_model_config_store=runtime.active_model_config_store,
            active_store=runtime.active_store,
        )
    except Exception as exc:  # noqa: BLE001 - report content is authoritative
        print(
            f"[report-writer] visibility cleanup failed {engagement_id}: "
            f"{type(exc).__name__}: {exc}",
            flush=True,
        )
        return 0
    closed = 0
    for task in snapshot.tasks:
        if str(task.worker_kind or "") != "report_writer":
            continue
        if str(task.status or "") in {"completed", "failed", "cancelled"}:
            continue
        _emit_control_plane_event(
            runtime.active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            payload={
                "task_id": task.task_id,
                "update": {
                    "status": "completed",
                    "blockers": [],
                    "next_action": "report_writer_completed",
                    "metadata": {
                        "report_writer_completed": True,
                        "report_writer_status": "completed",
                        "retryable": False,
                        "failure_category": "",
                    },
                },
            },
        )
        closed += 1
    return closed


def _enqueue_report_writer(
    engagement_id: str, actor_id: str = "system", *, runtime
) -> None:
    """Queue and immediately launch the dedicated report-writing stage.

    The report writer is a first-class orchestration role: it runs after
    the Host run reaches a terminal state and the evidence is synced.  The
    ready runtime task is created for visibility/audit, and generation is
    launched directly in a background thread (single-flight per
    engagement) instead of waiting for the next daemon poll -- the daemon
    dispatch remains only an idempotent fallback."""
    try:
        # Only enqueue after the Host run reaches a terminal state, *or* while it
        # is parked as ``paused``: decision 7 says a budget stop may publish what
        # has been established so far, and the report marks itself partial (with
        # the event watermark) so nobody reads it as final.  The ASM stage's
        # graph completions still must not trigger a premature report -- that
        # case has no host run at all.
        host_runs = runtime.active_store.list_host_runs(engagement_id)
        if not any(
            str(run.status or "").lower()
            in {
                "completed",
                "succeeded",
                "budget_exhausted",
                "failed",
                "cancelled",
                "paused",
            }
            for run in host_runs
        ):
            return
        with runtime.report_writer_single_flight_guard:
            writer_lock = runtime.report_writer_single_flight.setdefault(
                engagement_id,
                threading.Lock(),
            )
        if writer_lock.locked():
            # A content-changing event can arrive while the current direct
            # writer is still inside its model call.  Queueing another task and
            # thread for the same engagement is redundant; the current writer's
            # dossier is rebuilt from the event store at call time.
            return
        existing = runtime.active_store.list_events(engagement_id)
        prior_writer_completed = any(
            str(event.event_type or "") == "agent_runtime.report_writer_completed"
            for event in existing
        )
        # One launch per content watermark.  A parked (`paused`) Host run is a state that may
        # publish, so an advance during the park used to launch a fresh model pass each time:
        # the same facts produced "Report Writer Agent generated full mission results report"
        # (and the audit one) again and again.  Nothing new on the event stream means nothing
        # new for the writer to say.
        watermark = _report_draft_watermark(engagement_id, runtime=runtime)
        if watermark and _report_writer_watermarks.get(engagement_id) == watermark:
            return
        prior_content_watermark = ""
        completion_index = -1
        for index in range(len(existing) - 1, -1, -1):
            event = existing[index]
            if str(event.event_type or "") != "agent_runtime.report_writer_completed":
                continue
            completion_index = index
            payload = getattr(event, "payload", None)
            if isinstance(payload, Mapping):
                prior_content_watermark = str(
                    payload.get("content_watermark") or ""
                ).strip()
            break
        legacy_completion_watermark = ""
        if completion_index >= 0 and not prior_content_watermark:
            for event in reversed(existing[:completion_index]):
                if _is_report_maintenance_event(event):
                    continue
                legacy_completion_watermark = str(getattr(event, "event_id", "") or "")
                break
        completed_watermark = prior_content_watermark or legacy_completion_watermark
        if watermark and completed_watermark == watermark:
            # The watermark is persisted on the completion event so a process
            # restart does not mistake an already-reported fact stream for new
            # work and spend another model pass on identical prose.
            _report_writer_watermarks[engagement_id] = watermark
            return
        # A completed writer is not a terminal tombstone for the project.  A
        # resumed Host run can add evidence or fail after the first draft.  A
        # changed watermark must be allowed to author and persist a new
        # revision; the old blanket "any completion" return left the visible
        # report frozen at an earlier, now-false process state.
        regenerate = prior_writer_completed
        revision_key = hashlib.sha256(
            str(watermark or "initial").encode("utf-8")
        ).hexdigest()[:12]
        task_id = f"task.report.writer.{engagement_id}.{revision_key}"
        # A direct report task from a previous process can remain ready after
        # the process dies.  The daemon then calls this enqueue route once per
        # poll, and each call created another revision task while the old one
        # stayed ready.  Supersede non-terminal report tasks when a new content
        # watermark actually earns a new authoring pass.
        try:
            runtime_snapshot = _compat_hook(
                "current_engagement_agent_runtime",
                current_engagement_agent_runtime,
            )(
                engagement_id,
                lightweight=True,
                active_model_config_store=runtime.active_model_config_store,
                active_store=runtime.active_store,
            )
        except Exception:  # noqa: BLE001 - cleanup is best-effort
            runtime_snapshot = None
        for stale_task in (
            runtime_snapshot.tasks if runtime_snapshot is not None else ()
        ):
            if (
                str(stale_task.task_id or "") == task_id
                or str(stale_task.worker_kind or "") != "report_writer"
                or str(stale_task.status or "").lower()
                not in {
                    "planned",
                    "ready",
                    "running",
                    "waiting_user",
                    "deferred",
                    "blocked",
                }
            ):
                continue
            _emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                payload={
                    "task_id": stale_task.task_id,
                    "update": {
                        "status": "cancelled",
                        "next_action": "report_writer_superseded",
                        "metadata": {
                            "report_writer_completed": False,
                            "report_writer_status": "superseded",
                            "superseded_by_task_id": task_id,
                        },
                    },
                },
            )
        task_payload = {
            "task_id": task_id,
            "engagement_id": engagement_id,
            "agent_role": "report_writer",
            "title": "Report Writer: mature results/audit reports",
            "objective": "Generate mature results and audit reports for the project and its ASM/Host missions from the evidence dossier.",
            # Direct execution owns this row from creation. A transient `ready`
            # state let the daemon claim and then reap the same writer task while
            # the direct thread was still generating the report.
            "status": "running",
            "phase": "report_writer",
            "worker_kind": "report_writer",
            "session_id": f"session.{engagement_id}.report_writer.main",
            "conversation_id": f"session.{engagement_id}.report_writer.main",
            "priority": 90,
            "metadata": {
                "source": "report_writer",
                "report_writer": True,
                "report_writer_direct_launch": True,
                "execution_owner": "control_plane_direct",
                "engagement_id": engagement_id,
            },
        }
        _emit_control_plane_event(
            runtime.active_store,
            engagement_id,
            event_type="agent_runtime.task_created",
            actor=actor_id,
            mission_id=task_payload.get("mission_id") or None,
            conversation_id=task_payload.get("conversation_id") or None,
            graph_run_id=task_payload.get("graph_run_id") or None,
            payload={"task": task_payload},
        )
        # The direct writer owns this visibility row while it is running. Without
        # this transition the embedded daemon can see a ready report_writer task
        # and start a second generic worker while the direct generation thread is
        # still inside its model call.
        _emit_control_plane_event(
            runtime.active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            mission_id=task_payload.get("mission_id") or None,
            conversation_id=task_payload.get("conversation_id") or None,
            graph_run_id=task_payload.get("graph_run_id") or None,
            payload={
                "task_id": task_id,
                "update": {
                    "status": "running",
                    "next_action": "direct_report_writer_running",
                    "metadata": {
                        "report_writer_direct_launch": True,
                    },
                },
            },
        )

        def _run_report_writer_direct() -> None:
            """Run the report writer once and mark the runtime task complete."""
            task_marked_terminal = False
            try:
                with runtime.report_writer_single_flight_guard:
                    lock = runtime.report_writer_single_flight.setdefault(
                        engagement_id, threading.Lock()
                    )
                with lock:
                    # Mission reports are already authored by the embedded stage
                    # worker at each mission boundary.  The project writer owns the
                    # cross-mission results/audit documents only; re-projecting every
                    # mission here duplicated model calls and could hold the direct
                    # task open for several minutes after the project reports existed.
                    result = _compat_hook("_run_report_writer", _run_report_writer)(
                        engagement_id,
                        actor_id=actor_id,
                        include_missions=False,
                        regenerate=regenerate,
                        content_watermark=watermark,
                        runtime=runtime,
                    )
                status = str((result or {}).get("status") or "")
                if status not in {"completed", "already_completed", "skipped_no_model"}:
                    print(
                        f"[report-writer] direct run {engagement_id}: status={status}",
                        flush=True,
                    )
                if watermark and status not in {"completed", "already_completed"}:
                    # A failed/deferred authoring pass did not publish the
                    # current facts.  Release the launch latch so the next
                    # scheduler pass can retry instead of silently preserving
                    # an obsolete report forever.
                    with runtime.report_writer_single_flight_guard:
                        if _report_writer_watermarks.get(engagement_id) == watermark:
                            _report_writer_watermarks.pop(engagement_id, None)
                if status in {"completed", "already_completed"}:
                    _complete_report_writer_visibility_tasks(
                        engagement_id,
                        actor_id=actor_id,
                        runtime=runtime,
                    )
                task_status = (
                    "completed"
                    if status in {"completed", "already_completed"}
                    else "blocked"
                    if status in {"skipped_no_model", "blocked"}
                    else "deferred"
                )
                try:
                    if task_status != "completed":
                        _emit_control_plane_event(
                            runtime.active_store,
                            engagement_id,
                            event_type="agent_runtime.task_updated",
                            actor=actor_id,
                            payload={
                                "task_id": task_id,
                                "update": {
                                    "status": task_status,
                                    "blockers": [
                                        str(item)
                                        for item in (result or {}).get("blockers", ())
                                        if str(item)
                                    ],
                                    "next_action": str(
                                        (result or {}).get("reason") or status
                                    ),
                                    "metadata": {
                                        "report_writer_completed": False,
                                        "report_writer_status": status,
                                        "retryable": bool(
                                            (result or {}).get("retryable", True)
                                        ),
                                        "failure_category": str(
                                            (result or {}).get("reason") or ""
                                        ),
                                    },
                                },
                            },
                        )
                    task_marked_terminal = True
                except Exception as exc:  # noqa: BLE001 - best-effort mark-complete
                    print(
                        f"[report-writer] mark-complete {task_id}: {type(exc).__name__}: {exc}",
                        flush=True,
                    )
            except Exception as exc:  # noqa: BLE001 - one failure must not break the request
                if watermark:
                    with runtime.report_writer_single_flight_guard:
                        if _report_writer_watermarks.get(engagement_id) == watermark:
                            _report_writer_watermarks.pop(engagement_id, None)
                print(
                    f"[report-writer] background run failed {engagement_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )
                try:
                    _emit_control_plane_event(
                        runtime.active_store,
                        engagement_id,
                        event_type="agent_runtime.task_updated",
                        actor=actor_id,
                        payload={
                            "task_id": task_id,
                            "update": {
                                "status": "deferred",
                                "blockers": ["report_writer_background_failed"],
                                "next_action": "retry_report_writer_after_reading_the_error",
                                "metadata": {
                                    "report_writer_completed": False,
                                    "report_writer_status": "background_failed",
                                },
                            },
                        },
                    )
                    task_marked_terminal = True
                except Exception:  # noqa: BLE001 - preserve the original failure
                    pass
            finally:
                if not task_marked_terminal:
                    try:
                        _emit_control_plane_event(
                            runtime.active_store,
                            engagement_id,
                            event_type="agent_runtime.task_updated",
                            actor=actor_id,
                            payload={
                                "task_id": task_id,
                                "update": {
                                    "status": "deferred",
                                    "blockers": ["report_writer_process_interrupted"],
                                    "next_action": "retry_report_writer_after_process_interruption",
                                    "metadata": {
                                        "report_writer_completed": False,
                                        "report_writer_status": "process_interrupted",
                                    },
                                },
                            },
                        )
                    except Exception:  # noqa: BLE001 - preserve the original failure
                        pass
                # Report generation builds and discards a large dossier,
                # markdown body and provider message graph.  Reclaim that cycle
                # once the background writer exits instead of carrying it until
                # an unrelated later allocation happens to trigger collection.
                try:
                    gc.collect()
                    # glibc otherwise retains released report/knowledge arenas
                    # as RSS even after the Python objects are unreachable.
                    import ctypes

                    libc = ctypes.CDLL("libc.so.6")
                    libc.malloc_trim(0)
                except Exception:  # noqa: BLE001 - cleanup is best-effort
                    pass

        if watermark:
            # Latch on the watermark that authorised this launch, so the next advance of an
            # unchanged event stream does not start another model pass.  Recorded here, not in
            # the thread, because the point is to bound the *launches*.  Set it before starting
            # the thread so an immediate failure cannot race its own release.
            _report_writer_watermarks[engagement_id] = watermark
        writer_thread = threading.Thread(
            target=_run_report_writer_direct,
            name=f"report-writer:{engagement_id[:12]}",
            daemon=True,
        )
        try:
            writer_thread.start()
        except Exception as exc:  # noqa: BLE001 - visibility row must not stay running
            if watermark:
                _report_writer_watermarks.pop(engagement_id, None)
            _emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                payload={
                    "task_id": task_id,
                    "update": {
                        "status": "deferred",
                        "blockers": ["report_writer_thread_start_failed"],
                        "next_action": "retry_report_writer_after_worker_capacity_recovers",
                        "metadata": {
                            "report_writer_completed": False,
                            "report_writer_status": "thread_start_failed",
                            "failure_category": type(exc).__name__,
                        },
                    },
                },
            )
            print(
                f"[report-writer] thread start failed {engagement_id}: "
                f"{type(exc).__name__}: {exc}",
                flush=True,
            )
    except Exception as exc:  # noqa: BLE001 - best-effort queue
        print(
            f"[report-writer] enqueue failed {engagement_id}: {type(exc).__name__}: {exc}",
            flush=True,
        )


def _reconcile_interrupted_report_writer_tasks(
    *,
    runtime: Any,
    created_before: datetime | None = None,
) -> None:
    """Close direct writer tasks whose in-process thread died on restart."""

    for engagement in runtime.active_store.list_engagements():
        engagement_id = str(getattr(engagement, "engagement_id", "") or "")
        if not engagement_id:
            continue
        try:
            snapshot = _compat_hook(
                "current_engagement_agent_runtime",
                current_engagement_agent_runtime,
            )(
                engagement_id,
                lightweight=True,
                active_model_config_store=runtime.active_model_config_store,
                active_store=runtime.active_store,
            )
        except Exception as exc:  # noqa: BLE001 - startup reconciliation is best effort
            print(
                f"[report-writer] startup reconciliation failed for {engagement_id}: "
                f"{type(exc).__name__}: {exc}",
                flush=True,
            )
            continue
        for task in snapshot.tasks:
            metadata = task.metadata if isinstance(task.metadata, dict) else {}
            if created_before is not None:
                try:
                    task_created_at = datetime.fromisoformat(
                        str(getattr(task, "created_at", "") or "").replace(
                            "Z", "+00:00"
                        )
                    )
                except (TypeError, ValueError):
                    task_created_at = None
                if task_created_at is not None and task_created_at >= created_before:
                    # The startup reconcile thread can take minutes on large
                    # runtimes. A writer launched after startup belongs to this
                    # process and must not be mistaken for a restart orphan.
                    continue
            if (
                str(task.worker_kind or "") != "report_writer"
                or str(task.status or "") != "running"
                or not bool(metadata.get("report_writer_direct_launch"))
            ):
                continue
            _emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor="system",
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "status": "deferred",
                        "next_action": "retry_report_writer_after_restart",
                        "blockers": ["report_writer_process_interrupted"],
                        "metadata": {
                            "report_writer_completed": False,
                            "report_writer_status": "process_interrupted",
                            "retryable": True,
                        },
                    },
                },
            )
            with runtime.report_writer_single_flight_guard:
                _report_writer_watermarks.pop(engagement_id, None)


_report_draft_watermarks: dict[str, str] = {}


_report_writer_watermarks: dict[str, str] = {}


_REPORT_WATERMARK_PLUMBING_EVENTS: frozenset[str] = frozenset(
    {
        "agent_framework.graph_run",
        "agent_framework.service_handler_executed",
        "agent_runtime.worker_pool_configured",
        "agent_runtime.production_service_handler_completed",
        # R170 showed that a late Stage-1 summary can arrive after the Host is
        # already terminal and the report writer has completed. It is a
        # projection of facts that were already in the handoff, not a new
        # security fact, but moving the watermark made the completed writer
        # reopen and author the same report a second time.
        "stage1.prioritisation.recorded",
        "stage1.summary",
    }
)


def _maybe_auto_report_drafts(
    engagement_id: str, actor_id: str = "system", *, runtime
) -> None:
    """Auto-maintain report drafts when a stage completes.

    Reports are projections of durable state. At stage boundaries the
    system freezes a draft so the operator can review/finalize it; a
    second stage completion updates the live summary but does not spam new
    draft revisions while one is already open.

    The maintenance has one cheap gate in front of it, because the body below *rebuilds the
    whole report* to compare it (``current_mission_report`` / ``current_engagement_report``
    replay every event), and the graph advance calls it on *every* advance.  Measured
    2026-09-21 on the live run: one advance did not finish inside 150s, a single ``/report``
    read took 77s (91s on another engagement), and py-spy caught nine concurrent advance
    handlers with several inside this rebuild -- one holding the GIL in a deepcopy.  A report
    can only change when a non-report event arrives, so the gate is the newest event that is
    not one of this maintenance's own writes.
    """
    response_language = _resolve_engagement_report_language(
        engagement_id,
        runtime=runtime,
    )
    watermark = _report_draft_watermark(engagement_id, runtime=runtime)
    if watermark and _report_draft_watermarks.get(engagement_id) == watermark:
        return
    latch_watermark = True
    try:
        projection = current_mission_projection(engagement_id, runtime=runtime)
        for mission in projection.missions:
            conversation_id = mission.primary_conversation_id or ""
            lifecycle = _report_lifecycle_projection(
                engagement_id=engagement_id,
                mission_id=mission.mission_id,
                conversation_id=conversation_id,
                document_id=report_document_id(
                    engagement_id,
                    mission.mission_id,
                    conversation_id,
                    response_language,
                ),
                active_store=runtime.active_store,
            )
            open_revisions = tuple(
                item
                for item in lifecycle.revisions
                if item.status in {"draft", "in_review"}
            )
            if open_revisions:
                # An open draft is refreshed only when the underlying
                # content actually changed (e.g. ASM re-run added findings,
                # Host terminal evidence synced).  Unchanged drafts are
                # left alone to avoid revision spam.
                prior = _report_snapshot_by_id(
                    open_revisions[0].report_id, active_store=runtime.active_store
                )
                live_refresh = current_mission_report(
                    mission.mission_id,
                    conversation_id=conversation_id,
                    response_language=response_language,
                    runtime=runtime,
                )
                if _report_result_signature(prior) == _report_result_signature(
                    live_refresh
                ):
                    continue
                if _report_material_regresses(prior, live_refresh):
                    continue
                # ...but a *finding-level* change is what earns a new frozen
                # revision.  Process prose, counters and event growth change the
                # signature on every stage boundary, which is how one Stage-1 run
                # produced 7 `report.draft_created` / 5 `report.superseded`
                # events.  Measured live on eng_v2d_accept_20260914_dvwa_full_r3.
                if _report_material_signal(prior) == _report_material_signal(
                    live_refresh
                ):
                    continue
                _create_persisted_report_draft(
                    live_refresh,
                    actor_id=actor_id,
                    note="Auto draft refreshed in place on content change",
                    in_place=True,
                    active_model_config_store=runtime.active_model_config_store,
                    active_settings=runtime.active_settings,
                    active_store=runtime.active_store,
                )
                continue
            if mission.report_status:
                # Finalized/in-review reports are not auto-refreshed.
                continue
            terminal = mission.status in {"completed", "failed", "cancelled"}
            if mission.mission_type is MissionType.HOST_PENTEST:
                run_ids = set(mission.host_run_ids)
                mission_runs = tuple(
                    run
                    for run in runtime.active_store.list_host_runs(engagement_id)
                    if run.run_id in run_ids
                )
                terminal = bool(mission_runs) and all(
                    str(getattr(run.status, "value", run.status))
                    in {"succeeded", "budget_exhausted", "failed", "cancelled"}
                    for run in mission_runs
                )
            if not terminal:
                continue
            live = current_mission_report(
                mission.mission_id,
                conversation_id=conversation_id,
                response_language=response_language,
                runtime=runtime,
            )
            _create_persisted_report_draft(
                live,
                actor_id=actor_id,
                note="Auto draft after stage completion",
                active_model_config_store=runtime.active_model_config_store,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
        # Project-level draft once the engagement has produced at least one
        # persisted child report.
        project_lifecycle = _report_lifecycle_projection(
            engagement_id=engagement_id,
            mission_id="",
            conversation_id="",
            document_id=report_document_id(engagement_id, "", "", response_language),
            active_store=runtime.active_store,
        )
        open_project_revisions = tuple(
            item
            for item in project_lifecycle.revisions
            if item.status in {"draft", "in_review"}
        )
        project_in_place = False
        if open_project_revisions:
            prior = _report_snapshot_by_id(
                open_project_revisions[0].report_id, active_store=runtime.active_store
            )
            live = current_engagement_report(
                engagement_id, response_language=response_language, runtime=runtime
            )
            if _report_result_signature(prior) == _report_result_signature(live):
                return
            if _report_material_regresses(prior, live):
                return
            # Same rule as the mission-level branch: a finding-level change
            # refreshes the open project draft *in place*; only prose/counter
            # growth is ignored.  Creating a fresh revision here is what made one
            # document collect 12 replacements in the r9 acceptance run (22
            # `report.draft_created` events for a single project report).
            if _report_material_signal(prior) == _report_material_signal(live):
                return
            project_in_place = True
        else:
            child_reports = sum(
                1 for mission in projection.missions if mission.report_status
            )
            if child_reports == 0:
                return
            live = current_engagement_report(
                engagement_id, response_language=response_language, runtime=runtime
            )
        metrics = live.metrics if isinstance(live.metrics, dict) else {}
        host_run_count = int(metrics.get("host_run_count") or 0)
        terminal_host_run_count = int(metrics.get("terminal_host_run_count") or 0)
        host_evidence_sync_count = int(metrics.get("host_evidence_sync_count") or 0)
        if host_run_count and terminal_host_run_count < host_run_count:
            # Never freeze a project roll-up while a Host lane can still add
            # findings.  The event that terminates the lane re-opens this gate.
            latch_watermark = False
            return
        if terminal_host_run_count and not host_evidence_sync_count:
            # A terminal Host report without its evidence package is a partial
            # pre-sync projection.  Creating it as a draft made the UI show
            # "0 confirmed" until an operator manually regenerated the report.
            latch_watermark = False
            return
        _create_persisted_report_draft(
            live,
            actor_id=actor_id,
            note="Auto project draft after stage reports (refreshed on content change)",
            in_place=project_in_place,
            active_model_config_store=runtime.active_model_config_store,
            active_settings=runtime.active_settings,
            active_store=runtime.active_store,
        )
    except Exception as exc:  # noqa: BLE001 - report maintenance is best-effort
        print(f"[auto-report] {engagement_id}: {type(exc).__name__}: {exc}", flush=True)
    finally:
        # Latch the gate even when the body raised: a failing rebuild must not be retried on
        # every later advance of the same unchanged event stream.
        if watermark and latch_watermark:
            _report_draft_watermarks[engagement_id] = watermark


def _report_draft_watermark(engagement_id: str, *, runtime) -> str:
    """The newest event that is not one of the report maintenance's own writes.

    ``report.*`` events are what this maintenance produces, so counting them would make the
    gate re-open on its own output -- a rebuild per advance, which is the shape being fixed.
    The writer also writes an ``agent_runtime.task_created`` for its own task, and that is a
    non-report event: counting it re-opened the writer's own gate (measured in the pin for
    this rule, and it is the same shape in production).
    """

    try:
        recent = runtime.active_store.list_recent_events(engagement_id, limit=256)
    except Exception:  # noqa: BLE001 - an unreadable feed must not block the advance
        return ""
    # ``list_recent_events`` returns oldest -> newest (it reverses the descending query), so
    # the newest candidate is the last one.  Iterating forward made the watermark stick on the
    # oldest event in the window, which is the same as never re-opening the gate.
    for event in reversed(recent):
        if _is_report_maintenance_event(event):
            continue
        return str(getattr(event, "event_id", "") or "")
    return ""


def _is_report_maintenance_event(event: Any) -> bool:
    """Whether this event was written by the report maintenance itself.

    Two families, and both have to be excluded or the gate opens on its own output:
    ``report.*`` (the drafts and their revisions) and the maintenance's own runtime task
    (``agent_runtime.task_created`` carrying ``report_writer: True``).

    A third family turned out to matter: the *plumbing* an advance writes while it moves the
    graph.  None of it can change what a report says, but each one moved the watermark, so a
    finished-but-still-advancing run re-ran the writer every couple of minutes -- measured on
    the fourth acceptance run (2026-09-21), drafts at 09:48, 09:49, 09:51, 09:53, 09:54,
    10:03 and 10:08 with the run's facts unchanged.  The watermark is supposed to move when
    the run learns something, not when the scheduler ticks.
    """

    event_type = str(getattr(event, "event_type", "") or "")
    if event_type.startswith("report."):
        return True
    if event_type.startswith("agent_runtime.report_writer_"):
        return True
    # Runtime lifecycle is scheduler/execution plumbing, not report content.
    # In particular, the host completion path emits a final task_updated after
    # the writer has already launched; counting it produced a second writer for
    # the same facts.  Model/tool/context events from any Agent are likewise
    # accounting rows.  Real security facts arrive as host.*, evidence.*,
    # judgement.*, worker_reported or explicit asset/finding events.
    if event_type.startswith(
        (
            "agent_framework.",
            "agent_runtime.task_",
            "agent_runtime.model_call_",
            "agent_runtime.tool_",
            "agent_runtime.context_",
            "agent_runtime.scheduler_",
            "agent_runtime.dispatch_",
            "agent_runtime.worker_pool_",
            "agent_runtime.production_service_handler_",
            # LangGraph continuation and its service handler are execution
            # plumbing. They do not add report facts, but R135 emitted both
            # while the first report writer was finishing; the next poll then
            # treated them as a new watermark and ran a second writer over the
            # identical ledger.
            "agent_framework.graph_run",
            "agent_framework.service_handler_",
        )
    ):
        return True
    if event_type in _REPORT_WATERMARK_PLUMBING_EVENTS:
        return True
    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return False
    task_id = str(payload.get("task_id") or "").strip()
    if (
        task_id.startswith("task.report.writer.")
        or task_id == "control_plane_hook.report_writer"
    ):
        # A direct writer run emits task/model lifecycle events for the same
        # engagement while it is working.  Counting those as new content makes
        # the writer re-open its own gate after every model call.
        return True
    if str(payload.get("worker_kind") or "").strip() == "report_writer":
        return True
    task = payload.get("task")
    if isinstance(task, Mapping):
        if str(task.get("task_id") or "").startswith("task.report.writer."):
            return True
        # The flag lives in the task's metadata, not on the task itself -- reading it from the
        # top level is why the first version of this rule let the writer re-open its own gate.
        metadata = task.get("metadata")
        if isinstance(metadata, Mapping) and metadata.get("report_writer"):
            return True
    update = payload.get("update")
    return isinstance(update, Mapping) and bool(update.get("report_writer_completed"))


_COMPAT_DEFAULTS.setdefault("emit_control_plane_event", emit_control_plane_event)
_COMPAT_DEFAULTS.setdefault(
    "current_engagement_agent_runtime",
    current_engagement_agent_runtime,
)
_COMPAT_DEFAULTS.setdefault("_run_report_writer", _run_report_writer)


__all__ = [
    "REPORT_WRITER_COMPONENT_OUTPUT_TOKENS",
    "REPORT_WRITER_FINDING_MAX",
    "_BENCHMARK_ORACLE_CONTRACT_EVENT",
    "_BENCHMARK_PROOF_TEXT_LIMIT",
    "_REPORT_NARRATIVE_ATTEMPTS",
    "_REPORT_WATERMARK_PLUMBING_EVENTS",
    "_append_report_lifecycle_event",
    "_benchmark_channels",
    "_benchmark_closure_enabled",
    "_benchmark_proof_submission",
    "_benchmark_proof_text",
    "_benchmark_record_oracle_contract",
    "_benchmark_submission_payload",
    "_complete_report_writer_visibility_tasks",
    "_contract_from_event_payload",
    "_create_persisted_report_draft",
    "_current_open_report_at_source",
    "_deterministic_report_markdown",
    "_enqueue_report_writer",
    "_finalize_report_writer_draft_if_complete",
    "_host_target_report_readiness",
    "_is_report_maintenance_event",
    "_link_project_report_to_host_conversation",
    "_load_mission_report_scopes",
    "_maybe_auto_report_drafts",
    "_mission_report_scope_path",
    "_obligation_close_advisory",
    "_read_benchmark_artifact",
    "_reconcile_interrupted_report_writer_tasks",
    "_remember_mission_report_scope",
    "_report_draft_watermark",
    "_report_draft_watermarks",
    "_report_lifecycle_projection",
    "_report_material_regresses",
    "_report_material_signal",
    "_report_narrative_facts",
    "_report_result_signature",
    "_report_snapshot_by_id",
    "_report_with_full_markdown",
    "_report_writer_batches",
    "_report_writer_findings",
    "_report_writer_watermarks",
    "_resolve_engagement_report_language",
    "_resolve_report_view",
    "_run_report_writer",
    "_supersede_legacy_template_revisions",
    "_transition_persisted_report",
    "_with_report_narrative",
    "_write_report_markdown",
]
