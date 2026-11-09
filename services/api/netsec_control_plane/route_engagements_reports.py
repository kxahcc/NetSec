from __future__ import annotations

import asyncio
import functools
import threading
import time
from collections.abc import Iterable
from typing import Any, Literal
import anyio
from fastapi import Query
from fastapi import Response
from fastapi.responses import PlainTextResponse
from fastapi.responses import StreamingResponse
from netsec_v2_contracts import (
    ContractViolation,
)
from .conformance import ConformanceReportResponse, build_conformance_report
from .host_evidence import (
    collect_evidence_refs,
)
from .localization import normalize_response_language
from .readiness import ReadinessResponse
from .report_lifecycle import (
    REPORT_LIFECYCLE_EVENT_TYPES,
    lifecycle_report_payload,
    project_report_lifecycle,
    report_document_id,
)
from .reporting import (
    EngagementReportResponse,
    readable_report_payload,
    markdown_report_filename,
)
from .report_export import (
    export_filename,
    findings_csv,
    findings_for_level,
    markdown_export,
    missing_narrative_notice,
)
from .report_pdf import ReportPdfUnavailable, pdf_for_report
from .report_currentness import with_report_currentness
from .app_helpers import (
    _build_flow_state,
    _offline_eval_for_engagement,
    _sse_frame,
    _web_assessment_response,
)
from .asm_depth import build_asm_depth_view
from .app_models import (
    AsmDepthViewResponse,
    EventListResponse,
    EvidenceListResponse,
    FlowStateResponse,
    WebAssessmentResponse,
)


_REPORT_READ_CACHE_LOCK = threading.Lock()
_REPORT_READ_CACHE: dict[
    tuple[str, str, str, str, tuple[int, str, int, str] | None],
    EngagementReportResponse,
] = {}


def _report_lifecycle_generation(
    events: Iterable[Any],
    *,
    document_id: str,
    fallback_document_ids: frozenset[str] = frozenset(),
) -> tuple[int, str, int, str]:
    """Cache generation from the report lifecycle, not the whole event ledger."""

    document_ids = fallback_document_ids | {document_id}
    count = 0
    last_event_id = ""
    max_revision = 0
    last_status = ""
    for event in events:
        if str(getattr(event, "event_type", "") or "") not in REPORT_LIFECYCLE_EVENT_TYPES:
            continue
        payload = getattr(event, "payload", None)
        lifecycle = payload.get("lifecycle") if isinstance(payload, dict) else None
        if (
            not isinstance(lifecycle, dict)
            or str(lifecycle.get("document_id") or "") not in document_ids
        ):
            continue
        count += 1
        last_event_id = str(getattr(event, "event_id", "") or last_event_id)
        max_revision = max(max_revision, int(lifecycle.get("revision") or 0))
        last_status = str(lifecycle.get("status") or lifecycle.get("lifecycle_status") or last_status)
    return count, last_event_id, max_revision, last_status


def _cached_report_read(
    key: tuple[str, str, str, str, tuple[int, str, int, str] | None],
) -> EngagementReportResponse | None:
    with _REPORT_READ_CACHE_LOCK:
        return _REPORT_READ_CACHE.get(key)


def _cache_report_read(
    key: tuple[str, str, str, str, tuple[int, str, int, str] | None],
    report: EngagementReportResponse,
) -> None:
    with _REPORT_READ_CACHE_LOCK:
        _REPORT_READ_CACHE[key] = report
        if len(_REPORT_READ_CACHE) > 256:
            for stale_key in list(_REPORT_READ_CACHE)[:128]:
                _REPORT_READ_CACHE.pop(stale_key, None)




def register_engagement_report_routes(
    app: Any,
    *,
    _build_evidence_material_index: Any,
    _resolve_report_view: Any,
    active_model_config_store: Any,
    active_store: Any,
    current_engagement_readiness: Any,
    current_engagement_report: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/events", response_model=EventListResponse)
    def list_events(
        engagement_id: str,
        after_event_id: str | None = None,
        limit: int = Query(default=1000, ge=1, le=5000),
        event_types: str = Query(default="", max_length=2000),
        latest: bool = Query(default=False),
    ) -> EventListResponse:
        active_store.get_engagement(engagement_id)
        total_event_count = active_store.count_events(engagement_id)
        wanted_types = tuple(
            item.strip() for item in event_types.split(",") if item.strip()
        )

        def _filter(events: list[Any]) -> list[Any]:
            if not wanted_types:
                return events
            return [
                event
                for event in events
                if str(getattr(event, "event_type", "") or "") in wanted_types
            ]

        cursor_found = True
        if latest and not after_event_id:
            selected_events = _filter(
                active_store.list_recent_events(engagement_id, limit=limit)
            )
            has_more = total_event_count > len(selected_events)
            return EventListResponse(
                engagement_id=engagement_id,
                events=selected_events,
                event_count=len(selected_events),
                total_event_count=total_event_count,
                after_event_id=None,
                next_cursor=selected_events[-1].event_id if selected_events else "",
                cursor_found=True,
                has_more=has_more,
                truncated=has_more,
            )
        if after_event_id:
            cursor_found = active_store.event_exists(engagement_id, after_event_id)
            if not cursor_found:
                selected_events = _filter(active_store.list_recent_events(engagement_id, limit=limit))
                has_more = total_event_count > len(selected_events)
                truncated = has_more
                return EventListResponse(
                    engagement_id=engagement_id,
                    events=selected_events,
                    event_count=len(selected_events),
                    total_event_count=total_event_count,
                    after_event_id=after_event_id,
                    next_cursor=(selected_events[-1].event_id if selected_events else after_event_id),
                    cursor_found=False,
                    has_more=has_more,
                    truncated=truncated,
                )
        selected_events = _filter(active_store.list_events_after(
            engagement_id,
            after_event_id=after_event_id,
            limit=limit,
        ))
        has_more = len(selected_events) == limit
        truncated = has_more
        return EventListResponse(
            engagement_id=engagement_id,
            events=selected_events,
            event_count=len(selected_events),
            total_event_count=total_event_count,
            after_event_id=after_event_id,
            next_cursor=(selected_events[-1].event_id if selected_events else after_event_id),
            cursor_found=cursor_found,
            has_more=has_more,
            truncated=truncated,
        )
    @app.get("/engagements/{engagement_id}/events:stream")
    def stream_events(
        engagement_id: str,
        after_event_id: str | None = None,
        max_events: int = Query(default=1000, ge=1, le=5000),
        idle_timeout_seconds: float = Query(default=120.0, ge=0.0, le=300.0),
        poll_interval_seconds: float = Query(default=3.0, ge=2.0, le=15.0),
    ) -> StreamingResponse:
        active_store.get_engagement(engagement_id)

        async def _store_call(method: Any, *args: Any, **kwargs: Any) -> Any:
            """Run a blocking store read off the event loop.

            An SSE stream lives for the whole idle window and polls the ledger
            every few seconds.  Executing those synchronous SQL reads inline
            blocked the single control-plane event loop for the duration of
            every query, so one open console tab could stall unrelated
            requests (``/health`` included).
            """

            return await anyio.to_thread.run_sync(functools.partial(method, *args, **kwargs))

        async def event_generator():
            cursor = after_event_id
            sent_count = 0
            idle_deadline = time.monotonic() + idle_timeout_seconds
            cursor_reset_reported = False
            while sent_count < max_events:
                cursor_missing = bool(cursor) and not await _store_call(
                    active_store.event_exists, engagement_id, cursor
                )
                if cursor_missing:
                    selected_events = await _store_call(
                        active_store.list_recent_events,
                        engagement_id,
                        limit=max_events - sent_count,
                    )
                else:
                    selected_events = await _store_call(
                        active_store.list_events_after,
                        engagement_id,
                        after_event_id=cursor,
                        limit=max_events - sent_count,
                    )
                has_more = len(selected_events) == max(1, max_events - sent_count)
                truncated = has_more
                if cursor_missing and not cursor_reset_reported:
                    cursor_reset_reported = True
                    yield _sse_frame(
                        "cursor_reset",
                        {
                            "engagement_id": engagement_id,
                            "requested_cursor": cursor,
                            "recovered_event_count": len(selected_events),
                            "total_event_count": await _store_call(
                                active_store.count_events, engagement_id
                            ),
                            "truncated": truncated,
                        },
                    )
                if selected_events:
                    for event in selected_events:
                        cursor = event.event_id
                        sent_count += 1
                        yield _sse_frame(
                            "agent_event",
                            {
                                "engagement_id": engagement_id,
                                "cursor": cursor,
                                "event": event.model_dump(mode="json"),
                                "sent_count": sent_count,
                                "has_more": has_more,
                            },
                            event_id=cursor,
                        )
                    idle_deadline = time.monotonic() + idle_timeout_seconds
                    if sent_count >= max_events:
                        break
                    continue
                if idle_timeout_seconds <= 0 or time.monotonic() >= idle_deadline:
                    break
                yield _sse_frame(
                    "heartbeat",
                    {
                        "engagement_id": engagement_id,
                        "cursor": cursor,
                        "total_event_count": await _store_call(
                            active_store.count_events, engagement_id
                        ),
                        "sent_count": sent_count,
                    },
                )
                await asyncio.sleep(poll_interval_seconds)
            yield _sse_frame(
                "stream_closed",
                {
                    "engagement_id": engagement_id,
                    "cursor": cursor,
                    "sent_count": sent_count,
                    "reason": "max_events" if sent_count >= max_events else "idle_timeout",
                },
            )

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )
    @app.get("/engagements/{engagement_id}/evidence", response_model=EvidenceListResponse)
    def list_evidence(engagement_id: str) -> EvidenceListResponse:
        active_store.get_engagement(engagement_id)
        assessment = active_store.get_web_assessment(engagement_id)
        host_events = active_store.list_events(engagement_id)
        evidence_refs = collect_evidence_refs(
            assessment_refs=assessment.evidence_refs if assessment else (),
            host_events=host_events,
        )
        return EvidenceListResponse(
            engagement_id=engagement_id,
            evidence_refs=evidence_refs,
        )
    @app.get("/engagements/{engagement_id}/evidence:material-index")
    def evidence_material_index(engagement_id: str) -> dict[str, Any]:
        """Return the tool/material facts behind each evidence id.

        The evidence explorer uses this to show tool/method/URL/summary per
        evidence instead of raw artifact ids, and the Report Writer agent uses
        the same structured material when composing PoC/repro fields.
        """
        active_store.get_engagement(engagement_id)
        return {
            "engagement_id": engagement_id,
            # The helper reads the engagement's tool envelopes, so it needs the store; the
            # route called it without one and raised on every request (measured 2026-09-21:
            # HTTP 500, "missing 1 required keyword-only argument: 'active_store'"). The
            # console swallowed the failure, so the evidence explorer quietly lost the
            # tool/method/URL of every row and titled them by their type instead.
            "entries": _build_evidence_material_index(engagement_id, active_store=active_store),
        }
    @app.get("/engagements/{engagement_id}/web-assessment", response_model=WebAssessmentResponse)
    def get_web_assessment(engagement_id: str) -> WebAssessmentResponse:
        active_store.get_engagement(engagement_id)
        return _web_assessment_response(
            engagement_id,
            active_store.get_web_assessment(engagement_id),
            events=active_store.list_recent_events(engagement_id, limit=5000),
        )

    @app.get("/engagements/{engagement_id}/asm-depth", response_model=AsmDepthViewResponse)
    def get_asm_depth(engagement_id: str) -> AsmDepthViewResponse:
        """Stage 1 depth read model for the asset page.

        Derived entirely from recorded artefacts: the ASM run-agent's advance
        events / task metadata, the asset list, the Web assessment and the CVE
        candidate store.  Nothing is computed on the fly in a way the run did
        not record, so "evidence or an explicit skip" is preserved end to end.
        """

        active_store.get_engagement(engagement_id)
        cve_candidates: tuple[Any, ...] = ()
        try:
            from .cve_intel import CveIntelStore

            cve_candidates = tuple(CveIntelStore().list_candidates(engagement_id))
        except Exception:  # noqa: BLE001 - the panel degrades to "no CVE association"
            cve_candidates = ()
        view = build_asm_depth_view(
            engagement_id=engagement_id,
            events=active_store.list_recent_events(engagement_id, limit=5000),
            assets=tuple(active_store.list_assets(engagement_id)),
            assessment=active_store.get_web_assessment(engagement_id),
            cve_candidates=cve_candidates,
        )
        return AsmDepthViewResponse.model_validate(view)

    @app.get("/engagements/{engagement_id}/flow-state", response_model=FlowStateResponse)
    def get_flow_state(engagement_id: str) -> FlowStateResponse:
        active_store.get_engagement(engagement_id)
        try:
            model_provider = active_model_config_store.get_role_status("host_pentest")
        except ValueError:
            model_provider = None
        if model_provider is not None and not model_provider.configured:
            primary_status = active_model_config_store.get_status()
            if primary_status.configured:
                # The host role inherits the configured primary provider; a
                # missing per-role override must not block Stage 2 readiness.
                model_provider = model_provider.model_copy(update={"configured": True})
        return _build_flow_state(
            engagement_id,
            assets=active_store.list_assets(engagement_id),
            assessment=active_store.get_web_assessment(engagement_id),
            host_runs=active_store.list_host_runs(engagement_id),
            model_provider=model_provider,
            events=active_store.list_events(engagement_id),
            # Usage must come from the durable ledger, not from the event window:
            # otherwise this endpoint reports fewer model calls / tokens than the
            # engagement list and the budget gate, which is exactly the "two
            # numbers for one fact" failure the operator flagged (r8: 30 events
            # vs 42 ledger rows for the same run).
            usage_ledger=active_store.list_model_usage(engagement_id),
        )
    @app.get("/engagements/{engagement_id}/readiness", response_model=ReadinessResponse)
    def get_engagement_readiness(engagement_id: str) -> ReadinessResponse:
        return current_engagement_readiness(engagement_id)
    @app.get("/engagements/{engagement_id}/conformance", response_model=ConformanceReportResponse)
    def get_engagement_conformance(
        engagement_id: str,
        include_offline_eval: bool = True,
    ) -> ConformanceReportResponse:
        engagement = active_store.get_engagement(engagement_id)
        assets = active_store.list_assets(engagement_id)
        assessment = active_store.get_web_assessment(engagement_id)
        host_runs = active_store.list_host_runs(engagement_id)
        events = active_store.list_events(engagement_id)
        try:
            model_provider = active_model_config_store.get_role_status("host_pentest")
        except ValueError:
            model_provider = None
        if model_provider is not None and not model_provider.configured:
            primary_status = active_model_config_store.get_status()
            if primary_status.configured:
                model_provider = model_provider.model_copy(update={"configured": True})
        flow_state = _build_flow_state(
            engagement_id,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            model_provider=model_provider,
            events=events,
        )
        offline_eval = (
            _offline_eval_for_engagement(engagement)
            if include_offline_eval
            else None
        )
        return build_conformance_report(
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=events,
            flow_state=flow_state,
            readiness=current_engagement_readiness(engagement_id),
            offline_eval=offline_eval,
        )
    @app.get("/engagements/{engagement_id}/report", response_model=EngagementReportResponse)
    def get_engagement_report(
        engagement_id: str,
        language: str = Query("en-US"),
        kind: Literal["results", "audit"] = Query("results"),
        view: Literal["live", "latest", "final"] = Query("latest"),
    ) -> EngagementReportResponse:
        response_language = normalize_response_language(language)
        document_id = report_document_id(engagement_id, response_language=response_language, report_kind=kind)
        fallback_document_ids = frozenset(
            report_document_id(
                engagement_id,
                response_language=candidate_language,
                report_kind=kind,
            )
            for candidate_language in ("zh-CN", "en-US")
            if candidate_language != response_language
        )
        cache_key: tuple[str, str, str, str, tuple[int, str, int, str] | None] | None = None
        events: tuple[Any, ...] | None = None
        if view != "live":
            read_by_types = getattr(active_store, "list_events_by_types", None)
            events = tuple(
                read_by_types(
                    engagement_id,
                    tuple(REPORT_LIFECYCLE_EVENT_TYPES),
                )
                if callable(read_by_types)
                else active_store.list_events(engagement_id)
            )
            cache_key = (
                engagement_id,
                response_language,
                kind,
                view,
                _report_lifecycle_generation(
                    events,
                    document_id=document_id,
                    fallback_document_ids=fallback_document_ids,
                ),
            )
            cached = _cached_report_read(cache_key)
            if cached is not None:
                return cached
        if view != "live":
            events = events or ()
            projection = project_report_lifecycle(
                events,
                engagement_id=engagement_id,
                document_id=document_id,
            )
            selected = projection.latest_final if view == "final" else projection.latest
            if selected is not None:
                payload = lifecycle_report_payload(events, selected.report_id)
                if payload is not None:
                    report = EngagementReportResponse.model_validate(readable_report_payload(payload))
                    resolved = with_report_currentness(
                        active_store,
                        report,
                        lifecycle_events=events,
                    )
                    if cache_key is not None:
                        _cache_report_read(cache_key, resolved)
                    return resolved
            # The console requests one language at a time, but a project may
            # have a persisted report in the other supported language.  Falling
            # through to a newly built live report hid that deliverable and
            # changed its language/report_id under the operator.  Use the other
            # language's latest persisted revision only when this language has
            # no matching revision.
            fallback_reports: list[EngagementReportResponse] = []
            for fallback_document_id in fallback_document_ids:
                fallback_projection = project_report_lifecycle(
                    events,
                    engagement_id=engagement_id,
                    document_id=fallback_document_id,
                )
                fallback_selected = (
                    fallback_projection.latest_final
                    if view == "final"
                    else fallback_projection.latest
                )
                if fallback_selected is None:
                    continue
                fallback_payload = lifecycle_report_payload(
                    events,
                    fallback_selected.report_id,
                )
                if fallback_payload is None:
                    continue
                fallback_report = EngagementReportResponse.model_validate(
                    readable_report_payload(fallback_payload)
                )
                fallback_reports.append(
                    with_report_currentness(
                        active_store,
                        fallback_report,
                        lifecycle_events=events,
                    )
                )
            if fallback_reports:
                resolved = max(
                    fallback_reports,
                    key=lambda item: (
                        item.generated_at,
                        item.revision,
                        item.report_id,
                    ),
                )
                if cache_key is not None:
                    _cache_report_read(cache_key, resolved)
                return resolved
        live = current_engagement_report(
            engagement_id,
            response_language=response_language,
            report_kind=kind,
        )
        # A live fallback is backed by the full execution ledger, while this
        # route-level cache key only tracks report lifecycle events.  Caching
        # the fallback under the lifecycle key froze "Host run is still
        # running" summaries after the run became terminal.  The live builder
        # has its own ledger-signature cache, so leave refresh decisions there.
        return _resolve_report_view(live, view=view)


    def _warm_report_views(records: Iterable[Any]) -> None:
        """Warm the report view operators open first, after the port is live."""

        ordered = sorted(
            records,
            key=lambda record: getattr(record, "created_at", None),
            reverse=True,
        )[:8]
        for record in ordered:
            engagement_id = str(getattr(record, "engagement_id", "") or "")
            if not engagement_id:
                continue
            try:
                get_engagement_report(
                    engagement_id,
                    language="zh-CN",
                    kind="results",
                    view="latest",
                )
            except Exception:  # noqa: BLE001 - warm-up must never be fatal
                continue

    app.state.warm_report_views = _warm_report_views
    @app.get("/engagements/{engagement_id}/report.md", response_class=PlainTextResponse)
    def download_engagement_report_markdown(
        engagement_id: str,
        language: str = Query("en-US"),
        kind: Literal["results", "audit"] = Query("results"),
        view: Literal["live", "latest", "final"] = Query("latest"),
        allow_unfinalized: bool = Query(False),
    ) -> PlainTextResponse:
        """Download the report markdown.

        The export used to require a *finalized* document, so the console's own
        live report -- the one the operator is reading -- could not be
        downloaded at all.  It now serves the same view the report endpoint
        serves (``latest`` by default, which is the persisted revision when one
        exists and the live report otherwise).  When the model has not written a
        body yet the download is the notice that says so, not a document the
        platform assembled from the sections.
        """

        effective_view = "latest" if allow_unfinalized else view
        live = current_engagement_report(
            engagement_id,
            response_language=normalize_response_language(language),
            report_kind=kind,
        )
        report = _resolve_report_view(live, view=effective_view)
        # No model-authored body means there is no deliverable.  The export used to fabricate
        # one from the sections, which made a platform-assembled file the report -- the
        # inversion the operator rejected.  The notice says so, with the
        # counts the platform does have; the console's readings stay where they belong (UI).
        markdown = markdown_export(
            report,
            fallback=missing_narrative_notice(
                report,
                language=report.response_language,
            ),
        )
        if not markdown.strip():
            raise ContractViolation("report markdown export is empty: no report content is available yet")
        return PlainTextResponse(
            markdown,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{markdown_report_filename(report)}"',
                "X-NetSec-Report-Id": report.report_id,
                "X-NetSec-Report-Source-Sha256": report.source_sha256,
                "X-NetSec-Report-Markdown-Sha256": report.markdown_sha256,
                "X-NetSec-Report-Lifecycle": report.lifecycle_status,
                "X-NetSec-Report-Revision": str(report.revision),
                "X-NetSec-Report-Language": report.response_language,
            },
        )
    @app.get("/engagements/{engagement_id}/report.csv", response_class=PlainTextResponse)
    def download_engagement_report_findings(
        engagement_id: str,
        language: str = Query("en-US"),
        kind: Literal["results", "audit"] = Query("results"),
        view: Literal["live", "latest", "final"] = Query("latest"),
        level: Literal["confirmed", "candidate", "all"] = Query("confirmed"),
    ) -> PlainTextResponse:
        """Download the findings as CSV (confirmed findings by default).

        Derived from the same report rows the console renders, so the CSV and
        the report cannot disagree about what was confirmed.
        """

        live = current_engagement_report(
            engagement_id,
            response_language=normalize_response_language(language),
            report_kind=kind,
        )
        report = _resolve_report_view(live, view=view)
        # A revision persisted before rows were stored carries markdown only;
        # exporting rows from it would produce a header-only file, so the rows
        # come from the live report and the response says which source was used.
        rows_report = report if report.sections else live
        source = "snapshot" if report.sections else "live"
        payload = findings_csv(rows_report, level=level)
        return PlainTextResponse(
            payload,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{export_filename(report, extension="csv", level=level)}"',
                "X-NetSec-Report-Id": report.report_id,
                "X-NetSec-Report-Lifecycle": report.lifecycle_status,
                "X-NetSec-Report-Revision": str(report.revision),
                "X-NetSec-Findings-Level": level,
                "X-NetSec-Findings-Rows": str(len(findings_for_level(rows_report, level))),
                "X-NetSec-Export-Source": source,
            },
        )
    @app.get("/engagements/{engagement_id}/report.pdf")
    def download_engagement_report_pdf(
        engagement_id: str,
        language: str = Query("en-US"),
        kind: Literal["results", "audit"] = Query("results"),
        view: Literal["live", "latest", "final"] = Query("latest"),
    ) -> Response:
        """Server-rendered PDF of the same document the console shows."""

        live = current_engagement_report(
            engagement_id,
            response_language=normalize_response_language(language),
            report_kind=kind,
        )
        report = _resolve_report_view(live, view=view)
        body = markdown_export(
            report,
            fallback=missing_narrative_notice(
                report,
                language=report.response_language,
            ),
        )
        try:
            payload = pdf_for_report(
                report,
                body_markdown=body,
                language=report.response_language,
                scope_label=report.report_level,
            )
        except ReportPdfUnavailable as exc:
            raise ContractViolation(str(exc)) from exc
        except Exception as exc:  # noqa: BLE001 - the renderer is an external process
            raise ContractViolation(f"PDF rendering failed: {exc}") from exc
        return Response(
            content=payload,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{export_filename(report, extension="pdf")}"',
                "X-NetSec-Report-Id": report.report_id,
                "X-NetSec-Report-Lifecycle": report.lifecycle_status,
                "X-NetSec-Report-Revision": str(report.revision),
                "X-NetSec-Report-Language": report.response_language,
                "X-NetSec-Report-Pdf-Bytes": str(len(payload)),
            },
        )
