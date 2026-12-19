from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import httpx
import time
from typing import Any
from uuid import uuid4
from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .http_exchanges import HttpExchange
from .web_traffic import (
    HttpRequestTemplate,
    IntruderRun,
    IntruderListResponse,
    IntruderRequest,
    ReplayRequest,
    ReplayResponse,
    TemplateCreateRequest,
    TemplateListResponse,
    build_request,
    intelligence_from_request,
    run_intruder,
    url_allowed_by_scope,
)
from .app_helpers import (
    _merge_browser_session_headers,
    _project_web_traffic_channel_attempt,
)




def replay_failure_category(response_status: int | None) -> str:
    """What a manual replay's answer *was*, for the channel journal's failure mode.

    The status is a fact about the exchange; "a WAF blocked it" is a conclusion the
    reader draws from it.  This used to be decided here, on a refusal status *or* on the
    word "challenge" anywhere in the first 400 characters of the body -- so any page that
    merely mentioned a challenge was filed as a WAF block and the model was told that is
    why the channel failed.  Naming the status keeps the inference with the reader.
    """

    if response_status in {401, 403, 429}:
        return f"http_{response_status}"
    return ""


def register_engagement_web_traffic_routes(
    app: Any,
    *,
    active_browser_session_store: Any,
    active_channel_journal_store: Any,
    active_store: Any,
    active_web_traffic_store: Any,
    http_exchange_store: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/web-traffic/exchanges")
    def list_web_traffic_exchanges(
        engagement_id: str,
        limit: int = Query(default=50, ge=1, le=300),
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        exchanges = tuple(
            exchange.to_dict()
            for exchange in http_exchange_store.list(engagement_id, limit=limit)
        )
        return {
            "engagement_id": engagement_id,
            "exchanges": exchanges,
            "count": len(exchanges),
        }
    @app.post(
        "/engagements/{engagement_id}/web-traffic/templates",
        response_model=HttpRequestTemplate,
    )
    def create_web_traffic_template(
        engagement_id: str,
        request: TemplateCreateRequest,
    ) -> HttpRequestTemplate:
        active_store.get_engagement(engagement_id)
        template = active_web_traffic_store.create_template(engagement_id, request)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="web_traffic.template_created",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.web_traffic_event/1",
                "template_id": template.template_id,
                "method": template.method,
                "url": template.url,
                "source_exchange_id": template.source_exchange_id,
            },
        )
        return HttpRequestTemplate.model_validate(template.model_dump(mode="json"))
    @app.get(
        "/engagements/{engagement_id}/web-traffic/templates",
        response_model=TemplateListResponse,
    )
    def list_web_traffic_templates(engagement_id: str) -> TemplateListResponse:
        active_store.get_engagement(engagement_id)
        templates = tuple(
            template.model_dump(mode="json")
            for template in active_web_traffic_store.list_templates(engagement_id)
        )
        return TemplateListResponse(
            engagement_id=engagement_id,
            templates=templates,
            count=len(templates),
        )
    @app.get(
        "/engagements/{engagement_id}/web-traffic/templates/{template_id}",
        response_model=HttpRequestTemplate,
    )
    def get_web_traffic_template(
        engagement_id: str,
        template_id: str,
    ) -> HttpRequestTemplate:
        active_store.get_engagement(engagement_id)
        template = active_web_traffic_store.get_template(engagement_id, template_id)
        if template is None:
            raise ContractViolation("web traffic template not found")
        return HttpRequestTemplate.model_validate(template.model_dump(mode="json"))
    @app.post(
        "/engagements/{engagement_id}/web-traffic/replay",
        response_model=ReplayResponse,
    )
    def replay_web_traffic_template(
        engagement_id: str,
        request: ReplayRequest,
    ) -> ReplayResponse:
        engagement = active_store.get_engagement(engagement_id)
        if engagement.demo_mode:
            raise ContractViolation("web traffic execution is disabled in demo mode")
        template = active_web_traffic_store.get_template(engagement_id, request.template_id)
        if template is None:
            raise ContractViolation("web traffic template not found")
        url, headers, query_params, body = build_request(template)
        headers = _merge_browser_session_headers(
            active_browser_session_store,
            engagement_id,
            url,
            headers,
        )
        if not url_allowed_by_scope(
            url,
            allowed_roots=engagement.scope_snapshot.allowed_roots,
            denied_patterns=engagement.scope_snapshot.denied_patterns,
            proof_channels=engagement.scope_snapshot.proof_channels,
        ):
            raise ContractViolation("web traffic target is outside the approved scope")
        method = str(request.method or template.method)
        started = time.perf_counter()
        error = ""
        response_status: int | None = None
        response_headers: dict[str, str] = {}
        response_text = ""
        assertion_results: dict[str, bool] = {}
        try:
            with httpx.Client(timeout=request.timeout_seconds, follow_redirects=True) as client:
                response = client.request(
                    method,
                    url,
                    headers=headers or None,
                    params={
                        key: values[0] if len(values) == 1 else values
                        for key, values in query_params.items()
                    }
                    or None,
                    content=body if body else None,
                )
                response_status = response.status_code
                response_headers = {
                    key: value for key, value in response.headers.items()
                } if response.headers else {}
                response_text = response.text[:800]
                assertion_results = {
                    str(marker): str(marker) in response.text
                    for marker in request.assert_contains
                }
        except Exception as exc:  # noqa: BLE001 - replay errors become observable results
            error = f"{type(exc).__name__}: {str(exc)[:400]}"
        duration_ms = max(0, round((time.perf_counter() - started) * 1000))
        intelligence = intelligence_from_request(
            url=url,
            method=method,
            headers=headers,
            body=body,
            response_status=response_status,
            response_length=len(response_text) if response_text else None,
            summary="replay" if not error else f"replay failed: {error}",
            failure_category="",
        )
        exchange = HttpExchange(
            exchange_id=f"http_ex_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            task_id="",
            worker_kind="web_traffic_replay",
            tool_id="http_replay",
            target=url[:500],
            method=method[:40],
            url=url[:800],
            status=f"HTTP {response_status}" if response_status is not None else "error",
            returncode=response_status,
            summary="replay" if not error else f"replay failed: {error}",
            result_preview=response_text[:1200],
            intelligence=intelligence.model_dump(mode="json"),
        )
        http_exchange_store.record(exchange)
        _project_web_traffic_channel_attempt(
            active_channel_journal_store,
            engagement_id=engagement_id,
            channel_id=url.strip().lower(),
            label=url,
            target=url,
            attempt_id=f"attempt_{exchange.exchange_id}",
            tool_id="http_replay",
            status="failed" if error else "completed",
            summary="replay" if not error else f"replay failed: {error}",
            failure_category=replay_failure_category(response_status),
            duration_ms=duration_ms,
        )
        return ReplayResponse(
            exchange_id=exchange.exchange_id,
            template_id=request.template_id,
            method=method,
            url=url,
            response_status=response_status,
            response_length=len(response_text) if response_text else None,
            duration_ms=duration_ms,
            response_headers=response_headers,
            response_preview=response_text[:800],
            assertion_results=assertion_results,
            error=error[:400],
        )
    @app.post(
        "/engagements/{engagement_id}/web-traffic/intruder:run",
        response_model=IntruderRun,
    )
    def run_web_traffic_intruder(
        engagement_id: str,
        request: IntruderRequest,
    ) -> IntruderRun:
        engagement = active_store.get_engagement(engagement_id)
        if engagement.demo_mode:
            raise ContractViolation("web traffic execution is disabled in demo mode")
        template = active_web_traffic_store.get_template(engagement_id, request.template_id)
        if template is None:
            raise ContractViolation("web traffic template not found")
        if not url_allowed_by_scope(
            template.url,
            allowed_roots=engagement.scope_snapshot.allowed_roots,
            denied_patterns=engagement.scope_snapshot.denied_patterns,
            proof_channels=engagement.scope_snapshot.proof_channels,
        ):
            raise ContractViolation("web traffic target is outside the approved scope")
        run = active_web_traffic_store.create_run(engagement_id, request)
        try:
            with httpx.Client(timeout=request.timeout_seconds, follow_redirects=True) as client:
                baseline, results, summary = run_intruder(
                    template,
                    insertion_point=request.insertion_point,
                    payloads=request.payloads,
                    match_conditions=request.match_conditions,
                    client=client,
                    timeout_seconds=request.timeout_seconds,
                    headers_override=_merge_browser_session_headers(
                        active_browser_session_store,
                        engagement_id,
                        template.url,
                        template.headers,
                    ),
                )
            completed = active_web_traffic_store.finish_run(
                run,
                baseline=baseline,
                results=results,
                status="completed",
                summary=summary,
            )
        except Exception as exc:  # noqa: BLE001 - intruder failures are observable
            completed = active_web_traffic_store.finish_run(
                run,
                baseline={},
                results=(),
                status="failed",
                summary=f"intruder failed: {type(exc).__name__}: {str(exc)[:400]}",
            )
        intelligence = intelligence_from_request(
            url=template.url,
            method=template.method,
            headers=template.headers,
            body=template.body,
            summary=f"intruder {completed.run_id} insertion_point={request.insertion_point}",
            failure_category="",
        )
        matched_count = sum(1 for result in completed.results if result.matched)
        exchange = HttpExchange(
            exchange_id=f"http_ex_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            task_id="",
            worker_kind="web_traffic_intruder",
            tool_id="http_intruder",
            target=template.url[:500],
            method=template.method,
            url=template.url[:800],
            status="completed" if completed.status == "completed" else "error",
            returncode=None,
            summary=f"intruder {len(completed.results)} payloads, {matched_count} matched",
            result_preview=f"run_id={completed.run_id} insertion_point={request.insertion_point}",
            intelligence=intelligence.model_dump(mode="json"),
        )
        http_exchange_store.record(exchange)
        _project_web_traffic_channel_attempt(
            active_channel_journal_store,
            engagement_id=engagement_id,
            channel_id=template.url.strip().lower(),
            label=template.url,
            target=template.url,
            attempt_id=f"attempt_{exchange.exchange_id}",
            tool_id="http_intruder",
            status="completed" if completed.status == "completed" else "failed",
            summary=(
                f"intruder {len(completed.results)} payloads, {matched_count} matched "
                f"({request.insertion_point})"
            ),
            failure_category="",
            duration_ms=0,
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="web_traffic.intruder_completed",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.web_traffic_event/1",
                "run_id": completed.run_id,
                "template_id": completed.template_id,
                "insertion_point": completed.insertion_point,
                "status": completed.status,
                "payload_count": len(completed.results),
                "matched_count": matched_count,
            },
        )
        return completed
    @app.get(
        "/engagements/{engagement_id}/web-traffic/intruder",
        response_model=IntruderListResponse,
    )
    def list_web_traffic_intruder_runs(engagement_id: str) -> IntruderListResponse:
        active_store.get_engagement(engagement_id)
        runs = tuple(
            run.model_dump(mode="json")
            for run in active_web_traffic_store.list_runs(engagement_id)
        )
        return IntruderListResponse(
            engagement_id=engagement_id,
            runs=runs,
            count=len(runs),
        )
    @app.get(
        "/engagements/{engagement_id}/web-traffic/intruder/{run_id}",
        response_model=IntruderRun,
    )
    def get_web_traffic_intruder_run(
        engagement_id: str,
        run_id: str,
    ) -> IntruderRun:
        active_store.get_engagement(engagement_id)
        run = active_web_traffic_store.get_run(engagement_id, run_id)
        if run is None:
            raise ContractViolation("intruder run not found")
        return run
