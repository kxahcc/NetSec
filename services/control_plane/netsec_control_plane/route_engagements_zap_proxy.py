from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from typing import Any
from pydantic import BaseModel, Field
from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .web_traffic import (
    url_allowed_by_scope,
)
from .evidence_diff import (
    EvidenceDiffCompareRequest,
    EvidenceDiffRecheckRequest,
    compare_response_snapshots,
    recheck_artifact,
)
from .zap_bridge import (
    ZapFindingsRequest,
    ZapScanRequest,
    normalize_zap_alerts,
    wait_hint,
    zap_scan_id,
    zap_status_percent,
)
from .proxy_bridge import (
    ProxyActionRequest,
    ProxySession,
    ProxyStartRequest,
    send_raw_tcp,
)
from .app_helpers import (
    _record_zap_scan_exchange,
)


class TcpSendRawRequest(BaseModel):
    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    target: str = Field(min_length=1, max_length=2048)
    data: str = Field(default="", max_length=8192)




def register_engagement_zap_proxy_routes(
    app: Any,
    *,
    _zap_client: Any,
    active_channel_journal_store: Any,
    active_proxy_session_store: Any,
    active_store: Any,
    http_exchange_store: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/zap:status")
    def zap_status(engagement_id: str) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        client, error = _zap_client()
        if client is None:
            raise ContractViolation(error)
        return client.status()
    @app.post("/engagements/{engagement_id}/zap:spider")
    def zap_spider(
        engagement_id: str,
        request: ZapScanRequest,
    ) -> dict[str, Any]:
        engagement = active_store.get_engagement(engagement_id)
        if engagement.demo_mode:
            raise ContractViolation("ZAP execution is disabled in demo mode")
        if not url_allowed_by_scope(
            request.url,
            allowed_roots=engagement.scope_snapshot.allowed_roots,
            denied_patterns=engagement.scope_snapshot.denied_patterns,
            proof_channels=engagement.scope_snapshot.proof_channels,
        ):
            raise ContractViolation("ZAP spider target is outside the approved scope")
        client, error = _zap_client()
        if client is None:
            raise ContractViolation(error)
        payload = client.spider(request.url, max_depth=request.max_depth)
        _record_zap_scan_exchange(
            active_channel_journal_store,
            http_exchange_store,
            engagement_id=engagement_id,
            url=request.url,
            tool_id="zap_spider",
            payload=payload,
            label=f"zap spider {request.url}",
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="zap.spider_started",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.zap_event/1",
                "url": request.url,
                "scan_id": zap_scan_id(payload, kind="spider"),
                "ok": payload.get("ok", False),
            },
        )
        return payload
    @app.post("/engagements/{engagement_id}/zap:active-scan")
    def zap_active_scan(
        engagement_id: str,
        request: ZapScanRequest,
    ) -> dict[str, Any]:
        engagement = active_store.get_engagement(engagement_id)
        if engagement.demo_mode:
            raise ContractViolation("ZAP execution is disabled in demo mode")
        if not url_allowed_by_scope(
            request.url,
            allowed_roots=engagement.scope_snapshot.allowed_roots,
            denied_patterns=engagement.scope_snapshot.denied_patterns,
            proof_channels=engagement.scope_snapshot.proof_channels,
        ):
            raise ContractViolation("ZAP active-scan target is outside the approved scope")
        client, error = _zap_client()
        if client is None:
            raise ContractViolation(error)
        payload = client.active_scan(request.url)
        _record_zap_scan_exchange(
            active_channel_journal_store,
            http_exchange_store,
            engagement_id=engagement_id,
            url=request.url,
            tool_id="zap_active_scan",
            payload=payload,
            label=f"zap active scan {request.url}",
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="zap.active_scan_started",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.zap_event/1",
                "url": request.url,
                "scan_id": zap_scan_id(payload, kind="ascan"),
                "ok": payload.get("ok", False),
            },
        )
        return payload
    @app.get("/engagements/{engagement_id}/zap:scan-status")
    def zap_scan_status(
        engagement_id: str,
        scan_id: str = Query(min_length=1, max_length=120),
        kind: str = Query(default="spider", pattern="^(spider|ascan)$"),
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        client, error = _zap_client()
        if client is None:
            raise ContractViolation(error)
        payload = client.scan_status(scan_id, kind=kind)
        return {
            **payload,
            "scan_id": scan_id,
            "kind": kind,
            "percent": zap_status_percent(payload, kind=kind),
            "poll_interval_seconds": wait_hint(payload, kind=kind),
        }
    @app.post("/engagements/{engagement_id}/zap:findings")
    def zap_findings(
        engagement_id: str,
        request: ZapFindingsRequest,
    ) -> dict[str, Any]:
        engagement = active_store.get_engagement(engagement_id)
        if request.base_url and not url_allowed_by_scope(
            request.base_url,
            allowed_roots=engagement.scope_snapshot.allowed_roots,
            denied_patterns=engagement.scope_snapshot.denied_patterns,
            proof_channels=engagement.scope_snapshot.proof_channels,
        ):
            raise ContractViolation("ZAP findings base URL is outside the approved scope")
        client, error = _zap_client()
        if client is None:
            raise ContractViolation(error)
        payload = client.findings(base_url=request.base_url)
        alerts = normalize_zap_alerts(payload)
        return {
            "ok": payload.get("ok", False),
            "alert_count": len(alerts),
            "alerts": alerts,
            "source": "zap",
        }
    @app.post(
        "/engagements/{engagement_id}/proxy:start",
        response_model=ProxySession,
    )
    def proxy_session_start(
        engagement_id: str,
        request: ProxyStartRequest,
    ) -> ProxySession:
        engagement = active_store.get_engagement(engagement_id)
        if engagement.demo_mode:
            raise ContractViolation("proxy sessions are disabled in demo mode")
        if request.kind == "forward" and request.target:
            host = str(request.target).split(":")[0]
            if not url_allowed_by_scope(
                f"http://{host}/",
                allowed_roots=engagement.scope_snapshot.allowed_roots,
                denied_patterns=engagement.scope_snapshot.denied_patterns,
                proof_channels=engagement.scope_snapshot.proof_channels,
            ):
                raise ContractViolation("forward target is outside the approved scope")
        try:
            session = active_proxy_session_store.start(engagement_id, request)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="proxy_session.started",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.proxy_session_event/1",
                "session_id": session.session_id,
                "kind": session.kind,
                "listen_port": session.listen_port,
                "target": session.target,
            },
        )
        return session
    @app.get(
        "/engagements/{engagement_id}/proxy:status",
        response_model=ProxySession,
    )
    def proxy_session_status(
        engagement_id: str,
        session_id: str = Query(min_length=1, max_length=200),
    ) -> ProxySession:
        active_store.get_engagement(engagement_id)
        session = active_proxy_session_store.status(engagement_id, session_id)
        if session is None:
            raise ContractViolation("proxy session not found")
        return session
    @app.post(
        "/engagements/{engagement_id}/proxy:stop",
        response_model=ProxySession,
    )
    def proxy_session_stop(
        engagement_id: str,
        request: ProxyActionRequest,
    ) -> ProxySession:
        active_store.get_engagement(engagement_id)
        session = active_proxy_session_store.stop(engagement_id, request.session_id)
        if session is None:
            raise ContractViolation("proxy session not found")
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="proxy_session.stopped",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.proxy_session_event/1",
                "session_id": session.session_id,
            },
        )
        return session
    @app.post("/engagements/{engagement_id}/proxy:send-raw")
    def proxy_send_raw(
        engagement_id: str,
        request: TcpSendRawRequest,
    ) -> dict[str, Any]:
        engagement = active_store.get_engagement(engagement_id)
        if engagement.demo_mode:
            raise ContractViolation("raw TCP send is disabled in demo mode")
        if request.target:
            host = str(request.target).split(":")[0]
            if not url_allowed_by_scope(
                f"http://{host}/",
                allowed_roots=engagement.scope_snapshot.allowed_roots,
                denied_patterns=engagement.scope_snapshot.denied_patterns,
                proof_channels=engagement.scope_snapshot.proof_channels,
            ):
                raise ContractViolation("send target is outside the approved scope")
        result = send_raw_tcp(
            target=request.target,
            data=request.data,
            timeout_seconds=5.0,
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="proxy_send_raw.completed",
            actor=request.actor_id,
            payload={"target": request.target, "status": result.get("status")},
        )
        return result
    @app.post("/engagements/{engagement_id}/evidence-diff:compare")
    def compare_evidence_diff(
        engagement_id: str,
        request: EvidenceDiffCompareRequest,
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        result = compare_response_snapshots(
            request.baseline,
            request.candidate,
            markers=request.markers,
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="evidence_diff.compared",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.evidence_diff/1",
                "differential": result["differential"],
                "status_changed": result["status"]["changed"],
                "length_changed": result["length"]["changed"],
                "body_similarity": result["body_similarity"],
                "marker_changed": result["marker_changed"],
            },
        )
        return result
    @app.post("/engagements/{engagement_id}/evidence-diff:recheck")
    def recheck_evidence_artifact(
        engagement_id: str,
        request: EvidenceDiffRecheckRequest,
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        result = recheck_artifact(
            request.artifact_uri,
            expected_sha256=request.expected_sha256,
            expected_markers=request.expected_markers,
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="evidence_diff.rechecked",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.evidence_diff/1",
                "artifact_uri": request.artifact_uri,
                "ok": result["ok"],
                "reason": result.get("reason") or "",
                "hash_ok": result.get("hash_ok"),
                "markers_ok": result.get("markers_ok"),
            },
        )
        return result
