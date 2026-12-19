from __future__ import annotations

import re
from typing import Any, Callable
from urllib.parse import unquote

from fastapi.responses import JSONResponse
from netsec_skill_service.registry import (
    reset_skill_user_overlay,
    set_skill_user_overlay,
)

from .app_helpers import _require_knowledge_document_service


def install_multitenant_auth_guard(
    app: Any,
    *,
    auth_backend: Any,
    active_store: Any,
    auth_exempt_path: Callable[[str], bool],
    runtime_getter: Callable[[], Any],
    locate_mission: Callable[..., tuple[str, Any, Any]],
    locate_conversation: Callable[..., tuple[str, Any, Any]],
    report_snapshot_by_id: Callable[[str], Any],
    knowledge_document_service: Any,
    knowledge_catalog_store: Any,
) -> None:
    engagement_path = re.compile(r"^/engagements/([^/]+)(?:/|$)")
    mission_path = re.compile(r"^/missions/([^/]+)(?:/|$)")
    conversation_path = re.compile(r"^/conversations/([^/]+)(?:/|$)")
    report_path = re.compile(r"^/reports/([^/]+)(?:/|$)")
    knowledge_document_path = re.compile(
        r"^/knowledge/documents/([^/]+)(?:/|$)"
    )
    knowledge_source_path = re.compile(r"^/knowledge/sources/([^/]+)(?:/|$)")

    @app.middleware("http")
    async def auth_guard(request: Any, call_next: Any) -> Any:
        path = request.url.path
        if auth_exempt_path(path):
            return await call_next(request)
        authorization = request.headers.get("authorization") or ""
        # EventSource/SSE cannot set an Authorization header, so streaming
        # endpoints may pass the token as a query parameter.
        if not authorization:
            token_param = request.query_params.get("access_token") or ""
            if token_param:
                authorization = f"Bearer {token_param}"
        try:
            current = auth_backend.resolve_bearer(authorization)
        except Exception:
            return JSONResponse(
                status_code=401,
                content={"detail": "authentication required"},
            )
        if str(getattr(current, "role", "") or "") == "admin":
            return await call_next(request)

        owner = str(getattr(current, "user_id", "") or "")
        denied = JSONResponse(
            status_code=404,
            content={"detail": "resource not found"},
        )

        def engagement_owner_ok(engagement_id: str) -> bool:
            try:
                record = active_store.get_engagement(engagement_id)
            except Exception:
                return False
            return record.owner_user_id == owner

        match = engagement_path.match(path)
        if match is not None and not engagement_owner_ok(
            unquote(match.group(1))
        ):
            return denied
        match = mission_path.match(path)
        if match is not None:
            try:
                engagement_id, _, _ = locate_mission(
                    unquote(match.group(1)),
                    runtime=runtime_getter(),
                )
            except Exception:
                return denied
            if not engagement_owner_ok(engagement_id):
                return denied
        match = conversation_path.match(path)
        if match is not None:
            try:
                engagement_id, _, _ = locate_conversation(
                    unquote(match.group(1)),
                    runtime=runtime_getter(),
                )
            except Exception:
                return denied
            if not engagement_owner_ok(engagement_id):
                return denied
        match = report_path.match(path)
        if match is not None:
            try:
                report = report_snapshot_by_id(unquote(match.group(1)))
            except Exception:
                return denied
            if not engagement_owner_ok(report.engagement_id):
                return denied

        def knowledge_owner_ok(source_owner: str) -> bool:
            return source_owner in {"global", owner}

        match = knowledge_document_path.match(path)
        if match is not None:
            try:
                document = _require_knowledge_document_service(
                    knowledge_document_service
                ).detail(unquote(match.group(1)))
            except Exception:
                return denied
            document_owner = str(
                (document.document.metadata or {}).get("owner") or "global"
            )
            if not knowledge_owner_ok(document_owner):
                return denied
        match = knowledge_source_path.match(path)
        if match is not None:
            try:
                loaded = knowledge_catalog_store.load_source(
                    unquote(match.group(1))
                )
            except Exception:
                return denied
            if not knowledge_owner_ok(str(loaded.source.owner or "global")):
                return denied

        # Non-admin requests see their private skills first; the global library
        # remains read-only and admin manages the global set.
        overlay_token = set_skill_user_overlay(owner)
        try:
            return await call_next(request)
        finally:
            reset_skill_user_overlay(overlay_token)
