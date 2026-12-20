"""Authentication and tenant ownership guard for the V3 product API."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from netsec_skill_service.registry import (
    reset_skill_user_overlay,
    set_skill_user_overlay,
)


def _require_document_service(service: Any) -> Any:
    if service is None:
        raise StarletteHTTPException(
            status_code=503,
            detail="SQL-backed knowledge document storage is unavailable.",
        )
    return service


def install_multitenant_auth_guard(
    app: Any,
    *,
    auth_backend: Any,
    product_store: Any,
    auth_exempt_path: Callable[[str], bool],
    knowledge_document_service: Any,
    knowledge_catalog_store: Any,
) -> None:
    project_path = re.compile(r"^/runtime-v3/projects/([^/]+)(?:/|$)")
    knowledge_document_path = re.compile(
        r"^/knowledge/documents/([^/]+)(?:/|$)"
    )
    knowledge_source_path = re.compile(
        r"^/knowledge/sources/([^/]+)(?:/|$)"
    )

    @app.middleware("http")
    async def auth_guard(request: Any, call_next: Any) -> Any:
        path = request.url.path
        if auth_exempt_path(path):
            return await call_next(request)
        authorization = request.headers.get("authorization") or ""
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
        if current is None:
            return JSONResponse(
                status_code=401,
                content={"detail": "authentication required"},
            )
        request.state.current_user = current
        if str(getattr(current, "role", "") or "") == "admin":
            return await call_next(request)

        owner = str(getattr(current, "user_id", "") or "")
        denied = JSONResponse(
            status_code=404,
            content={"detail": "resource not found"},
        )

        match = project_path.match(path)
        if match is not None:
            try:
                project = product_store.get_project(unquote(match.group(1)))
            except (KeyError, ValueError):
                return denied
            if project.owner_user_id != owner:
                return denied

        def source_owner_ok(source_owner: str) -> bool:
            return source_owner in {"global", owner}

        match = knowledge_document_path.match(path)
        if match is not None:
            try:
                document = _require_document_service(
                    knowledge_document_service
                ).detail(unquote(match.group(1)))
            except Exception:
                return denied
            document_owner = str(
                (document.document.metadata or {}).get("owner") or "global"
            )
            if not source_owner_ok(document_owner):
                return denied

        match = knowledge_source_path.match(path)
        if match is not None:
            try:
                loaded = knowledge_catalog_store.load_source(
                    unquote(match.group(1))
                )
            except Exception:
                return denied
            if not source_owner_ok(str(loaded.source.owner or "global")):
                return denied

        overlay_token = set_skill_user_overlay(owner)
        try:
            return await call_next(request)
        finally:
            reset_skill_user_overlay(overlay_token)
