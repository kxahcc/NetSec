"""Console static assets, artifact previews and console entry routing."""

from __future__ import annotations

import contextlib
import importlib.util
import re
from pathlib import Path
from typing import Any
from fastapi import FastAPI, Query
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from .flow_eval import FlowEvalRequest, FlowEvalResponse, run_flow_eval_scenario
from .store import (
    EngagementRecord,
)


@contextlib.contextmanager
class _ReactSpaStaticFiles(StaticFiles):
    """Serve the React build while preserving client-side routes on reload."""

    async def get_response(self, path: str, scope: dict[str, Any]):
        try:
            response = await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if exc.status_code == 404 and not Path(path).suffix:
                response = await super().get_response("index.html", scope)
                response.headers["Cache-Control"] = "no-cache, must-revalidate"
                return response
            raise
        if response.status_code == 404 and not Path(path).suffix:
            response = await super().get_response("index.html", scope)
            response.headers["Cache-Control"] = "no-cache, must-revalidate"
            return response
        # Hashed JS/CSS assets may be cached aggressively, but the HTML entry
        # point must always be revalidated.  Otherwise a deploy can leave the
        # browser with an old manifest that references chunks already removed
        # from the server, producing a dynamic-import failure on navigation.
        if path == "index.html" or not Path(path).suffix:
            response.headers["Cache-Control"] = "no-cache, must-revalidate"
        elif response.status_code == 200 and re.search(
            r"-[A-Za-z0-9_-]{8,}\.(?:js|css)$",
            Path(path).name,
        ):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


def _mount_operator_console(app: FastAPI) -> None:
    _mount_artifact_preview(app)
    react_dist = _react_console_dist()
    if _react_console_index().exists():
        app.mount(
            "/app",
            _ReactSpaStaticFiles(directory=react_dist, html=True),
            name="react_operator_console",
        )
        return

    @app.get("/app/", include_in_schema=False, response_class=PlainTextResponse)
    def react_console_build_required() -> PlainTextResponse:
        return PlainTextResponse(
            "NetSec Agent Web build is missing. Run `npm ci && npm run build` in apps/web, then restart the control plane.\n"
            "NetSec Agent Web 构建产物不存在。请在 apps/web 执行 `npm ci && npm run build`，然后重启控制面。",
            status_code=503,
        )


CONSOLE_ENTRY_PATHS: frozenset[str] = frozenset(
    {
        "agent",
        "scope",
        "tasks",
        "assets",
        "host",
        "deeptest",
        "reports",
        "knowledge",
        "skills",
        "settings",
    }
)


def _mount_console_entry_redirects(app: FastAPI) -> None:
    """Send the console's own paths to the mount that serves it.

    Registered last, after every API route, so a real endpoint can never be shadowed: this
    only runs for a path nothing else claimed, and only one whose first segment is a console
    page.  Anything else still 404s as JSON.
    """

    if not _react_console_index().exists():
        return

    @app.get("/{entry:path}", include_in_schema=False)
    def console_entry(entry: str) -> RedirectResponse:
        head = entry.split("/", 1)[0].strip("/")
        if head in CONSOLE_ENTRY_PATHS:
            rest = entry.lstrip("/")
            return RedirectResponse(
                f"/app/{rest}" if rest else "/app/", status_code=307
            )
        raise StarletteHTTPException(status_code=404, detail="Not Found")


_ARTIFACT_PREVIEW_MEDIA = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
}


_ARTIFACT_PREVIEW_ROOTS = ("artifacts", "runtime/evidence", "evidence")


_ARTIFACT_PREVIEW_MAX_BYTES = 12 * 1024 * 1024


def _artifact_preview_candidate(workspace_root: Path, uri: str) -> Path | None:
    cleaned = str(uri or "").strip().lstrip("/")
    if not cleaned:
        return None
    parts = Path(cleaned).parts
    if any(part in {"..", "~"} for part in parts):
        return None
    try:
        candidate = (workspace_root / cleaned).resolve()
    except OSError:
        return None
    for root in _ARTIFACT_PREVIEW_ROOTS:
        try:
            root_path = (workspace_root / root).resolve()
        except OSError:
            continue
        if candidate == root_path or root_path in candidate.parents:
            return candidate
    return None


def _mount_artifact_preview(app: FastAPI) -> None:
    """Serve evidence screenshots so the console can render them inline.

    Read-only, allow-listed by extension and confined to the workspace artifact
    and evidence roots; everything else 404s without confirming existence.
    """
    workspace_root = Path(__file__).resolve().parents[3]

    @app.get("/artifacts:raw", include_in_schema=False)
    def artifact_raw(uri: str = Query("", max_length=1024)) -> FileResponse:
        path = _artifact_preview_candidate(workspace_root, uri)
        media_type = _ARTIFACT_PREVIEW_MEDIA.get(path.suffix.lower()) if path else None
        if path is None or media_type is None or not path.is_file():
            raise StarletteHTTPException(
                status_code=404, detail="artifact preview not available"
            )
        try:
            if path.stat().st_size > _ARTIFACT_PREVIEW_MAX_BYTES:
                raise StarletteHTTPException(
                    status_code=413, detail="artifact too large to preview"
                )
        except OSError as exc:
            raise StarletteHTTPException(
                status_code=404, detail="artifact preview not available"
            ) from exc
        return FileResponse(
            path,
            media_type=media_type,
            headers={"Cache-Control": "private, max-age=300"},
        )


def _react_console_dist() -> Path:
    return Path(__file__).resolve().parents[3] / "apps" / "web" / "dist"


def _react_console_index() -> Path:
    return _react_console_dist() / "index.html"


def _websocket_transport_supported() -> bool:
    return (
        importlib.util.find_spec("websockets") is not None
        or importlib.util.find_spec("wsproto") is not None
    )


def _offline_eval_for_engagement(
    engagement: EngagementRecord,
) -> FlowEvalResponse | None:
    root = _first_domain_like_root(engagement.scope_snapshot.allowed_roots)
    if not root:
        return None
    return run_flow_eval_scenario(
        FlowEvalRequest(
            engagement_id=f"{engagement.engagement_id}_conformance_eval",
            root_domain=root,
            risk_mode=engagement.scope_snapshot.risk_mode,
        )
    )


def _first_domain_like_root(allowed_roots: tuple[str, ...]) -> str:
    for root in allowed_roots:
        value = str(root or "").strip()
        if not value:
            continue
        if "/" in value or value.upper().startswith("AS"):
            continue
        return value
    return ""
