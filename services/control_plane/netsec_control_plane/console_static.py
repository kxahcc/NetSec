"""Static Web console mounting without product-domain dependencies."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException


CONSOLE_ENTRY_PATHS: frozenset[str] = frozenset(
    {
        "agent",
        "professional",
        "projects",
        "project-tasks",
        "assets",
        "analytics",
        "reports",
        "mcp",
        "knowledge",
        "skills",
        "settings",
        "scope",
        "tasks",
        "runtime",
        "task-center",
        "host",
        "deeptest",
    }
)


class _ReactSpaStaticFiles(StaticFiles):
    """Serve the built React app and preserve client-side routes on reload."""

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
        if path == "index.html" or not Path(path).suffix:
            response.headers["Cache-Control"] = "no-cache, must-revalidate"
        elif response.status_code == 200 and re.search(
            r"-[A-Za-z0-9_-]{8,}\.(?:js|css)$",
            Path(path).name,
        ):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


def react_console_dist() -> Path:
    return Path(__file__).resolve().parents[3] / "apps" / "web" / "dist"


def _mount_operator_console(app: FastAPI) -> None:
    react_dist = react_console_dist()
    if (react_dist / "index.html").exists():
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


def _mount_console_entry_redirects(app: FastAPI) -> None:
    """Redirect console entry paths after every API route has been registered."""

    if not (react_console_dist() / "index.html").exists():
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

