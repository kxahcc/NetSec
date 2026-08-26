from __future__ import annotations

from typing import Any

from .app_helpers import *  # noqa: F403,F405
from .app_models import *  # noqa: F403,F405


def register_settings_routes(
    app: Any,
) -> None:
    @app.get("/settings/report-config")
    def get_report_config() -> dict[str, Any]:
        return {"language": _load_report_language()}
    @app.put("/settings/report-config")
    def update_report_config(request: ReportConfigUpdateRequest) -> dict[str, Any]:
        _save_report_language(request.language)
        return {"language": _load_report_language()}
