from __future__ import annotations

from typing import Any
from .app_helpers import (
    _load_report_language,
    _save_report_language,
)
from .app_models import (
    ReportConfigUpdateRequest,
)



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
