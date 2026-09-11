from __future__ import annotations

from netsec_web_intel_agent import (
    LocalPassiveCommandRunner,
    LocalWebSurfaceCommandRunner,
)

from typing import Any
from .app_models import (
    PassiveToolAvailabilityResponse,
    WebSurfaceToolAvailabilityResponse,
)



def register_web_intel_routes(
    app: Any,
) -> None:
    @app.get("/web-intel/passive-discovery/tools", response_model=PassiveToolAvailabilityResponse)
    def inspect_passive_discovery_tools() -> PassiveToolAvailabilityResponse:
        return PassiveToolAvailabilityResponse(tools=LocalPassiveCommandRunner().inspect_tools())
    @app.get("/web-intel/web-surface/tools", response_model=WebSurfaceToolAvailabilityResponse)
    def inspect_web_surface_tools() -> WebSurfaceToolAvailabilityResponse:
        return WebSurfaceToolAvailabilityResponse(tools=LocalWebSurfaceCommandRunner().inspect_tools())
