from __future__ import annotations

from typing import Any

from fastapi.responses import JSONResponse

from .control_plane_errors import ControlPlaneContractError


def install_exception_handlers(app: Any) -> None:
    @app.exception_handler(ControlPlaneContractError)
    async def control_plane_contract_handler(
        _: Any,
        exc: ControlPlaneContractError,
    ) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
