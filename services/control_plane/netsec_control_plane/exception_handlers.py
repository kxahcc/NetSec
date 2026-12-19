from __future__ import annotations

from typing import Any

from fastapi.responses import JSONResponse
from netsec_v2_contracts import ContractViolation


def install_exception_handlers(app: Any) -> None:
    @app.exception_handler(ContractViolation)
    async def contract_violation_handler(
        _: Any,
        exc: ContractViolation,
    ) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
