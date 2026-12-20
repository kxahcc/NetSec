"""Typed business errors for assessment and admission operations."""

from __future__ import annotations

from typing import Any


class AssessmentOperationError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        status_code: int = 400,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = dict(details or {})
        self.status_code = status_code


class AssessmentConflictError(AssessmentOperationError):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            code,
            message,
            details=details,
            status_code=409,
        )
