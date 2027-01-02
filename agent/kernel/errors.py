from __future__ import annotations


class RuntimeV3Error(RuntimeError):
    """Base class for structured runtime failures."""


class ModelProtocolError(RuntimeV3Error):
    """The model response is structurally invalid but recoverable."""


class ProviderUnavailableError(RuntimeV3Error):
    """A model provider is temporarily unavailable."""

    def __init__(
        self,
        message: str = "provider unavailable",
        *,
        retryable: bool = True,
        status_code: int | None = None,
        retry_after_seconds: float | None = None,
        failure_kind: str = "transient",
        provider_identity: str = "",
        model_identity: str = "",
    ) -> None:
        super().__init__(message)
        self.retryable = bool(retryable)
        self.status_code = status_code
        self.retry_after_seconds = retry_after_seconds
        self.failure_kind = str(failure_kind or ("transient" if retryable else "provider"))
        self.provider_identity = str(provider_identity or "")
        self.model_identity = str(model_identity or "")

    def failure_details(self) -> dict[str, object]:
        return {
            "retryable": self.retryable,
            "status_code": self.status_code,
            "retry_after_seconds": self.retry_after_seconds,
            "failure_kind": self.failure_kind,
            "provider_identity": self.provider_identity,
            "model_identity": self.model_identity,
        }


class DeadlineExceededError(RuntimeV3Error):
    """The configured wall-time or operation deadline was exceeded."""


class ModelBudgetExhaustedError(RuntimeV3Error):
    """The remaining budget cannot fund one bounded model invocation."""


class ToolTimeoutError(RuntimeV3Error):
    """A tool exceeded its execution deadline."""

    def __init__(
        self,
        message: str = "tool timed out",
        *,
        stdout: str = "",
        stderr: str = "",
        stdout_truncated: bool = False,
        stderr_truncated: bool = False,
    ) -> None:
        super().__init__(message)
        self.stdout = str(stdout or "")
        self.stderr = str(stderr or "")
        self.stdout_truncated = bool(stdout_truncated)
        self.stderr_truncated = bool(stderr_truncated)


class ToolArtifactPersistenceError(RuntimeV3Error):
    """A successful tool result could not be durably published."""

    def __init__(
        self,
        message: str,
        *,
        side_effect_possible: bool,
    ) -> None:
        super().__init__(message)
        self.side_effect_possible = bool(side_effect_possible)


class PolicyBlockedError(RuntimeV3Error):
    """Platform policy rejected the proposed action."""


class ScopeDeniedError(RuntimeV3Error):
    """The target or endpoint is outside authorized scope."""


class RecoveryConflict(RuntimeV3Error):
    """A checkpoint or recovery cursor does not match durable events."""


class TraceCaptureError(RuntimeV3Error):
    """A paid model exchange could not be durably recorded before/after call."""
