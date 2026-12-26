from __future__ import annotations


class RuntimeV3Error(RuntimeError):
    """Base class for structured runtime failures."""


class ModelProtocolError(RuntimeV3Error):
    """The model response is structurally invalid but recoverable."""


class ProviderUnavailableError(RuntimeV3Error):
    """A model provider is temporarily unavailable."""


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


class PolicyBlockedError(RuntimeV3Error):
    """Platform policy rejected the proposed action."""


class ScopeDeniedError(RuntimeV3Error):
    """The target or endpoint is outside authorized scope."""


class RecoveryConflict(RuntimeV3Error):
    """A checkpoint or recovery cursor does not match durable events."""
