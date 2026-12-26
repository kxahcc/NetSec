"""Runtime error type shared by MCP probe helpers."""

from __future__ import annotations


class MCPProbeRuntimeError(RuntimeError):
    def __init__(
        self,
        summary: str,
        *,
        check_id: str = "runtime_probe",
        remediation: str = "Verify the connector command/URL and retry the read-only probe.",
        initialized: bool = False,
        blocked: bool = False,
    ) -> None:
        super().__init__(summary)
        self.summary = summary
        self.check_id = check_id
        self.remediation = remediation
        self.initialized = initialized
        self.blocked = blocked


__all__ = ["MCPProbeRuntimeError"]
