"""Core-owned bounded workspace path resolution."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agent.kernel.arguments import CapabilityArgumentError


def workspace_path(
    workspace: Path,
    value: Any,
    *,
    required: bool = True,
) -> Path | None:
    raw = str(value or "").strip()
    if not raw:
        if required:
            raise CapabilityArgumentError("path is required")
        return None
    root = workspace.resolve()
    normalized = raw.replace("\\", "/")
    if normalized.startswith("/workspace/"):
        normalized = normalized.split("/workspace/", 1)[1]
    candidate = Path(normalized)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise CapabilityArgumentError("path is outside the task workspace") from exc
    return resolved


__all__ = ["workspace_path"]
