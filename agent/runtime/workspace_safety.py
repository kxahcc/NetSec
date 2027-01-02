"""Core-owned bounded workspace path resolution."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agent.kernel.arguments import CapabilityArgumentError


WORKSPACE_PATH_ERROR = (
    "path is outside the workspace; use a workspace-relative path without "
    "'..' traversal, or an absolute path that resolves inside the task workspace"
)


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
        raise CapabilityArgumentError(WORKSPACE_PATH_ERROR) from exc
    return resolved


__all__ = ["WORKSPACE_PATH_ERROR", "workspace_path"]
