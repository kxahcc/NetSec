"""Stable top-level workspace ownership for Runtime V3 tasks."""

from __future__ import annotations

from pathlib import Path


WORKSPACE_DIRECTORIES: tuple[str, ...] = (
    "inputs",
    "work",
    "artifacts",
    "reports",
)


def prepare_workspace_layout(workspace: Path) -> tuple[str, ...]:
    """Create the standard task workspace directories without following symlinks."""

    root = Path(workspace).resolve()
    root.mkdir(parents=True, exist_ok=True)
    for name in WORKSPACE_DIRECTORIES:
        candidate = root / name
        if candidate.is_symlink():
            raise RuntimeError(
                f"workspace directory cannot be a symlink: {name}"
            )
        if candidate.exists() and not candidate.is_dir():
            raise RuntimeError(
                f"workspace layout path is not a directory: {name}"
            )
        candidate.mkdir(exist_ok=True)
        if not candidate.resolve().is_relative_to(root):
            raise RuntimeError(
                f"workspace layout directory escaped the task workspace: {name}"
            )
    return WORKSPACE_DIRECTORIES


__all__ = ["WORKSPACE_DIRECTORIES", "prepare_workspace_layout"]
