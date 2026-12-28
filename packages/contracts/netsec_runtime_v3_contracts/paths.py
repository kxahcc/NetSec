"""Stable resource-root discovery for source, portable and wheel installations."""

from __future__ import annotations

import os
import sys
import sysconfig
from pathlib import Path


_MARKER = Path("configs") / "runtime-v3" / "environment-profiles.yaml"


def _is_project_root(path: Path) -> bool:
    return (path / _MARKER).is_file()


def _root_candidates(anchor: str | Path | None = None) -> tuple[Path, ...]:
    candidates: list[Path] = []
    if anchor is not None:
        candidates.append(Path(anchor))
    candidates.extend((Path(__file__), Path.cwd()))
    seen: set[Path] = set()
    expanded: list[Path] = []
    for candidate in candidates:
        try:
            resolved = candidate.expanduser().resolve()
        except OSError:
            continue
        start = resolved if resolved.is_dir() else resolved.parent
        for item in (start, *start.parents):
            if item not in seen:
                seen.add(item)
                expanded.append(item)
    for key in ("data", "purelib", "platlib"):
        try:
            item = Path(sysconfig.get_path(key)).resolve()
        except (KeyError, OSError):
            continue
        for candidate in (item, *item.parents):
            if candidate not in seen:
                seen.add(candidate)
                expanded.append(candidate)
    for candidate in (Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve()):
        if candidate not in seen:
            seen.add(candidate)
            expanded.append(candidate)
    return tuple(expanded)


def discover_project_root(anchor: str | Path | None = None) -> Path:
    """Find the directory containing Runtime V3 configs and optional Web assets."""

    explicit = str(os.environ.get("NETSEC_PROJECT_ROOT") or "").strip()
    if explicit:
        return Path(explicit).expanduser().resolve()
    candidates = _root_candidates(anchor)
    for candidate in candidates:
        if _is_project_root(candidate):
            return candidate
    for candidate in candidates:
        if (candidate / "configs" / "runtime-v3").is_dir():
            return candidate
    return Path.cwd().resolve()


__all__ = ["discover_project_root"]
