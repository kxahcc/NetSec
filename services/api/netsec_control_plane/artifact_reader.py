# -*- coding: utf-8 -*-
"""Bounded, workspace-scoped reader for tool stdout artifacts.

A neutral utility (it replaced the same helper that used to live inside the
deleted pattern-matching completion layer): callers that only need the first
few KB of a recorded probe output can read it here without loading whole files
or reaching outside the workspace ``artifacts/`` tree.
"""

from __future__ import annotations

from pathlib import Path

ARTIFACT_BYTES = 16384
_ARTIFACT_CACHE: dict[str, str] = {}


def artifact_stdout(uri: str) -> str:
    """First ``ARTIFACT_BYTES`` of an artifact under ``artifacts/`` (cached)."""

    key = str(uri or "")
    if not key or not key.endswith(".stdout.txt"):
        return ""
    if key in _ARTIFACT_CACHE:
        return _ARTIFACT_CACHE[key]
    try:
        path = Path(key)
        if not path.is_absolute():
            path = Path.cwd() / path
        resolved = path.resolve()
        root = Path.cwd().resolve()
        if not str(resolved).startswith(str(root / "artifacts")):
            _ARTIFACT_CACHE[key] = ""
            return ""
        text = resolved.read_bytes()[:ARTIFACT_BYTES].decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - best-effort artifact read
        text = ""
    _ARTIFACT_CACHE[key] = text
    return text
