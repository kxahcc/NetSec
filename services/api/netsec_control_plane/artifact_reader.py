# -*- coding: utf-8 -*-
"""Bounded, workspace-scoped reader for tool stdout artifacts.

A neutral utility (it replaced the same helper that used to live inside the
deleted pattern-matching completion layer): callers that only need the first
few KB of a recorded probe output can read it here without loading whole files
or reaching outside the workspace ``artifacts/`` tree.
"""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
import threading

ARTIFACT_BYTES = 16384
_ARTIFACT_CACHE: OrderedDict[str, str] = OrderedDict()
_ARTIFACT_CACHE_LIMIT = 256
_ARTIFACT_CACHE_CHAR_LIMIT = ARTIFACT_BYTES * _ARTIFACT_CACHE_LIMIT
_ARTIFACT_CACHE_CHARS = 0
_ARTIFACT_CACHE_LOCK = threading.RLock()


def _cache_get(key: str) -> str | None:
    with _ARTIFACT_CACHE_LOCK:
        value = _ARTIFACT_CACHE.get(key)
        if value is not None:
            _ARTIFACT_CACHE.move_to_end(key)
        return value


def _cache_put(key: str, value: str) -> None:
    global _ARTIFACT_CACHE_CHARS
    with _ARTIFACT_CACHE_LOCK:
        previous = _ARTIFACT_CACHE.pop(key, None)
        if previous is not None:
            _ARTIFACT_CACHE_CHARS -= len(previous)
        _ARTIFACT_CACHE[key] = value
        _ARTIFACT_CACHE_CHARS += len(value)
        while _ARTIFACT_CACHE and (
            len(_ARTIFACT_CACHE) > _ARTIFACT_CACHE_LIMIT
            or _ARTIFACT_CACHE_CHARS > _ARTIFACT_CACHE_CHAR_LIMIT
        ):
            _old_key, old_value = _ARTIFACT_CACHE.popitem(last=False)
            _ARTIFACT_CACHE_CHARS -= len(old_value)


def artifact_stdout(uri: str) -> str:
    """First ``ARTIFACT_BYTES`` of an artifact under ``artifacts/`` (cached)."""

    key = str(uri or "")
    if not key or not key.endswith(".stdout.txt"):
        return ""
    cached = _cache_get(key)
    if cached is not None:
        return cached
    try:
        path = Path(key)
        if not path.is_absolute():
            path = Path.cwd() / path
        resolved = path.resolve()
        root = Path.cwd().resolve()
        if not str(resolved).startswith(str(root / "artifacts")):
            _cache_put(key, "")
            return ""
        text = resolved.read_bytes()[:ARTIFACT_BYTES].decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - best-effort artifact read
        text = ""
    _cache_put(key, text)
    return text
