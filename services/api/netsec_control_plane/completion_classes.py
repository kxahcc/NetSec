# -*- coding: utf-8 -*-
"""The single loader for "how class X is recognised".

`configs/completion-classes.yaml` is the only place that describes a
completion class: its catalog metadata (category/CWE/risk/title), the
self-proving readback patterns, the probe verdict markers, the URL shapes and
the probe template.  Every consumer imports the tables built here instead of
keeping a private copy, because the previous four copies drifted: the YAML and
a byte-equal code tuple, `probe_specs.CLASS_PROBE_SPECS`, the verdict-marker
dict and `capability_probe_executor._CLASS_URL_PATTERNS` all claimed to know
the same thing.

Authority note: a readback hit yields a **candidate with evidence refs**.
Confirmation belongs to Evidence Judge / the Host proof levels; nothing in this
table may mark a finding verified.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

CLASSES_PATH = Path("configs/completion-classes.yaml")
SCHEMA_VERSION = "netsec.completion_classes/1"

# Executor implementations that exist in code.  A class without one is
# guidance-only: the model probes it, the deterministic pass does not pretend to.
BUILTIN_EXECUTORS = frozenset({"weak_session", "dom_xss", "setup_unauth"})

_cache: dict[str, Any] = {"stamp": None, "classes": {}}


def _stamp() -> tuple[int, int]:
    try:
        stat = CLASSES_PATH.stat()
    except OSError:
        return (0, 0)
    return (int(stat.st_mtime_ns), int(stat.st_size))


def load_completion_classes(*, force: bool = False) -> dict[str, dict[str, Any]]:
    """Parsed class table, refreshed when the file changes."""

    stamp = _stamp()
    if not force and stamp == _cache["stamp"]:
        return _cache["classes"]
    try:
        raw = yaml.safe_load(CLASSES_PATH.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001 - a broken file must not break startup
        raw = {}
    classes = raw.get("classes") if isinstance(raw, dict) else None
    parsed: dict[str, dict[str, Any]] = {}
    for key, spec in (classes or {}).items():
        if isinstance(spec, dict):
            parsed[str(key)] = dict(spec)
    _cache["stamp"] = stamp
    _cache["classes"] = parsed
    return parsed


def _compiled(patterns: Any) -> tuple[re.Pattern[str], ...]:
    out: list[re.Pattern[str]] = []
    for pattern in patterns or ():
        text = str(pattern).strip()
        if not text:
            continue
        try:
            out.append(re.compile(text, re.I))
        except re.error:
            continue
    return tuple(out)


def _strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, (list, tuple)):
        return tuple(str(item) for item in value if str(item).strip())
    return ()


def readback_specs() -> tuple[dict[str, Any], ...]:
    """Rows for the completion layer (patterns + catalog metadata)."""

    rows: list[dict[str, Any]] = []
    for key, spec in load_completion_classes().items():
        patterns = _compiled(spec.get("readback"))
        if not patterns:
            continue
        rows.append(
            {
                "signal": key,
                "patterns": patterns,
                "url_hint": _strings(spec.get("url_hint")),
                "category": str(spec.get("category") or key),
                "cwe": str(spec.get("cwe") or ""),
                "risk_level": str(spec.get("risk_level") or "info"),
                "param": str(spec.get("param") or ""),
                "method": str(spec.get("method") or "GET"),
                "title": str(spec.get("title") or key),
                "impact": str(spec.get("impact") or ""),
                "remediation": str(spec.get("remediation") or ""),
                "payload_required": bool(spec.get("payload_required")),
            }
        )
    return tuple(rows)


def verdict_markers() -> dict[str, str]:
    """marker -> class, from every class's ``verdict_markers``."""

    markers: dict[str, str] = {}
    for key, spec in load_completion_classes().items():
        for marker in _strings(spec.get("verdict_markers")):
            markers.setdefault(marker, key)
    return markers


def probe_specs() -> dict[str, dict[str, Any]]:
    """Rows for ``probe_specs.CLASS_PROBE_SPECS`` (guidance + executors)."""

    rows: dict[str, dict[str, Any]] = {}
    for key, spec in load_completion_classes().items():
        executor_class = str(spec.get("executor_class") or "").strip()
        rows[key] = {
            "category": str(spec.get("category") or key),
            "cwe": str(spec.get("cwe") or ""),
            "risk_level": str(spec.get("risk_level") or "info"),
            "param": str(spec.get("param") or ""),
            "method": str(spec.get("method") or "GET"),
            "title": str(spec.get("title") or key),
            "impact": str(spec.get("impact") or ""),
            "remediation": str(spec.get("remediation") or ""),
            "probe_template": str(spec.get("probe_template") or ""),
            "verdict_markers": _strings(spec.get("verdict_markers")),
            "raw_patterns": _compiled(spec.get("readback")),
            "url_hint": _strings(spec.get("url_hint")),
            **({"executor_class": executor_class} if executor_class in BUILTIN_EXECUTORS else {}),
        }
    return rows


def url_patterns() -> dict[str, re.Pattern[str]]:
    """class -> URL shape regex, for the capability-probe URL discovery."""

    out: dict[str, re.Pattern[str]] = {}
    for key, spec in load_completion_classes().items():
        compiled = _compiled(spec.get("url_patterns"))
        if compiled:
            out[key] = compiled[0]
    return out


def payload_required_classes() -> frozenset[str]:
    return frozenset(
        key
        for key, spec in load_completion_classes().items()
        if bool(spec.get("payload_required"))
    )


def executable_classes() -> frozenset[str]:
    return frozenset(
        key
        for key, spec in load_completion_classes().items()
        if str(spec.get("executor_class") or "").strip() in BUILTIN_EXECUTORS
    )
