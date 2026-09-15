"""Loader for the single hint vocabulary (design review 09 §4.1, action 2).

Three tables used to describe the same thing in three places (observed-path
classification, proof-reference grouping, capability-probe tokens).  They are now
one data file, `configs/hint-vocabulary.yaml`, and this module is the only
reader.  Two properties matter:

* **hint only** -- nothing here decides a verdict.  Callers may rank or suggest,
  and must still require structural confirmation before a unit is treated as
  testable (review 03 §4.2);
* **disable-safe** -- setting ``NETSEC_HINT_VOCABULARY=0`` turns every lookup
  into "no hint".  The test suite asserts that coverage units, inputs and
  hypotheses are unchanged when it is off, which is what proves the vocabulary
  is an accelerator rather than a crutch.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

import yaml

HINT_VOCABULARY_SCHEMA_VERSION = "netsec.hint_vocabulary/1"
_ENV_SWITCH = "NETSEC_HINT_VOCABULARY"

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
VOCABULARY_PATH = _PROJECT_ROOT / "configs" / "hint-vocabulary.yaml"


def enabled() -> bool:
    """False when the operator switched the hint layer off."""

    return str(os.environ.get(_ENV_SWITCH, "1")).strip().lower() not in {"0", "false", "no", "off"}


@lru_cache(maxsize=1)
def _load() -> dict[str, Any]:
    if not VOCABULARY_PATH.exists():
        return {"path_hints": [], "ref_hints": [], "probe_hints": []}
    try:
        raw = yaml.safe_load(VOCABULARY_PATH.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001 - a broken data file must not break a run
        return {"path_hints": [], "ref_hints": [], "probe_hints": []}
    if not isinstance(raw, Mapping):
        return {"path_hints": [], "ref_hints": [], "probe_hints": []}
    return {
        "path_hints": list(raw.get("path_hints") or ()),
        "ref_hints": list(raw.get("ref_hints") or ()),
        "probe_hints": list(raw.get("probe_hints") or ()),
    }


def path_hint(low_path: str) -> tuple[str, str] | None:
    """``(category, module_hint)`` suggested by an observed path, or ``None``."""

    if not enabled():
        return None
    text = str(low_path or "").lower()
    if not text:
        return None
    for entry in _load()["path_hints"]:
        tokens = [str(token).lower() for token in (entry.get("tokens") or ())]
        if any(token in text for token in tokens):
            return (
                str(entry.get("category") or entry.get("hint") or ""),
                str(entry.get("hint") or ""),
            )
    return None


def class_key_for_ref(value: str) -> str:
    """Class key used to group proof references for coverage bookkeeping."""

    if not enabled():
        return ""
    text = str(value or "").lower().replace("_", "-")
    for entry in _load()["ref_hints"]:
        tokens = [str(token).lower() for token in (entry.get("tokens") or ())]
        if not tokens:
            continue
        if str(entry.get("mode") or "any") == "all":
            if all(token in text for token in tokens):
                return str(entry.get("hint") or "")
            continue
        if any(token in text for token in tokens):
            return str(entry.get("hint") or "")
    return ""


def probe_tokens(spec_key: str) -> tuple[str, ...]:
    """Classification tokens for one built-in capability probe."""

    if not enabled():
        return ()
    key = str(spec_key or "").strip()
    for entry in _load()["probe_hints"]:
        if str(entry.get("spec") or "") == key:
            return tuple(str(token).lower() for token in (entry.get("tokens") or ()))
    return ()


def summarize() -> dict[str, Any]:
    data = _load()
    return {
        "schema_version": HINT_VOCABULARY_SCHEMA_VERSION,
        "enabled": enabled(),
        "path_hint_count": len(data["path_hints"]),
        "ref_hint_count": len(data["ref_hints"]),
        "probe_hint_count": len(data["probe_hints"]),
        "entries_without_source": sum(
            1
            for group in ("path_hints", "ref_hints", "probe_hints")
            for entry in data[group]
            if not str(entry.get("source") or "").strip()
        ),
    }
