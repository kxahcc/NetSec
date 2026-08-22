# -*- coding: utf-8 -*-
"""Probe specification registry: agent-proposed specs, system validation,
human review, and persistence into configs/probe-specs.yaml.

The main loop stays LLM-autonomous; deterministic probes are only a small
fallback. New vulnerability classes come from the agent proposing a spec
(class, probe template, verdict markers, evidence standard, reason). The
control plane validates safety/realism, stores a candidate, and only after
human approval writes it into the YAML data file (with audit fields) so the
completion layer and guidance can use it in later tests.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml

from .probe_specs import CLASS_PROBE_SPECS

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
PROBE_SPECS_PATH = _PROJECT_ROOT / "configs" / "probe-specs.yaml"
CANDIDATES_PATH = _PROJECT_ROOT / "runtime" / "state" / "probe-spec-candidates.json"

_CLASS_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_MARKER_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_DANGEROUS = ("rm -rf", "DROP TABLE", "--force", "format c:")


def load_probe_specs() -> dict[str, dict[str, Any]]:
    """Approved/operator-reviewed specs from the data file."""
    try:
        data = yaml.safe_load(PROBE_SPECS_PATH.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001 - data file is best-effort
        return {}
    specs = data.get("specs") if isinstance(data, dict) else None
    return {str(k): dict(v) for k, v in (specs or {}).items() if isinstance(v, dict)}


def merged_probe_specs() -> dict[str, dict[str, Any]]:
    merged = dict(CLASS_PROBE_SPECS)
    merged.update(load_probe_specs())
    return merged


def _read_candidates() -> list[dict[str, Any]]:
    if not CANDIDATES_PATH.is_file():
        return []
    try:
        data = json.loads(CANDIDATES_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [item for item in (data if isinstance(data, list) else []) if isinstance(item, dict)]


def _write_candidates(entries: list[dict[str, Any]]) -> None:
    CANDIDATES_PATH.parent.mkdir(parents=True, exist_ok=True)
    CANDIDATES_PATH.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")


def list_candidates() -> list[dict[str, Any]]:
    return _read_candidates()


def validate_proposed_spec(item: dict[str, Any]) -> list[str]:
    """Return a list of validation errors (empty means valid)."""
    errors: list[str] = []
    cls = str(item.get("class") or "").strip()
    if not _CLASS_RE.match(cls):
        errors.append("class must be lowercase snake_case (2-64 chars)")
    template = str(item.get("probe_template") or "").strip()
    if not (20 <= len(template) <= 4000):
        errors.append("probe_template must be 20-4000 chars")
    low = template.lower()
    for token in _DANGEROUS:
        if token in low:
            errors.append(f"probe_template contains unsafe token {token!r}")
    markers = [str(m).strip() for m in (item.get("verdict_markers") or ())]
    if not markers or not all(_MARKER_RE.match(m) for m in markers):
        errors.append("verdict_markers must be UPPER_SNAKE tokens")
    if cls and f"{cls.upper()}_CONFIRMED" not in markers:
        errors.append("verdict_markers must include <CLASS>_CONFIRMED")
    category = str(item.get("category") or "").strip()
    if not category:
        errors.append("category is required")
    return errors


def _candidate_id(cls: str, engagement_id: str) -> str:
    digest = hashlib.sha256(f"{cls}:{engagement_id}".encode()).hexdigest()[:16]
    return f"probe-spec-candidate-{digest}"


def process_proposed_specs(events: Iterable[Any]) -> int:
    """Collect agent-proposed probe specs from events, validate, and persist
    candidates. Returns the number of new candidates."""
    proposed: list[dict[str, Any]] = []
    for ev in events:
        payload = getattr(ev, "payload", None)
        if not isinstance(payload, dict):
            continue
        for item in (payload.get("proposed_probe_specs") or ()):
            if isinstance(item, dict):
                proposed.append(item)
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        for item in (metadata.get("proposed_probe_specs") or ()):
            if isinstance(item, dict):
                proposed.append(item)
    if not proposed:
        return 0
    candidates = _read_candidates()
    existing = {str(c.get("candidate_id") or "") for c in candidates}
    added = 0
    now = datetime.now(timezone.utc).isoformat()
    for item in proposed:
        cls = str(item.get("class") or "").strip()
        engagement_id = str(item.get("source_engagement") or item.get("engagement_id") or "")
        if not cls or not engagement_id:
            continue
        errors = validate_proposed_spec(item)
        candidate_id = _candidate_id(cls, engagement_id)
        if candidate_id in existing:
            continue
        candidates.append(
            {
                "candidate_id": candidate_id,
                "class": cls,
                "probe_template": str(item.get("probe_template") or ""),
                "verdict_markers": [str(m) for m in (item.get("verdict_markers") or ())],
                "category": str(item.get("category") or ""),
                "cwe": str(item.get("cwe") or ""),
                "risk_level": str(item.get("risk_level") or "medium"),
                "evidence_standard": str(item.get("evidence_standard") or ""),
                "reason": str(item.get("reason") or ""),
                "source_engagement": engagement_id,
                "validation_errors": errors,
                "status": "validated" if not errors else "invalid",
                "proposed_by": "agent",
                "created_at": now,
            }
        )
        existing.add(candidate_id)
        added += 1
    if added:
        _write_candidates(candidates)
    return added


def approve_candidate(candidate_id: str) -> dict[str, Any]:
    candidates = _read_candidates()
    target = next((c for c in candidates if c.get("candidate_id") == candidate_id), None)
    if target is None:
        raise ValueError(f"unknown probe spec candidate {candidate_id}")
    if target.get("validation_errors"):
        raise ValueError("candidate has validation errors: " + "; ".join(target["validation_errors"]))
    cls = str(target.get("class") or "")
    specs = load_probe_specs()
    if cls in specs:
        raise ValueError(f"probe spec {cls} already exists")
    specs[cls] = {
        "category": str(target.get("category") or ""),
        "cwe": str(target.get("cwe") or ""),
        "risk_level": str(target.get("risk_level") or "medium"),
        "title": cls.replace("_", " ").title(),
        "probe_template": str(target.get("probe_template") or ""),
        "verdict_markers": [str(m) for m in (target.get("verdict_markers") or ())],
        "raw_patterns": [],
        "evidence_standard": str(target.get("evidence_standard") or ""),
        "proposed_by": str(target.get("proposed_by") or "agent"),
        "source_engagement": str(target.get("source_engagement") or ""),
        "approved_at": datetime.now(timezone.utc).isoformat(),
    }
    PROBE_SPECS_PATH.parent.mkdir(parents=True, exist_ok=True)
    PROBE_SPECS_PATH.write_text(
        yaml.safe_dump({"schema_version": "netsec.probe_specs/1", "specs": specs}, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    target["status"] = "approved"
    target["approved_at"] = datetime.now(timezone.utc).isoformat()
    _write_candidates(candidates)
    return target


def reject_candidate(candidate_id: str) -> dict[str, Any]:
    candidates = _read_candidates()
    if not any(c.get("candidate_id") == candidate_id for c in candidates):
        raise ValueError(f"unknown probe spec candidate {candidate_id}")
    candidates = [c for c in candidates if c.get("candidate_id") != candidate_id]
    _write_candidates(candidates)
    return {"candidate_id": candidate_id, "status": "rejected"}