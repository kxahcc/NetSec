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

# The only classes the control plane executes itself are the ones with a real
# bounded executor (they decide their verdict from protocol behaviour).  A class
# that is merely described in a spec is guidance for the Agent, not an
# executable probe.
EXECUTABLE_CLASSES = frozenset(CLASS_PROBE_SPECS)


def executable_classes() -> frozenset[str]:
    return EXECUTABLE_CLASSES

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
PROBE_SPECS_PATH = _PROJECT_ROOT / "configs" / "probe-specs.yaml"
CANDIDATES_PATH = _PROJECT_ROOT / "runtime" / "state" / "probe-spec-candidates.json"

_CLASS_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_MARKER_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_DANGEROUS = ("rm -rf", "DROP TABLE", "--force", "format c:")
_SAFE_EXECUTOR_KINDS = {"http_marker", "http_sequence"}
_SAFE_HTTP_METHODS = {"GET", "HEAD"}
# Canonical bounds for the multi-step primitive, shared with its executor.
SEQUENCE_METHODS = frozenset({"GET", "HEAD", "POST", "PUT"})
SEQUENCE_MAX_STEPS = 12


def _http_sequence_spec_errors(executor: dict[str, Any]) -> list[str]:
    """Validate a declarative multi-step probe before it can ever be approved.

    A read-only sequence (GET/HEAD only) is as safe to auto-execute as an
    http_marker.  A sequence that performs any write must declare
    ``allow_write: true`` so authorising it is an explicit act, and a sequence
    that declares ``requires: [readback]`` must actually finish with a read-only
    step -- otherwise it would assert against its own write response and call
    that confirmation.
    """

    errors: list[str] = []
    steps = [step for step in (executor.get("steps") or ()) if isinstance(step, dict)]
    if not steps:
        errors.append("http_sequence executor requires steps")
    if len(steps) > SEQUENCE_MAX_STEPS:
        errors.append(f"http_sequence allows at most {SEQUENCE_MAX_STEPS} steps")
    methods = [str(step.get("method") or "GET").strip().upper() for step in steps]
    for method in methods:
        if method not in SEQUENCE_METHODS:
            errors.append(f"http_sequence does not allow method {method}")
    if any(method not in _SAFE_HTTP_METHODS for method in methods) and not bool(
        executor.get("allow_write")
    ):
        errors.append("http_sequence with a write step requires allow_write: true")
    requires = {str(item).strip().lower() for item in (executor.get("requires") or ())}
    if "readback" in requires and methods and methods[-1] not in _SAFE_HTTP_METHODS:
        errors.append("http_sequence with requires: [readback] must finish with a GET or HEAD step")
    if not [rule for rule in (executor.get("assertions") or ()) if isinstance(rule, dict)]:
        errors.append("http_sequence executor requires assertions")
    return errors


def normalize_probe_spec_lists(item: dict[str, Any]) -> tuple[list[str], dict[str, Any] | None]:
    """Normalize the user/model-facing list fields before validation or storage."""
    raw_hints = item.get("url_hint") or ()
    if isinstance(raw_hints, str):
        raw_hints = [raw_hints]
    hints = (
        [str(hint).strip()[:80] for hint in raw_hints if str(hint).strip()]
        if isinstance(raw_hints, (list, tuple))
        else []
    )
    executor = item.get("executor")
    normalized_executor = dict(executor) if isinstance(executor, dict) else None
    if normalized_executor is not None:
        method = str(normalized_executor.get("method") or "GET").strip().upper()
        normalized_executor["method"] = method
        markers = normalized_executor.get("response_markers") or ()
        if isinstance(markers, str):
            markers = [markers]
        normalized_executor["response_markers"] = [
            str(marker).strip()[:160]
            for marker in markers
            if str(marker).strip()
        ] if isinstance(markers, (list, tuple)) else []
        codes = normalized_executor.get("status_codes") or [200]
        normalized_executor["status_codes"] = list(codes) if isinstance(codes, (list, tuple)) else []
    return hints, normalized_executor


def probe_spec_execution_mode(
    spec: dict[str, Any] | None,
    *,
    spec_key: str = "",
) -> str:
    """Describe the actual post-approval capability of one probe spec.

    A probe template is useful model guidance but is not executable code.  Only
    explicitly validated adapters are eligible for deterministic system-side
    execution: the read-only ``http_marker`` and the declarative ``http_sequence``
    (which is read-only unless it declares ``allow_write: true``).
    """
    executor = spec.get("executor") if isinstance(spec, dict) else None
    # A declared executor wins over the built-in fallback.  Key membership used
    # to short-circuit to builtin_deterministic, which meant a built-in class
    # could never be expressed as data even when it declared its own executor --
    # adding a class then required new code by construction.
    if isinstance(executor, dict):
        kind = str(executor.get("kind") or "").strip()
        if kind == "http_marker":
            return "bounded_http_marker"
        # The generic multi-step primitive: write-then-read-back, no-token state
        # change, failure counting, header-plus-execution differences.  A new
        # class is a spec entry declaring steps and assertions; the executor
        # implements the primitive once, so adding a class never means adding a
        # code path.
        if kind == "http_sequence":
            return "http_sequence"
    # Only classes with a real executor implementation are executable: the
    # shared class table carries every class (it is also the completion-layer
    # and URL-shape source), so table membership alone no longer implies "the
    # system can run this probe".
    if spec_key in executable_classes():
        return "builtin_deterministic"
    return "guidance_only"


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
    raw_executor = item.get("executor")
    url_hints, executor = normalize_probe_spec_lists(item)
    if not isinstance(item.get("url_hint") or (), (str, list, tuple)):
        errors.append("url_hint must be a list of short path hints")
    if any(len(hint) > 80 for hint in url_hints):
        errors.append("url_hint values must be at most 80 characters")
    if raw_executor is not None and not isinstance(raw_executor, dict):
        errors.append("executor must be an object")
    if executor is not None:
        kind = str(executor.get("kind") or "").strip()
        if kind not in _SAFE_EXECUTOR_KINDS:
            errors.append("executor.kind must be http_marker or http_sequence")
        elif kind == "http_sequence":
            errors.extend(_http_sequence_spec_errors(executor))
        else:
            method = str(executor.get("method") or "GET").strip().upper()
            if method not in _SAFE_HTTP_METHODS:
                errors.append("http_marker executor only permits GET or HEAD")
            markers_to_match = executor.get("response_markers") or ()
            if not isinstance(markers_to_match, (list, tuple)) or not markers_to_match:
                errors.append("http_marker executor requires response_markers")
            elif any(not str(marker).strip() or len(str(marker)) > 160 for marker in markers_to_match):
                errors.append("response_markers must be short non-empty literal strings")
            status_codes = executor.get("status_codes") or [200]
            if not isinstance(status_codes, (list, tuple)) or not status_codes:
                errors.append("http_marker executor requires status_codes")
            elif any(not isinstance(code, int) or code < 100 or code > 599 for code in status_codes):
                errors.append("status_codes must contain HTTP status integers")
        # A page-level class has no name to guess: it declares
        # ``url_source: observed_pages`` and runs against every page the run
        # actually observed.  Requiring a url_hint there forced authors to invent
        # path keywords, which is the "guess by name" pattern being removed.
        if not url_hints and str(item.get("url_source") or "").strip().lower() != "observed_pages":
            errors.append(
                "executable probe specs require url_hint or url_source: observed_pages"
            )
    cls = str(item.get("class") or "").strip()
    if cls in CLASS_PROBE_SPECS:
        errors.append("custom probe specs cannot replace built-in probe classes")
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
        normalized_hints, normalized_executor = normalize_probe_spec_lists(item)
        normalized_item = {
            **item,
            "url_hint": normalized_hints,
            "executor": normalized_executor,
        }
        errors = validate_proposed_spec(normalized_item)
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
                "url_hint": normalized_hints,
                "executor": normalized_executor,
                "execution_mode": probe_spec_execution_mode(normalized_item),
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
    if cls in CLASS_PROBE_SPECS:
        raise ValueError(f"probe spec {cls} is a built-in class and cannot be replaced")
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
        "url_hint": [
            str(hint).strip()
            for hint in (target.get("url_hint") or ())
            if str(hint).strip()
        ],
        "executor": dict(target["executor"]) if isinstance(target.get("executor"), dict) else None,
        "execution_mode": probe_spec_execution_mode(target, spec_key=cls),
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
