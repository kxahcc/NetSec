"""Structured response differential and independent artifact recheck.

Evidence Judge must never rely on the model's prose to decide whether two
responses differ.  This module produces parser-backed deltas (status, length,
headers, body similarity, marker presence) and independently rechecks
artifact files (hash + marker scan) so a judge verdict can be grounded in
byte-level facts.
"""

from __future__ import annotations

import hashlib
import json
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


EVIDENCE_DIFF_SCHEMA_VERSION = "netsec.evidence_diff/1"
MAX_ARTIFACT_READ_BYTES = 200_000


class ResponseSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    response_status: int | None = None
    response_length: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body_preview: str = Field(default="", max_length=MAX_ARTIFACT_READ_BYTES)
    artifact_uri: str = Field(default="", max_length=2000)


class EvidenceDiffCompareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="evidence_judge", min_length=1, max_length=120)
    baseline: ResponseSnapshot = Field(default_factory=ResponseSnapshot)
    candidate: ResponseSnapshot = Field(default_factory=ResponseSnapshot)
    markers: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = Field(default="", max_length=1200)


class EvidenceDiffRecheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="evidence_judge", min_length=1, max_length=120)
    artifact_uri: str = Field(min_length=1, max_length=2000)
    expected_sha256: str = Field(default="", max_length=128)
    expected_markers: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = Field(default="", max_length=1200)


def compare_response_snapshots(
    baseline: ResponseSnapshot,
    candidate: ResponseSnapshot,
    *,
    markers: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Compute parser-backed differential facts between two responses."""

    status_changed = baseline.response_status != candidate.response_status
    length_delta = (
        (candidate.response_length or 0) - (baseline.response_length or 0)
        if baseline.response_length is not None and candidate.response_length is not None
        else None
    )
    length_changed = length_delta is not None and length_delta != 0
    baseline_headers = {key.lower(): value for key, value in baseline.headers.items()}
    candidate_headers = {key.lower(): value for key, value in candidate.headers.items()}
    added_headers = sorted(set(candidate_headers) - set(baseline_headers))[:10]
    removed_headers = sorted(set(baseline_headers) - set(candidate_headers))[:10]
    changed_headers = sorted(
        key
        for key in set(baseline_headers) & set(candidate_headers)
        if baseline_headers[key] != candidate_headers[key]
    )[:10]
    body_ratio = (
        SequenceMatcher(None, baseline.body_preview, candidate.body_preview).ratio()
        if baseline.body_preview or candidate.body_preview
        else 1.0
    )
    marker_checks: list[dict[str, Any]] = []
    for marker in markers:
        baseline_present = marker in baseline.body_preview
        candidate_present = marker in candidate.body_preview
        marker_checks.append(
            {
                "marker": marker,
                "baseline_present": baseline_present,
                "candidate_present": candidate_present,
                "changed": baseline_present != candidate_present,
            }
        )
    marker_changed = any(item["changed"] for item in marker_checks)
    differential = bool(
        status_changed
        or length_changed
        or added_headers
        or removed_headers
        or changed_headers
        or body_ratio < 0.9
        or marker_changed
    )
    return {
        "schema_version": EVIDENCE_DIFF_SCHEMA_VERSION,
        "differential": differential,
        "status": {
            "baseline": baseline.response_status,
            "candidate": candidate.response_status,
            "changed": status_changed,
        },
        "length": {
            "baseline": baseline.response_length,
            "candidate": candidate.response_length,
            "delta": length_delta,
            "changed": length_changed,
        },
        "headers": {
            "added": added_headers,
            "removed": removed_headers,
            "changed": changed_headers,
        },
        "body_similarity": round(body_ratio, 4),
        "marker_checks": marker_checks,
        "marker_changed": marker_changed,
    }


def recheck_artifact(
    artifact_uri: str,
    *,
    expected_sha256: str = "",
    expected_markers: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Independently verify an artifact file (hash + marker scan)."""

    path = _resolve_artifact_path(artifact_uri)
    if path is None:
        return {
            "ok": False,
            "artifact_uri": artifact_uri,
            "reason": "artifact_not_found_or_outside_artifacts",
        }
    try:
        data = path.read_bytes()
        preview = data[:MAX_ARTIFACT_READ_BYTES].decode("utf-8", errors="replace")
    except OSError as exc:
        return {
            "ok": False,
            "artifact_uri": artifact_uri,
            "reason": f"artifact_read_failed:{type(exc).__name__}",
        }
    sha256 = hashlib.sha256(data).hexdigest()
    marker_results = [
        {"marker": marker, "present": marker in preview}
        for marker in expected_markers
    ]
    hash_ok = (not expected_sha256) or sha256 == expected_sha256.lower()
    markers_ok = all(item["present"] for item in marker_results)
    return {
        "ok": hash_ok and markers_ok,
        "artifact_uri": artifact_uri,
        "bytes": len(data),
        "sha256": sha256,
        "expected_sha256": expected_sha256,
        "hash_ok": hash_ok,
        "markers": marker_results,
        "markers_ok": markers_ok,
    }


def _resolve_artifact_path(artifact_uri: str) -> Path | None:
    raw = (artifact_uri or "").strip()
    if not raw:
        return None
    if raw.startswith("file://"):
        raw = raw[len("file://") :]
    path = Path(raw).expanduser()
    normalized = str(path.resolve()).replace("\\", "/")
    segments = {part for part in normalized.split("/") if part}
    if "artifacts" not in segments and "tmp" not in segments:
        return None
    return path if path.is_file() else None
