"""Structured response differential and independent artifact recheck.

Evidence Judge must never rely on the model's prose to decide whether two
responses differ.  This module produces parser-backed deltas (status, length,
headers, body similarity, marker presence) and independently rechecks
artifact files (hash + marker scan) so a judge verdict can be grounded in
byte-level facts.
"""

from __future__ import annotations

import hashlib
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Mapping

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
    expected_digest = expected_sha256.lower().removeprefix("sha256:")
    hash_ok = (not expected_digest) or sha256 == expected_digest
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


_ACCEPTED_JUDGEMENT_STATUSES = frozenset({"accepted", "confirmed", "validated"})
_EVIDENCE_JUDGEMENT_REF_KEYS = (
    "evidence_ref",
    "evidence_ref_id",
    "evidence_id",
    "ref",
    "finding_id",
)


def evidence_judgement_ref(judgement: Mapping[str, Any]) -> str:
    """Return the evidence id cited by a judgement under its contract keys."""

    evidence = judgement.get("evidence")
    if isinstance(evidence, (list, tuple)):
        for item in evidence:
            value = str(item or "").strip()
            if value:
                return value
    elif isinstance(evidence, str) and evidence.strip():
        return evidence.strip()
    for key in _EVIDENCE_JUDGEMENT_REF_KEYS:
        value = str(judgement.get(key) or "").strip()
        if value:
            return value
    return ""


def verify_evidence_judgements_independently(
    judgements: tuple[dict[str, Any], ...],
    *,
    evidence_by_id: dict[str, dict[str, Any]],
    canary_status_by_id: dict[str, str] | None = None,
) -> tuple[tuple[dict[str, Any], ...], tuple[str, ...]]:
    """Deterministically recheck accepted judgements before they reach the ledger.

    The model may propose an accepted judgement, but the platform verifies it:
    every cited evidence reference must pass the independent artifact recheck
    (readable + hash when recorded), every referenced canary must be
    ``confirmed`` in the registry, and optional baseline/candidate artifact
    pairs must produce a parser-backed differential.  Failures downgrade the
    judgement to ``needs_evidence`` with an explicit reason.
    """

    normalized: list[dict[str, Any]] = []
    notes: list[str] = []
    canary_status_by_id = canary_status_by_id or {}
    for raw in judgements:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        status = str(item.get("status") or item.get("decision") or "").strip().lower()
        if status not in _ACCEPTED_JUDGEMENT_STATUSES:
            normalized.append(item)
            continue
        failures: list[str] = []
        ref_id = evidence_judgement_ref(item)
        ref = evidence_by_id.get(ref_id)
        if ref and ref.get("artifact_uri"):
            recheck = recheck_artifact(
                str(ref.get("artifact_uri") or ""),
                expected_sha256=str(ref.get("artifact_hash") or ""),
                expected_markers=(),
            )
            if not recheck["ok"]:
                failures.append(
                    f"artifact_recheck_failed:{recheck.get('reason') or 'unknown'}"
                )
        canary_id = str(item.get("canary_id") or "").strip()
        if canary_id and canary_status_by_id.get(canary_id) != "confirmed":
            failures.append(f"canary_not_confirmed:{canary_id}")
        baseline_uri = str(item.get("diff", {}).get("baseline_artifact_uri") or "").strip()
        candidate_uri = str(item.get("diff", {}).get("candidate_artifact_uri") or "").strip()
        if baseline_uri and candidate_uri:
            baseline = _snapshot_from_artifact(baseline_uri)
            candidate = _snapshot_from_artifact(candidate_uri)
            if baseline is None or candidate is None:
                failures.append("diff_artifact_unreadable")
            else:
                markers = tuple(
                    str(marker) for marker in (item.get("diff", {}).get("markers") or ())
                )
                diff = compare_response_snapshots(
                    baseline,
                    candidate,
                    markers=markers,
                )
                if not diff["differential"]:
                    failures.append("diff_not_differential")
        if failures:
            item["status"] = "needs_evidence"
            reason = str(item.get("reason") or item.get("summary") or "").strip()
            item["reason"] = (
                f"{reason} " if reason else ""
            ) + "Independent evidence verification failed: " + "; ".join(failures)
            notes.append(
                f"judgement:{ref_id or item.get('level') or '?'} downgraded: {'; '.join(failures)}"
            )
        normalized.append(item)
    return tuple(normalized), tuple(notes)


def _snapshot_from_artifact(artifact_uri: str) -> ResponseSnapshot | None:
    path = _resolve_artifact_path(artifact_uri)
    if path is None:
        return None
    try:
        data = path.read_bytes()
        preview = data[:MAX_ARTIFACT_READ_BYTES].decode("utf-8", errors="replace")
    except OSError:
        return None
    return ResponseSnapshot(
        response_status=None,
        response_length=len(data),
        headers={},
        body_preview=preview,
        artifact_uri=artifact_uri,
    )


def _resolve_artifact_path(artifact_uri: str) -> Path | None:
    raw = (artifact_uri or "").strip()
    if not raw:
        return None
    if raw.startswith("file://"):
        raw = raw[len("file://") :]
    path = Path(raw).expanduser()
    relative_uri = path.as_posix()
    allowed_relative = (
        relative_uri == "artifacts"
        or relative_uri.startswith("artifacts/")
        or relative_uri == "runtime/evidence"
        or relative_uri.startswith("runtime/evidence/")
    )
    if not allowed_relative:
        if not path.is_absolute():
            return None
        resolved = path.resolve()
        allowed_roots = (
            (Path.cwd() / "artifacts").resolve(),
            (Path.cwd() / "runtime" / "evidence").resolve(),
        )
        if not any(resolved.is_relative_to(root) for root in allowed_roots):
            return None
    if not path.is_file():
        return None
    return path
