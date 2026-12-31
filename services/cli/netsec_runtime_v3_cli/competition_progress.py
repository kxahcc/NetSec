"""Durable, platform-owned progress signals for V3.1.3 budget scheduling."""

from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import RunEventType


VERIFIED_PROGRESS_SIGNAL_VERSION = "netsec.runtime_v3_verified_progress/2"
PROGRESS_STATE_SCHEMA_VERSION = "netsec.runtime_v3_campaign_progress_state/1"
_MAX_EVENT_ROWS = 12_000
_WEIGHTS = {
    "official_result": 6.0,
    "accepted_verdict": 2.0,
    # Activity is observable, but novel tool output is not proof that spending
    # more budget will increase the official score.
    "evidence": 0.0,
    "evaluator_accepted": 0.5,
    "claim": 0.0,
    "artifact": 0.0,
    "evaluator_rejected": -0.25,
    "rejected_action": -0.25,
    "failed_tool": -0.25,
}
_CAPS = {
    "evidence": 12,
    "evaluator_accepted": 8,
    "claim": 10,
    "artifact": 20,
    "evaluator_rejected": 8,
    "rejected_action": 8,
    "failed_tool": 8,
}


@dataclass(frozen=True)
class VerifiedProgressSnapshot:
    verified_gain: float
    event_count: int
    first_sequence: int
    last_sequence: int
    official_results: int = 0
    accepted_verdicts: int = 0
    evidence_bound: int = 0
    novel_evidence: int = 0
    artifacts_created: int = 0
    claims_submitted: int = 0
    verdicts_recorded: int = 0
    evaluator_feedback: int = 0
    evaluator_accepted: int = 0
    evaluator_duplicates: int = 0
    evaluator_rejected: int = 0
    official_progress: float = 0.0
    rejected_actions: int = 0
    failed_tools: int = 0
    available: bool = True
    reason: str = ""

    def as_metrics(self) -> dict[str, int | float | bool | str]:
        return {
            "score": self.verified_gain,
            "verified_gain": self.verified_gain,
            "official_results": self.official_results,
            "accepted_verdicts": self.accepted_verdicts,
            "evidence_bound": self.evidence_bound,
            "novel_evidence": self.novel_evidence,
            "artifacts_created": self.artifacts_created,
            "claims_submitted": self.claims_submitted,
            "verdicts_recorded": self.verdicts_recorded,
            "evaluator_feedback": self.evaluator_feedback,
            "evaluator_accepted": self.evaluator_accepted,
            "evaluator_duplicates": self.evaluator_duplicates,
            "evaluator_rejected": self.evaluator_rejected,
            "official_progress": self.official_progress,
            "rejected_actions": self.rejected_actions,
            "failed_tools": self.failed_tools,
            "available": self.available,
            "reason": self.reason,
            "signal_version": VERIFIED_PROGRESS_SIGNAL_VERSION,
        }


def unavailable_progress(
    *,
    after_sequence: int,
    reason: str,
) -> VerifiedProgressSnapshot:
    return VerifiedProgressSnapshot(
        verified_gain=0.0,
        event_count=0,
        first_sequence=0,
        last_sequence=after_sequence,
        available=False,
        reason=reason,
    )


def merge_verified_progress_metrics(
    previous: Mapping[str, Any],
    snapshot: VerifiedProgressSnapshot,
    *,
    cumulative_gain: float,
) -> dict[str, int | float | bool | str]:
    merged: dict[str, int | float | bool | str] = dict(previous)
    for key in (
        "evidence_bound",
        "novel_evidence",
        "artifacts_created",
        "claims_submitted",
        "verdicts_recorded",
        "evaluator_feedback",
        "rejected_actions",
        "failed_tools",
        "official_results",
        "accepted_verdicts",
        "evaluator_accepted",
        "evaluator_duplicates",
        "evaluator_rejected",
    ):
        previous_value = previous.get(key, 0)
        current_value = snapshot.as_metrics().get(key, 0)
        try:
            merged[key] = int(previous_value or 0) + int(current_value or 0)
        except (TypeError, ValueError):
            merged[key] = int(current_value or 0)
    merged.update(
        {
            "score": round(max(0.0, float(cumulative_gain)), 6),
            "verified_gain": round(max(0.0, float(cumulative_gain)), 6),
            "last_verified_gain": snapshot.verified_gain,
            "available": snapshot.available,
            "reason": snapshot.reason,
            "signal_version": VERIFIED_PROGRESS_SIGNAL_VERSION,
        }
    )
    merged["official_progress"] = round(
        max(
            float(previous.get("official_progress") or 0.0),
            float(snapshot.official_progress),
        ),
        6,
    )
    return merged


def _normalized_text(value: object, *, limit: int = 1000) -> str:
    return " ".join(str(value or "").split()).casefold()[:limit]


def _short_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def _evidence_content_fingerprint(
    payload: Mapping[str, Any],
    evidence: Mapping[str, Any],
) -> str:
    artifact = evidence.get("artifact")
    sha256 = ""
    if isinstance(artifact, Mapping):
        sha256 = _normalized_text(artifact.get("sha256"), limit=128)
    target = _normalized_text(
        evidence.get("target")
        or payload.get("target_binding")
        or payload.get("target")
    )
    kind = _normalized_text(evidence.get("kind") or payload.get("kind"))
    if sha256:
        content = f"sha256:{sha256}"
    else:
        summary = _normalized_text(
            evidence.get("summary") or payload.get("summary"),
            limit=2000,
        )
        content = f"summary:{_short_digest(summary)}"
    return f"{target}|{kind}|{content}"


def _evaluator_acceptance_key(
    feedback: Mapping[str, Any],
    receipt: Mapping[str, Any] | None,
    sequence: int,
) -> str:
    if isinstance(receipt, Mapping):
        accepted_answer = str(receipt.get("accepted_answer") or "").strip()
        if accepted_answer:
            return "answer:" + _short_digest(accepted_answer)
    submission_id = str(feedback.get("submission_id") or "").strip()
    if submission_id:
        return "submission:" + submission_id
    raw_artifact = feedback.get("raw_artifact")
    if isinstance(raw_artifact, Mapping):
        digest = str(raw_artifact.get("sha256") or "").strip()
        if digest:
            return "artifact:" + digest
    observation_id = str(feedback.get("observation_id") or "").strip()
    if observation_id:
        return "observation:" + observation_id
    return f"sequence:{sequence}"


def estimate_verified_progress(
    database_path: str | Path,
    run_id: str,
    *,
    after_sequence: int = 0,
) -> VerifiedProgressSnapshot:
    """Read only durable Run events and score verified progress since a cursor."""

    path = Path(database_path)
    if not path.is_file():
        return unavailable_progress(
            after_sequence=after_sequence,
            reason="event_store_missing",
        )
    relevant_types = (
        RunEventType.OFFICIAL_RESULT_RECORDED.value,
        RunEventType.VERDICT_RECORDED.value,
        RunEventType.EVIDENCE_BOUND.value,
        RunEventType.EVALUATOR_FEEDBACK.value,
        RunEventType.ACTION_REJECTED.value,
        RunEventType.TOOL_FAILED.value,
        RunEventType.CLAIM_SUBMITTED.value,
        RunEventType.ARTIFACT_CREATED.value,
    )
    try:
        connection = sqlite3.connect(
            path.resolve().as_uri() + "?mode=ro",
            uri=True,
            timeout=2.0,
        )
        try:
            placeholders = ",".join("?" for _ in relevant_types)
            rows = connection.execute(
                "SELECT sequence, event_type, evidence_id, payload_json "
                "FROM runtime_v3_events "
                f"WHERE run_id = ? AND event_type IN ({placeholders}) "
                "ORDER BY sequence ASC LIMIT ?",
                (run_id, *relevant_types, _MAX_EVENT_ROWS + 1),
            ).fetchall()
            latest_row = connection.execute(
                "SELECT MAX(sequence) FROM runtime_v3_events WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        finally:
            connection.close()
    except (OSError, sqlite3.Error, ValueError):
        return unavailable_progress(
            after_sequence=after_sequence,
            reason="event_store_unreadable",
        )
    if len(rows) > _MAX_EVENT_ROWS:
        return unavailable_progress(
            after_sequence=after_sequence,
            reason="progress_event_window_too_large",
        )

    latest_sequence = max(int(after_sequence), int(latest_row[0] or 0))
    seen_official: set[str] = set()
    seen_verdicts: set[str] = set()
    seen_evidence: set[str] = set()
    seen_evidence_content: set[str] = set()
    seen_claims: set[str] = set()
    seen_artifacts: set[str] = set()
    official_results: set[str] = set()
    accepted_verdicts: set[str] = set()
    seen_evaluator_acceptances: set[str] = set()
    evidence_ids: set[str] = set()
    novel_evidence_ids: set[str] = set()
    claims: set[str] = set()
    artifacts: set[str] = set()
    evaluator_accepted = 0
    evaluator_duplicates = 0
    evaluator_rejected = 0
    official_progress = 0.0
    rejected_actions = 0
    failed_tools = 0
    event_count = 0
    first_sequence = 0
    last_sequence = latest_sequence
    for raw_sequence, raw_type, raw_evidence_id, raw_payload in rows:
        try:
            sequence = int(raw_sequence)
            event_type = str(raw_type)
            payload = json.loads(str(raw_payload))
        except (TypeError, ValueError, json.JSONDecodeError):
            return unavailable_progress(
                after_sequence=after_sequence,
                reason="event_payload_corrupt",
            )
        if not isinstance(payload, Mapping):
            return unavailable_progress(
                after_sequence=after_sequence,
                reason="event_payload_corrupt",
            )
        if sequence > int(after_sequence):
            if first_sequence == 0:
                first_sequence = sequence
            event_count += 1
        if event_type == RunEventType.OFFICIAL_RESULT_RECORDED.value:
            finding = payload.get("finding")
            if isinstance(finding, Mapping):
                evidence = finding.get("verified_result")
                finding_id = finding.get("finding_id")
                normalized_result = _normalized_text(evidence)
                key = (
                    "result:" + _short_digest(normalized_result)
                    if normalized_result
                    else str(finding_id or "")
                )
                if key and key not in seen_official:
                    seen_official.add(key)
                    if sequence > int(after_sequence):
                        official_results.add(key[:16000])
        elif event_type == RunEventType.VERDICT_RECORDED.value:
            verdict = payload.get("verdict")
            if isinstance(verdict, Mapping) and str(verdict.get("status")) == "accepted":
                key = str(
                    verdict.get("canonical_finding_id")
                    or verdict.get("claim_id")
                    or verdict.get("verdict_id")
                    or sequence
                )
                if key not in seen_verdicts:
                    seen_verdicts.add(key)
                    if sequence > int(after_sequence):
                        accepted_verdicts.add(key)
        elif event_type == RunEventType.EVIDENCE_BOUND.value:
            evidence_payload = payload.get("evidence")
            evidence_id = str(
                raw_evidence_id
                or payload.get("evidence_id")
                or (
                    evidence_payload.get("evidence_id")
                    if isinstance(evidence_payload, Mapping)
                    else ""
                )
                or ""
            ).strip()
            if evidence_id and evidence_id not in seen_evidence:
                seen_evidence.add(evidence_id)
                if sequence > int(after_sequence):
                    evidence_ids.add(evidence_id)
            fingerprint = _evidence_content_fingerprint(
                payload,
                evidence_payload if isinstance(evidence_payload, Mapping) else payload,
            )
            if fingerprint not in seen_evidence_content:
                seen_evidence_content.add(fingerprint)
                if sequence > int(after_sequence):
                    novel_evidence_ids.add(fingerprint)
        elif event_type == RunEventType.EVALUATOR_FEEDBACK.value:
            feedback = payload.get("feedback")
            if not isinstance(feedback, Mapping):
                continue
            status = str(feedback.get("status") or "")
            receipt = feedback.get("receipt")
            disposition = (
                str(receipt.get("disposition") or "")
                if isinstance(receipt, Mapping)
                else status
            )
            if isinstance(receipt, Mapping):
                raw_completed = receipt.get("completed_count")
                raw_total = receipt.get("total_count")
                if (
                    disposition in {"accepted", "duplicate"}
                    and isinstance(raw_completed, (int, float))
                    and not isinstance(raw_completed, bool)
                    and isinstance(raw_total, (int, float))
                    and not isinstance(raw_total, bool)
                    and float(raw_total) > 0
                ):
                    official_progress = max(
                        official_progress,
                        max(0.0, min(1.0, float(raw_completed) / float(raw_total))),
                    )
            if status == "accepted":
                acceptance_key = _evaluator_acceptance_key(
                    feedback,
                    receipt if isinstance(receipt, Mapping) else None,
                    sequence,
                )
                if disposition == "duplicate":
                    if sequence > int(after_sequence):
                        evaluator_duplicates += 1
                elif acceptance_key not in seen_evaluator_acceptances:
                    seen_evaluator_acceptances.add(acceptance_key)
                    if sequence > int(after_sequence):
                        evaluator_accepted += 1
                elif sequence > int(after_sequence):
                    evaluator_duplicates += 1
            elif status == "rejected" and sequence > int(after_sequence):
                evaluator_rejected += 1
        elif event_type == RunEventType.ACTION_REJECTED.value:
            if sequence > int(after_sequence):
                rejected_actions += 1
        elif event_type == RunEventType.TOOL_FAILED.value:
            if sequence > int(after_sequence):
                failed_tools += 1
        elif event_type == RunEventType.CLAIM_SUBMITTED.value:
            claim = payload.get("claim")
            if isinstance(claim, Mapping) and claim.get("claim_id"):
                key = str(claim["claim_id"])
                if key not in seen_claims:
                    seen_claims.add(key)
                    if sequence > int(after_sequence):
                        claims.add(key)
        elif event_type == RunEventType.ARTIFACT_CREATED.value:
            artifact = payload.get("artifact")
            if isinstance(artifact, Mapping) and artifact.get("artifact_id"):
                key = str(artifact["artifact_id"])
                if key not in seen_artifacts:
                    seen_artifacts.add(key)
                    if sequence > int(after_sequence):
                        artifacts.add(key)

    positive = (
        _WEIGHTS["official_result"] * len(official_results)
        + _WEIGHTS["accepted_verdict"] * len(accepted_verdicts)
        + _WEIGHTS["evidence"] * min(len(evidence_ids), _CAPS["evidence"])
        + _WEIGHTS["evaluator_accepted"]
        * min(evaluator_accepted, _CAPS["evaluator_accepted"])
        + _WEIGHTS["claim"] * min(len(claims), _CAPS["claim"])
        + _WEIGHTS["artifact"] * min(len(artifacts), _CAPS["artifact"])
    )
    negative = (
        abs(_WEIGHTS["evaluator_rejected"])
        * min(evaluator_rejected, _CAPS["evaluator_rejected"])
        + abs(_WEIGHTS["rejected_action"])
        * min(rejected_actions, _CAPS["rejected_action"])
        + abs(_WEIGHTS["failed_tool"]) * min(failed_tools, _CAPS["failed_tool"])
    )
    return VerifiedProgressSnapshot(
        verified_gain=round(max(0.0, positive - negative), 6),
        event_count=event_count,
        first_sequence=first_sequence,
        last_sequence=last_sequence,
        official_results=len(official_results),
        accepted_verdicts=len(accepted_verdicts),
        evidence_bound=len(evidence_ids),
        novel_evidence=len(novel_evidence_ids),
        artifacts_created=len(artifacts),
        claims_submitted=len(claims),
        verdicts_recorded=len(accepted_verdicts),
        evaluator_feedback=evaluator_accepted + evaluator_duplicates + evaluator_rejected,
        evaluator_accepted=evaluator_accepted,
        evaluator_duplicates=evaluator_duplicates,
        evaluator_rejected=evaluator_rejected,
        official_progress=round(official_progress, 6),
        rejected_actions=rejected_actions,
        failed_tools=failed_tools,
    )


def normalized_progress_cost(
    usage_delta: Mapping[str, float | int],
    campaign_limits: Mapping[str, float | int],
) -> float:
    ratios: list[float] = []
    for field, total in campaign_limits.items():
        if float(total) <= 0:
            continue
        used = max(0.0, float(usage_delta.get(field) or 0.0))
        ratios.append(used / float(total))
    return max(ratios) if ratios else 0.0


def continuation_priority(
    *,
    verified_gain: float,
    min_verified_gain: float,
    productive_posterior: float,
    normalized_cost: float,
    productive_uncertainty: float = 0.0,
    exploration_coefficient: float = 0.0,
    official_progress: float = 0.0,
) -> float:
    if verified_gain <= 0 or min_verified_gain <= 0:
        return 0.0
    posterior = max(0.0, min(1.0, float(productive_posterior)))
    optimistic = min(
        0.99,
        posterior
        + max(0.0, float(exploration_coefficient))
        * max(0.0, float(productive_uncertainty)),
    )
    official_boost = 1.0 + 0.5 * max(0.0, min(1.0, float(official_progress)))
    return round(
        (float(verified_gain) / float(min_verified_gain))
        * optimistic
        * official_boost
        / max(0.001, float(normalized_cost)),
        6,
    )


@dataclass(frozen=True)
class PersistedProgressEntry:
    last_event_sequence: int
    cumulative_verified_gain: float
    continuation_baseline: float
    observed_slices: int
    productive_slices: int
    usage_baseline: dict[str, float | int]
    snapshot: dict[str, Any]


class CampaignProgressStateStore:
    """Atomic, non-secret snapshot of durable scheduling baselines."""

    def __init__(self, path: str | Path, *, campaign_id: str) -> None:
        self.path = Path(path)
        self.campaign_id = campaign_id

    def load(self) -> dict[str, PersistedProgressEntry] | None:
        if not self.path.is_file():
            return None
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(payload, Mapping):
            return None
        if (
            payload.get("schema_version") != PROGRESS_STATE_SCHEMA_VERSION
            or payload.get("campaign_id") != self.campaign_id
            or not isinstance(payload.get("entries"), Mapping)
        ):
            return None
        entries: dict[str, PersistedProgressEntry] = {}
        for raw_key, raw in payload["entries"].items():
            if not isinstance(raw, Mapping):
                return None
            try:
                usage_baseline = raw.get("usage_baseline")
                snapshot = raw.get("snapshot")
                if not isinstance(usage_baseline, Mapping) or not isinstance(snapshot, Mapping):
                    return None
                if str(snapshot.get("signal_version") or "") != VERIFIED_PROGRESS_SIGNAL_VERSION:
                    # A previous signal version is a safe recalculation boundary,
                    # not a corrupt-state failure. Durable Run events remain the
                    # source of truth for rebuilding the current snapshot.
                    continue
                entry = PersistedProgressEntry(
                    last_event_sequence=max(0, int(raw.get("last_event_sequence") or 0)),
                    cumulative_verified_gain=max(
                        0.0, float(raw.get("cumulative_verified_gain") or 0.0)
                    ),
                    continuation_baseline=max(
                        0.0, float(raw.get("continuation_baseline") or 0.0)
                    ),
                    observed_slices=max(0, int(raw.get("observed_slices") or 0)),
                    productive_slices=max(0, int(raw.get("productive_slices") or 0)),
                    usage_baseline={
                        str(key): float(value)
                        for key, value in usage_baseline.items()
                        if math.isfinite(float(value)) and float(value) >= 0
                    },
                    snapshot=dict(snapshot),
                )
            except (TypeError, ValueError):
                return None
            entries[str(raw_key)] = entry
        return entries

    def save(self, entries: Mapping[str, PersistedProgressEntry]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": PROGRESS_STATE_SCHEMA_VERSION,
            "campaign_id": self.campaign_id,
            "entries": {
                entry_id: {
                    "last_event_sequence": entry.last_event_sequence,
                    "cumulative_verified_gain": entry.cumulative_verified_gain,
                    "continuation_baseline": entry.continuation_baseline,
                    "observed_slices": entry.observed_slices,
                    "productive_slices": entry.productive_slices,
                    "usage_baseline": dict(entry.usage_baseline),
                    "snapshot": dict(entry.snapshot),
                }
                for entry_id, entry in sorted(entries.items())
            },
        }
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, self.path)


__all__ = [
    "CampaignProgressStateStore",
    "PROGRESS_STATE_SCHEMA_VERSION",
    "PersistedProgressEntry",
    "VERIFIED_PROGRESS_SIGNAL_VERSION",
    "VerifiedProgressSnapshot",
    "continuation_priority",
    "estimate_verified_progress",
    "merge_verified_progress_metrics",
    "normalized_progress_cost",
    "unavailable_progress",
]
