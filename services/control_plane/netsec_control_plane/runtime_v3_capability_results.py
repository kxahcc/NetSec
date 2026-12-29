"""Entrypoint for structured capability-result normalization."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from agent.verification.evidence_redaction import clean_omitted_text
from netsec_runtime_v3_contracts import NormalizedCapabilityResult, Observation
from netsec_web_intel_service import provenance_target as _provenance_target

from .runtime_v3_capability_result_dispatch import dispatch_capability_result
from .runtime_v3_product_base import utc_now
from .runtime_v3_product_utils import stable_id


_OMISSION_MARKER = re.compile(
    r"\[(?:REDACTED|encoded data omitted|binary data omitted)\]|"
    r"(?:敏感内容已隐去|sensitive(?: content| value) removed|"
    r"内部标识已略|internal identifier omitted|摘要已略|digest omitted|"
    r"未验证候选结果已隐去|unverified candidate omitted)",
    re.IGNORECASE,
)


def _clean_visible_value(value: Any) -> Any:
    """Omit legacy redaction labels from user-facing capability projections."""

    if isinstance(value, str):
        return clean_omitted_text(value) if _OMISSION_MARKER.search(value) else value
    if isinstance(value, Mapping):
        return {str(key): _clean_visible_value(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return tuple(_clean_visible_value(item) for item in value)
    if isinstance(value, list):
        return [_clean_visible_value(item) for item in value]
    return value


def normalize_observation(
    observation: Observation,
    *,
    project_id: str = "",
    work_session_id: str = "",
    evidence_ids: Sequence[str] = (),
    action_id: str = "",
    duration_ms: int | None = None,
    environment_id: str = "",
    environment_kind: str = "",
) -> NormalizedCapabilityResult:
    """Convert one Runtime V3 observation into a provenance-preserving result."""

    kind = str(observation.kind or "capability_result")
    payload = dict(observation.payload or {})
    assets, coverage, signals, relations, delivery, handled = (
        dispatch_capability_result(kind, payload, observation)
    )
    merged_evidence = tuple(
        dict.fromkeys(
            (
                *[str(item) for item in evidence_ids if str(item)],
                *[
                    item.evidence_id
                    for item in observation.evidence_refs
                    if item.evidence_id
                ],
            )
        )
    )
    artifact_ids = tuple(
        dict.fromkeys(
            item.artifact_id for item in observation.artifact_refs if item.artifact_id
        )
    )
    provider = str(payload.get("capability_provider") or "").strip()
    if not provider:
        attempts = payload.get("provider_attempts")
        if isinstance(attempts, (list, tuple)):
            for attempt in reversed(attempts):
                if isinstance(attempt, Mapping) and str(
                    attempt.get("provider") or ""
                ).strip():
                    provider = str(attempt["provider"]).strip()
                    break
    capability_version = str(payload.get("capability_version") or "").strip()
    if duration_ms is None:
        raw_duration = payload.get("duration_ms")
        if isinstance(raw_duration, (int, float)) and not isinstance(
            raw_duration, bool
        ):
            duration_ms = max(0, int(raw_duration))
    elif duration_ms < 0:
        duration_ms = 0
    observed_at: datetime = observation.observed_at or utc_now()
    result = NormalizedCapabilityResult(
        result_id=stable_id(
            "cres",
            [
                observation.run_id,
                observation.observation_id,
                kind,
                observation.source_capability,
            ],
        ),
        project_id=project_id,
        work_session_id=work_session_id,
        run_id=observation.run_id,
        observation_id=observation.observation_id,
        capability_id=observation.source_capability,
        result_kind=kind,
        target=_provenance_target(observation.target),
        status=observation.status,
        trust_level=observation.trust_level,
        provider=provider[:160],
        capability_version=capability_version[:80],
        action_id=str(action_id or "")[:200],
        duration_ms=duration_ms,
        environment_id=str(environment_id or "")[:200],
        environment_kind=str(environment_kind or "")[:80],
        redaction_state="structured_bounded",
        observed_at=observed_at,
        assets=tuple(assets),
        coverage=tuple(coverage),
        signals=tuple(signals),
        relations=tuple(relations),
        delivery=delivery,
        evidence_ids=merged_evidence,
        artifact_ids=artifact_ids,
        truncated=bool(
            payload.get("truncated")
            or payload.get("resource_truncated")
            or payload.get("scripts_truncated")
        ),
        unclassified=not handled,
    )
    dumped = result.model_dump(mode="python")
    cleaned = _clean_visible_value(dumped)
    return result if cleaned == dumped else NormalizedCapabilityResult.model_validate(cleaned)


__all__ = ["normalize_observation"]
