"""Cross-service contracts for normalized capability results."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from .base import V3Model, utc_now


CAPABILITY_RESULT_SCHEMA_VERSION = "netsec.runtime_v3_capability_result/1"


class CapabilityAsset(V3Model):
    asset_type: str = Field(min_length=1, max_length=80)
    value: str = Field(min_length=1, max_length=2000)
    attributes: dict[str, Any] = Field(default_factory=dict)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class CapabilityCoverage(V3Model):
    surface: str = Field(min_length=1, max_length=100)
    subject: str = Field(min_length=1, max_length=2000)
    state: Literal[
        "observed",
        "observed_negative",
        "unknown",
        "blocked",
        "unavailable",
    ]
    summary: str = Field(default="", max_length=2000)
    details: dict[str, Any] = Field(default_factory=dict)


class CapabilitySignal(V3Model):
    signal_type: str = Field(min_length=1, max_length=120)
    summary: str = Field(default="", max_length=2000)
    details: dict[str, Any] = Field(default_factory=dict)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class CapabilityRelation(V3Model):
    relation_type: str = Field(min_length=1, max_length=120)
    source_type: str = Field(min_length=1, max_length=80)
    source_value: str = Field(min_length=1, max_length=2000)
    target_type: str = Field(min_length=1, max_length=80)
    target_value: str = Field(min_length=1, max_length=2000)
    attributes: dict[str, Any] = Field(default_factory=dict)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class CapabilityDelivery(V3Model):
    kind: Literal[
        "flag_candidate",
        "answer",
        "submission",
        "evaluator",
        "repair",
    ]
    status: Literal[
        "accepted",
        "rejected",
        "pending",
        "unknown",
        "unverified",
    ]
    answer_present: bool = False
    answer: str = ""
    answer_sha256: str = ""
    completion: Literal["complete", "partial", "none", "unknown"] = "unknown"
    completed_count: int | None = Field(default=None, ge=0)
    total_count: int | None = Field(default=None, ge=1)
    submission_id: str = ""
    score: float | None = None


class NormalizedCapabilityResult(V3Model):
    schema_version: Literal[
        "netsec.runtime_v3_capability_result/1"
    ] = CAPABILITY_RESULT_SCHEMA_VERSION
    result_id: str
    project_id: str = ""
    work_session_id: str = ""
    run_id: str
    observation_id: str
    capability_id: str
    result_kind: str
    target: str = ""
    status: str = "ok"
    trust_level: str = "capability"
    provider: str = ""
    capability_version: str = ""
    action_id: str = ""
    duration_ms: int | None = Field(default=None, ge=0)
    environment_id: str = ""
    environment_kind: str = ""
    redaction_state: Literal["structured_bounded", "unknown"] = (
        "structured_bounded"
    )
    observed_at: datetime = Field(default_factory=utc_now)
    assets: tuple[CapabilityAsset, ...] = Field(default_factory=tuple)
    coverage: tuple[CapabilityCoverage, ...] = Field(default_factory=tuple)
    signals: tuple[CapabilitySignal, ...] = Field(default_factory=tuple)
    relations: tuple[CapabilityRelation, ...] = Field(default_factory=tuple)
    delivery: CapabilityDelivery | None = None
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_ids: tuple[str, ...] = Field(default_factory=tuple)
    truncated: bool = False
    unclassified: bool = False


def bounded_text(value: Any, limit: int = 512) -> str:
    return str(value or "").strip()[:limit]


def bounded_strings(value: Any, *, limit: int = 256) -> tuple[str, ...]:
    if isinstance(value, str):
        values: Iterable[Any] = (value,)
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        values = value
    else:
        values = ()
    cleaned = tuple(
        dict.fromkeys(str(item).strip()[:1000] for item in values if str(item).strip())
    )
    return cleaned[:limit]


def mapping_rows(value: Any, *, limit: int = 256) -> list[Mapping[str, Any]]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return []
    return [item for item in value[:limit] if isinstance(item, Mapping)]


def integer_or_default(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def capability_asset(
    asset_type: str,
    value: Any,
    *,
    attributes: Mapping[str, Any] | None = None,
    confidence: float | None = None,
) -> CapabilityAsset:
    return CapabilityAsset(
        asset_type=asset_type,
        value=str(value).strip()[:2000],
        attributes=dict(attributes or {}),
        confidence=confidence,
    )


def capability_coverage(
    surface: str,
    subject: Any,
    state: str,
    *,
    summary: str = "",
    details: Mapping[str, Any] | None = None,
) -> CapabilityCoverage:
    return CapabilityCoverage(
        surface=surface[:100],
        subject=str(subject or surface).strip()[:2000] or surface,
        state=state,  # type: ignore[arg-type]
        summary=str(summary or "")[:2000],
        details=dict(details or {}),
    )


def capability_signal(
    signal_type: str,
    *,
    summary: str = "",
    details: Mapping[str, Any] | None = None,
    confidence: float | None = None,
) -> CapabilitySignal:
    return CapabilitySignal(
        signal_type=signal_type[:120],
        summary=str(summary or "")[:2000],
        details=dict(details or {}),
        confidence=confidence,
    )


def capability_relation(
    relation_type: str,
    source_type: str,
    source_value: Any,
    target_type: str,
    target_value: Any,
    *,
    attributes: Mapping[str, Any] | None = None,
    confidence: float | None = None,
) -> CapabilityRelation:
    return CapabilityRelation(
        relation_type=relation_type[:120],
        source_type=source_type[:80],
        source_value=str(source_value).strip()[:2000],
        target_type=target_type[:80],
        target_value=str(target_value).strip()[:2000],
        attributes=dict(attributes or {}),
        confidence=confidence,
    )
