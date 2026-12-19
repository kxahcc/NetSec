"""Contracts for normalized, provenance-preserving capability results."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from .runtime_v3_product_base import ProductModel, utc_now


CAPABILITY_RESULT_SCHEMA_VERSION = (
    "netsec.runtime_v3_capability_result/1"
)


class CapabilityAsset(ProductModel):
    asset_type: str = Field(min_length=1, max_length=80)
    value: str = Field(min_length=1, max_length=2000)
    attributes: dict[str, Any] = Field(default_factory=dict)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class CapabilityCoverage(ProductModel):
    surface: str = Field(min_length=1, max_length=100)
    subject: str = Field(min_length=1, max_length=2000)
    state: Literal[
        "observed", "observed_negative", "unknown", "blocked", "unavailable"
    ]
    summary: str = Field(default="", max_length=2000)
    details: dict[str, Any] = Field(default_factory=dict)


class CapabilitySignal(ProductModel):
    signal_type: str = Field(min_length=1, max_length=120)
    summary: str = Field(default="", max_length=2000)
    details: dict[str, Any] = Field(default_factory=dict)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class CapabilityDelivery(ProductModel):
    kind: Literal[
        "flag_candidate", "answer", "submission", "evaluator", "repair"
    ]
    status: Literal[
        "accepted", "rejected", "pending", "unknown", "unverified"
    ]
    answer_present: bool = False
    answer: str = ""
    answer_sha256: str = ""
    submission_id: str = ""
    score: float | None = None


class NormalizedCapabilityResult(ProductModel):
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
    delivery: CapabilityDelivery | None = None
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_ids: tuple[str, ...] = Field(default_factory=tuple)
    truncated: bool = False
    unclassified: bool = False
