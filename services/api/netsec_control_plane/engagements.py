from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from netsec_v2_contracts import LayeredQuotas, RiskMode, ScopePolicySnapshot
from netsec_web_intel_agent import normalize_asset_value
from netsec_v2_contracts import AssetType


class EngagementCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    engagement_id: str = Field(default_factory=lambda: f"eng_{uuid4().hex}", min_length=1)
    title: str = Field(default="", max_length=200)
    root_domains: tuple[str, ...] = Field(default_factory=tuple)
    root_urls: tuple[str, ...] = Field(default_factory=tuple)
    cidrs: tuple[str, ...] = Field(default_factory=tuple)
    asns: tuple[str, ...] = Field(default_factory=tuple)
    denied_patterns: tuple[str, ...] = Field(default_factory=tuple)
    risk_mode: RiskMode = RiskMode.MANUAL_REVIEW
    quotas: LayeredQuotas = Field(default_factory=LayeredQuotas)
    proof_channels: tuple[str, ...] = Field(default_factory=tuple)
    benchmark_mode: bool = False
    allowed_methods: tuple[str, ...] = Field(default_factory=lambda: ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"))
    destructive_max_score: int = Field(default=4, ge=0, le=4)
    allow_authenticated: bool = True
    allow_canary: bool = True
    allow_oob: bool = True
    time_window_start: datetime | None = None
    time_window_end: datetime | None = None
    roe_notes: str = Field(default="", max_length=4000)
    objectives: str = Field(default="", max_length=4000)
    lab_profile_ref: str = Field(default="", max_length=500)
    demo_mode: bool = False

    @field_validator("root_domains", "root_urls", "cidrs", "asns", "denied_patterns")
    @classmethod
    def strip_items(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(item.strip() for item in value if item.strip())

    @field_validator("allowed_methods")
    @classmethod
    def normalize_allowed_methods(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(item.strip().upper() for item in value if item.strip()))


def create_scope_policy_snapshot(request: EngagementCreateRequest) -> ScopePolicySnapshot:
    allowed_roots = _normalized_allowed_roots(request)
    if not allowed_roots:
        raise ValueError("engagement requires at least one root_domain, cidr, or asn")
    return ScopePolicySnapshot(
        snapshot_id=f"scope_{uuid4().hex}",
        engagement_id=request.engagement_id,
        allowed_roots=allowed_roots,
        denied_patterns=tuple(sorted(set(request.denied_patterns))),
        risk_mode=request.risk_mode,
        quotas=request.quotas,
        proof_channels=tuple(sorted(set(item.strip() for item in request.proof_channels if item.strip()))),
        benchmark_mode=request.benchmark_mode,
        roe_notes=request.roe_notes.strip(),
        objectives=request.objectives.strip(),
        lab_profile_ref=request.lab_profile_ref.strip(),
        title=request.title.strip(),
    )


def _normalized_allowed_roots(request: EngagementCreateRequest) -> tuple[str, ...]:
    roots: list[str] = []
    roots.extend(normalize_asset_value(AssetType.ROOT_DOMAIN, value) for value in request.root_domains)
    roots.extend(normalize_asset_value(AssetType.URL, value) for value in request.root_urls)
    roots.extend(normalize_asset_value(AssetType.CIDR, value) for value in request.cidrs)
    roots.extend(normalize_asset_value(AssetType.ASN, value) for value in request.asns)
    return tuple(sorted(set(roots)))
