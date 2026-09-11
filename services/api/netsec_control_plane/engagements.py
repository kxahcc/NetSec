from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from netsec_v2_contracts import LayeredQuotas, RiskMode, ScopePolicySnapshot
from netsec_web_intel_agent import normalize_asset_value
from netsec_v2_contracts import AssetType
from .localization import ResponseLanguage


class EngagementCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    engagement_id: str = Field(default_factory=lambda: f"eng_{uuid4().hex}", min_length=1)
    title: str = Field(default="", max_length=200)
    root_domains: tuple[str, ...] = Field(default_factory=tuple)
    root_urls: tuple[str, ...] = Field(default_factory=tuple)
    cidrs: tuple[str, ...] = Field(default_factory=tuple)
    asns: tuple[str, ...] = Field(default_factory=tuple)
    denied_patterns: tuple[str, ...] = Field(default_factory=tuple)
    risk_mode: RiskMode = RiskMode.OPEN_MODE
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
    lab_profile_content: str = Field(default="", max_length=200_000)
    demo_mode: bool = False
    # Operator language for this engagement.  Worker prompts, agent summaries
    # and operator-facing next actions are authored in this language, so it is
    # captured at creation time instead of relying on the platform default.
    response_language: ResponseLanguage = "en-US"

    @field_validator("root_domains", "root_urls", "cidrs", "asns", "denied_patterns")
    @classmethod
    def strip_items(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(item.strip() for item in value if item.strip())

    @field_validator("allowed_methods")
    @classmethod
    def normalize_allowed_methods(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(item.strip().upper() for item in value if item.strip()))


_LAB_PROFILE_DIR = Path("runtime/state/lab-profiles")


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
        lab_profile_ref=_resolve_lab_profile_ref(request),
        title=request.title.strip(),
    )


def _resolve_lab_profile_ref(request: EngagementCreateRequest) -> str:
    """Resolve the optional per-project lab profile reference.

    Either the operator uploads a YAML profile inline (``lab_profile_content``),
    in which case we persist it under ``runtime/state/lab-profiles`` and return a
    stable relative path, or they select an existing profile under ``configs/``
    or ``runtime/state/lab-profiles`` via ``lab_profile_ref``.
    """
    content = request.lab_profile_content.strip()
    if content:
        try:
            import yaml  # noqa: PLC0415 - local import keeps startup light
            parsed = yaml.safe_load(content)
        except Exception as exc:  # noqa: BLE001 - wrap for a clean API error
            raise ValueError(f"lab_profile_content is not valid YAML: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("lab_profile_content must be a YAML mapping")
        _LAB_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
        target = _LAB_PROFILE_DIR / f"{digest}.yaml"
        target.write_text(content, encoding="utf-8")
        return _relative_to_cwd(target)

    ref = request.lab_profile_ref.strip()
    if not ref:
        return ""
    path = Path(ref)
    if not path.is_file():
        raise ValueError(f"lab_profile_ref does not exist: {ref}")
    resolved = path.resolve()
    allowed_roots = (_LAB_PROFILE_DIR.resolve(), Path("configs").resolve())
    if not any(resolved == root or root in resolved.parents for root in allowed_roots):
        raise ValueError("lab_profile_ref must point under configs/ or runtime/state/lab-profiles/")
    return _relative_to_cwd(resolved)


def _relative_to_cwd(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError as exc:
        raise ValueError(f"lab profile path must be inside the workspace: {path}") from exc


def _normalized_allowed_roots(request: EngagementCreateRequest) -> tuple[str, ...]:
    roots: list[str] = []
    roots.extend(normalize_asset_value(AssetType.ROOT_DOMAIN, value) for value in request.root_domains)
    roots.extend(normalize_asset_value(AssetType.URL, value) for value in request.root_urls)
    roots.extend(normalize_asset_value(AssetType.CIDR, value) for value in request.cidrs)
    roots.extend(normalize_asset_value(AssetType.ASN, value) for value in request.asns)
    return tuple(sorted(set(roots)))
