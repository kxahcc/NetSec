from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "v2.contracts/1"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RiskMode(StrEnum):
    SAFE_RECON = "safe_recon"
    STANDARD_VERIFY = "standard_verify"
    RCE_CONFIRM = "rce_confirm"
    CRASH_CONFIRM = "crash_confirm"
    FULL_LAB = "full_lab"


class AssetType(StrEnum):
    ROOT_DOMAIN = "root_domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    CIDR = "cidr"
    ASN = "asn"
    URL = "url"
    SERVICE = "service"
    CERTIFICATE = "certificate"


class AssetStatus(StrEnum):
    CANDIDATE = "candidate"
    APPROVED = "approved"
    REJECTED = "rejected"
    OUT_OF_SCOPE = "out_of_scope"
    RETIRED = "retired"


class OwnershipConfidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class RelationType(StrEnum):
    RESOLVES_TO = "resolves_to"
    CNAME_TO = "cname_to"
    BELONGS_TO_ASN = "belongs_to_asn"
    CERTIFICATE_NAMES = "certificate_names"
    REDIRECTS_TO = "redirects_to"
    HOSTS_SERVICE = "hosts_service"
    SAME_SERVICE_IDENTITY = "same_service_identity"
    OBSERVED_ON = "observed_on"


class EvidenceStage(StrEnum):
    WEB_ASSET = "web_asset"
    HOST_PENTEST = "host_pentest"


class EvidenceType(StrEnum):
    RAW_OUTPUT = "raw_output"
    CALLBACK = "callback"
    READBACK = "readback"
    SESSION = "session"
    SCREENSHOT = "screenshot"
    BEFORE_AFTER = "before_after"
    OPERATOR_DECISION = "operator_decision"
    REPORT_FRAGMENT = "report_fragment"


class ApprovalDecisionType(StrEnum):
    APPROVE_ASSETS = "approve_assets"
    REJECT_ASSETS = "reject_assets"
    ADJUST_QUOTA = "adjust_quota"
    SELECT_TARGETS = "select_targets"
    SELECT_SKILL = "select_skill"
    APPROVE_HIGH_RISK_ACTION = "approve_high_risk_action"
    REJECT_HIGH_RISK_ACTION = "reject_high_risk_action"
    RESUME_CHECKPOINT = "resume_checkpoint"
    FORK_BRANCH = "fork_branch"


class HostRunStatus(StrEnum):
    PREPARED = "prepared"
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentActionCandidateStatus(StrEnum):
    PROPOSED = "proposed"
    AWAITING_USER = "awaiting_user"
    READY_FOR_RETRY = "ready_for_retry"
    REJECTED = "rejected"
    COMPLETED = "completed"
    SUPERSEDED = "superseded"


class AgentActionRisk(StrEnum):
    LOCAL_ENVIRONMENT = "local_environment"
    STAGE1_SAFE_PROFILE = "stage1_safe_profile"
    POLICY_REVIEW = "policy_review"
    HIGH_RISK_GATE = "high_risk_gate"


class LayeredQuotas(ContractModel):
    passive_candidates: int = Field(default=10_000, ge=0)
    dns_verification: int = Field(default=5_000, ge=0)
    http_probe: int = Field(default=500, ge=0)
    port_scan: int = Field(default=100, ge=0)
    deep_test_targets: int = Field(default=5, ge=0)


class TimeWindow(ContractModel):
    start_at: datetime
    end_at: datetime

    @model_validator(mode="after")
    def validate_order(self) -> TimeWindow:
        if self.end_at <= self.start_at:
            raise ValueError("time_window.end_at must be after start_at")
        return self


class CredentialRef(ContractModel):
    ref_id: str = Field(min_length=1)
    provider: str = Field(default="keyring", min_length=1)
    purpose: str = Field(min_length=1)


class SourceReference(ContractModel):
    source_id: str = Field(min_length=1)
    source_type: str = Field(min_length=1)
    uri: str | None = None
    fetched_at: datetime = Field(default_factory=utc_now)
    content_hash: str | None = None
    ttl_seconds: int | None = Field(default=None, ge=0)


class ScopePolicySnapshot(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    snapshot_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    allowed_roots: tuple[str, ...] = Field(default_factory=tuple)
    denied_patterns: tuple[str, ...] = Field(default_factory=tuple)
    risk_mode: RiskMode = RiskMode.SAFE_RECON
    quotas: LayeredQuotas = Field(default_factory=LayeredQuotas)
    time_window: TimeWindow | None = None
    credential_refs: tuple[CredentialRef, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("allowed_roots")
    @classmethod
    def require_allowed_roots(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("allowed_roots must contain at least one root")
        return value


class Asset(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    asset_id: str = Field(min_length=1)
    asset_type: AssetType
    value: str = Field(min_length=1)
    status: AssetStatus = AssetStatus.CANDIDATE
    ownership_confidence: OwnershipConfidence = OwnershipConfidence.UNKNOWN
    risk_flags: tuple[str, ...] = Field(default_factory=tuple)
    sources: tuple[SourceReference, ...] = Field(default_factory=tuple)
    scope_snapshot_id: str | None = None
    approved_at: datetime | None = None

    @model_validator(mode="after")
    def validate_approval_binding(self) -> Asset:
        if self.status is AssetStatus.APPROVED and not self.scope_snapshot_id:
            raise ValueError("approved assets must bind to a scope_snapshot_id")
        return self


class TargetBinding(ContractModel):
    asset_id: str | None = None
    domain: str | None = None
    ip: str | None = None
    url: str | None = None
    service: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    run_id: str | None = None

    @model_validator(mode="after")
    def require_binding(self) -> TargetBinding:
        if not any((self.asset_id, self.domain, self.ip, self.url, self.service, self.run_id)):
            raise ValueError("target binding must identify at least one target dimension")
        return self


class EvidenceReference(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    evidence_id: str = Field(min_length=1)
    stage: EvidenceStage
    target_binding: TargetBinding
    artifact_uri: str = Field(min_length=1)
    artifact_hash: str | None = None
    evidence_type: EvidenceType
    observed_at: datetime = Field(default_factory=utc_now)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class AssetRelation(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    relation_id: str = Field(min_length=1)
    from_asset_id: str = Field(min_length=1)
    to_asset_id: str = Field(min_length=1)
    relation_type: RelationType
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)


class CandidateFinding(ContractModel):
    finding_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity_signal: str = Field(default="unknown", min_length=1)
    stage_cap: str = Field(default="l3_candidate", min_length=1)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)


class RecommendedPath(ContractModel):
    path_id: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    knowledge_refs: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)


class WebServiceObservation(ContractModel):
    service_id: str = Field(min_length=1)
    host: str = Field(min_length=1)
    port: int | None = Field(default=None, ge=1, le=65535)
    service: str = Field(min_length=1)
    scheme: str | None = None
    url: str | None = None
    status_code: int | None = Field(default=None, ge=100, le=999)
    title: str | None = None
    technologies: tuple[str, ...] = Field(default_factory=tuple)
    source_tool: str | None = None
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)


class WebSurface(ContractModel):
    urls: tuple[str, ...] = Field(default_factory=tuple)
    observed_paths: tuple[str, ...] = Field(default_factory=tuple)
    api_endpoints: tuple[str, ...] = Field(default_factory=tuple)
    admin_interfaces: tuple[str, ...] = Field(default_factory=tuple)
    login_interfaces: tuple[str, ...] = Field(default_factory=tuple)
    exposure_signals: tuple[str, ...] = Field(default_factory=tuple)
    technologies: tuple[str, ...] = Field(default_factory=tuple)
    waf: str | None = None
    cdn: str | None = None
    services: tuple[str, ...] = Field(default_factory=tuple)
    service_observations: tuple[WebServiceObservation, ...] = Field(default_factory=tuple)
    screenshots: tuple[EvidenceReference, ...] = Field(default_factory=tuple)


class AssetAssessmentPackage(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    package_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    scope_snapshot_id: str = Field(min_length=1)
    approved_assets: tuple[Asset, ...] = Field(default_factory=tuple)
    relations: tuple[AssetRelation, ...] = Field(default_factory=tuple)
    resolution_snapshot: dict[str, Any] = Field(default_factory=dict)
    web_surface: WebSurface = Field(default_factory=WebSurface)
    candidate_findings: tuple[CandidateFinding, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    recommended_paths: tuple[RecommendedPath, ...] = Field(default_factory=tuple)

    @field_validator("approved_assets")
    @classmethod
    def require_approved_assets(cls, assets: tuple[Asset, ...]) -> tuple[Asset, ...]:
        for asset in assets:
            if asset.status is not AssetStatus.APPROVED:
                raise ValueError(f"asset {asset.asset_id} is not approved")
        return assets


class PentestTarget(ContractModel):
    asset_id: str = Field(min_length=1)
    host: str | None = None
    ip: str | None = None
    url: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    service: str | None = None
    resolved_at: datetime | None = None
    resolution_locked: bool = True

    @model_validator(mode="after")
    def require_concrete_target(self) -> PentestTarget:
        if not any((self.host, self.ip, self.url)):
            raise ValueError("pentest target must include host, ip, or url")
        return self


class RunIsolation(ContractModel):
    run_namespace: str = Field(min_length=1)
    evidence_namespace: str = Field(min_length=1)
    approval_queue_id: str = Field(min_length=1)
    budget_token_limit: int | None = Field(default=None, ge=1)
    max_parallel_high_risk_actions: int = Field(default=1, ge=1)
    high_risk_serial: bool = True

    @model_validator(mode="after")
    def require_serial_high_risk(self) -> RunIsolation:
        if not self.high_risk_serial or self.max_parallel_high_risk_actions != 1:
            raise ValueError("high-risk Host Agent actions must be serial by default")
        return self


class PentestHandoff(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    handoff_id: str = Field(min_length=1)
    source_package_id: str = Field(min_length=1)
    target: PentestTarget
    approved_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    scope_snapshot: ScopePolicySnapshot
    service_findings: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    hypotheses: tuple[CandidateFinding, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    risk_mode: RiskMode = RiskMode.SAFE_RECON
    run_isolation: RunIsolation

    @model_validator(mode="after")
    def validate_target_approval(self) -> PentestHandoff:
        if self.target.asset_id not in self.approved_asset_ids:
            raise ValueError("handoff target asset_id must be in approved_asset_ids")
        return self


class HostRunRecord(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    run_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    handoff: PentestHandoff
    invocation_command: tuple[str, ...] = Field(min_length=1)
    status: HostRunStatus = HostRunStatus.PREPARED
    execution_requested: bool = False
    process_id: int | None = Field(default=None, ge=1)
    log_artifact_uri: str | None = None
    last_message: str | None = None
    exit_code: int | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    started_at: datetime | None = None
    completed_at: datetime | None = None

    @model_validator(mode="after")
    def validate_host_run_invocation(self) -> HostRunRecord:
        command = tuple(part.strip() for part in self.invocation_command if part.strip())
        if "present" in command:
            raise ValueError("HostRunRecord must not use the legacy present path")
        if "run" not in command and not ("runs" in command and "resume" in command):
            raise ValueError("HostRunRecord invocation must target the V1 run or resume entrypoint")
        if self.engagement_id != self.handoff.scope_snapshot.engagement_id:
            raise ValueError("HostRunRecord engagement_id must match handoff scope snapshot")
        if self.run_id != self.handoff.run_isolation.run_namespace:
            raise ValueError("HostRunRecord run_id must match handoff run namespace")
        return self


class AgentActionCandidate(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    action_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    agent_role: str = Field(min_length=1)
    source_run_id: str | None = None
    source_plan_id: str | None = None
    source_action_id: str | None = None
    action_type: str = Field(min_length=1)
    title: str = Field(min_length=1)
    status: AgentActionCandidateStatus = AgentActionCandidateStatus.PROPOSED
    risk: AgentActionRisk = AgentActionRisk.STAGE1_SAFE_PROFILE
    requires_user_confirmation: bool = False
    auto_retry_eligible: bool = False
    retry_after_action: bool = True
    affected_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    affected_targets: tuple[str, ...] = Field(default_factory=tuple)
    tool_names: tuple[str, ...] = Field(default_factory=tuple)
    operator_action: str = Field(min_length=1)
    agent_instruction: str = Field(min_length=1)
    suggested_profile_updates: dict[str, Any] = Field(default_factory=dict)
    suggested_readiness_checks: tuple[str, ...] = Field(default_factory=tuple)
    safety_notes: tuple[str, ...] = Field(default_factory=tuple)
    approved_by: str | None = None
    approved_at: datetime | None = None
    rejected_by: str | None = None
    rejected_at: datetime | None = None
    completed_by: str | None = None
    completed_at: datetime | None = None
    decision_reason: str | None = None
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_action_gate(self) -> AgentActionCandidate:
        user_confirmed = bool(self.approved_by and self.approved_at)
        if (
            self.requires_user_confirmation
            and self.status is AgentActionCandidateStatus.READY_FOR_RETRY
            and not user_confirmed
        ):
            raise ValueError("actions requiring user confirmation cannot be ready_for_retry before approval")
        if self.requires_user_confirmation and self.auto_retry_eligible and not user_confirmed:
            raise ValueError("pre-approval action candidates cannot both require user confirmation and be auto retry eligible")
        if (self.rejected_by or self.rejected_at) and self.status is not AgentActionCandidateStatus.REJECTED:
            raise ValueError("rejected action candidates must have rejected status")
        if (self.completed_by or self.completed_at) and self.status is not AgentActionCandidateStatus.COMPLETED:
            raise ValueError("completed action candidates must have completed status")
        return self


class ApprovalDecision(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    decision_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    decision_type: ApprovalDecisionType
    actor_id: str = Field(min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    reason: str | None = None
    created_at: datetime = Field(default_factory=utc_now)


class AgentEvent(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    event_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    actor: str = Field(min_length=1)
    run_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=utc_now)
