from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "v2.contracts/1"

# Obligation status has two independent classifications:
# * who may write it (Judge authority vs model/platform control); and
# * whether the historical result is terminal and therefore immutable.
# ``needs_evidence`` is Judge-owned but not terminal: it can be resolved by a
# bounded proof/revision cycle. Keeping these sets together prevents future
# modules from treating retryable Judge feedback as a final verdict.
OBLIGATION_JUDGE_STATUSES = frozenset(
    {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
        "needs_evidence",
    }
)
OBLIGATION_TERMINAL_STATUSES = frozenset(
    {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
        "closed",
    }
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


PRODUCT_RISK_MODE_VALUES = ("safe_mode", "manual_review", "open_mode")


class RiskMode(StrEnum):
    """Product risk modes used across V2 contracts."""

    SAFE_MODE = "safe_mode"
    MANUAL_REVIEW = "manual_review"
    OPEN_MODE = "open_mode"


def normalize_risk_mode(value: RiskMode | str | None, *, default: RiskMode = RiskMode.MANUAL_REVIEW) -> RiskMode:
    if value in (None, ""):
        return default
    if isinstance(value, RiskMode):
        return value
    return RiskMode(str(value).strip().lower())


def risk_mode_value(value: RiskMode | str | None, *, default: RiskMode = RiskMode.MANUAL_REVIEW) -> str:
    return normalize_risk_mode(value, default=default).value


def is_safe_risk_mode(value: RiskMode | str | None) -> bool:
    return normalize_risk_mode(value) is RiskMode.SAFE_MODE


def is_manual_review_risk_mode(value: RiskMode | str | None) -> bool:
    return normalize_risk_mode(value) is RiskMode.MANUAL_REVIEW


def is_open_risk_mode(value: RiskMode | str | None) -> bool:
    return normalize_risk_mode(value) is RiskMode.OPEN_MODE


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
    BELONGS_TO_DOMAIN = "belongs_to_domain"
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
    PAUSED = "paused"
    BUDGET_EXHAUSTED = "budget_exhausted"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class MissionType(StrEnum):
    WEB_ASSET = "web_asset"
    HOST_PENTEST = "host_pentest"


class MissionStatus(StrEnum):
    PLANNED = "planned"
    RUNNING = "running"
    WAITING_USER = "waiting_user"
    PAUSED = "paused"
    BUDGET_EXHAUSTED = "budget_exhausted"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ConversationType(StrEnum):
    PRIMARY = "primary"
    BRANCH = "branch"


class GraphRunStatus(StrEnum):
    PLANNED = "planned"
    RUNNING = "running"
    INTERRUPTED = "interrupted"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ActionRequestStatus(StrEnum):
    PROPOSED = "proposed"
    WAITING_USER = "waiting_user"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    FAILED = "failed"
    COMPLETED = "completed"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"


class ActionRequestDecision(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"
    CANCEL = "cancel"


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


class ToolResultFreshness(StrEnum):
    FRESH = "fresh"
    STALE = "stale"
    SUPERSEDED = "superseded"
    EXPIRED = "expired"
    UNKNOWN = "unknown"


class ToolArtifactKind(StrEnum):
    RAW_STDOUT = "raw_stdout"
    RAW_STDERR = "raw_stderr"
    COMBINED = "combined"
    STRUCTURED_JSON = "structured_json"
    SCREENSHOT = "screenshot"
    LOG = "log"
    OTHER = "other"


class ToolResultContextLane(StrEnum):
    PINNED = "pinned"
    HOT = "hot"
    RETRIEVED = "retrieved"
    DEFERRED = "deferred"


class ToolResourceReadMode(StrEnum):
    HEAD = "head"
    TAIL = "tail"
    RANGE = "range"
    GREP = "grep"
    JSONPATH = "jsonpath"
    FULL = "full"


class LayeredQuotas(ContractModel):
    passive_candidates: int = Field(default=10_000, ge=0)
    dns_verification: int = Field(default=5_000, ge=0)
    http_probe: int = Field(default=2000, ge=0)
    port_scan: int = Field(default=100, ge=0)
    deep_test_targets: int = Field(default=5, ge=0)
    auto_approve_candidates: bool = Field(default=True)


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
    #: Why this source says the asset exists, in the words of whoever produced it -- the intake
    #: planner's reason for a target it recognised, for instance.  The console phrases the ones
    #: it knows; anything else is the model's own words and is shown as it stands.
    note: str = ""


class BenchmarkObjectiveAdapter(ContractModel):
    """Declarative benchmark boundary; it never contains security reasoning."""

    schema_version: Literal["netsec.benchmark_objective_adapter/1"] = (
        "netsec.benchmark_objective_adapter/1"
    )
    adapter_id: str = Field(min_length=1, max_length=120)
    objective: str = Field(min_length=1, max_length=4000)
    target: str = Field(min_length=1, max_length=1000)
    proof_channel: str = Field(default="", max_length=1000)
    proof_payload_contract: dict[str, Any] = Field(default_factory=dict)
    proof_payload_mode: Literal["required_keys", "path_content_map"] = (
        "required_keys"
    )
    success_assertions: tuple[str, ...] = Field(default_factory=tuple)
    cleanup_requirements: tuple[str, ...] = Field(default_factory=tuple)
    submit_tool: str = Field(default="", max_length=120)
    oracle_url: str = Field(default="", max_length=1000)
    oracle_method: Literal["GET", "HEAD", "POST"] = "GET"
    #: Declarative interpretation of the oracle's machine verdict. Supported
    #: forms are JSON-path, HTTP-status and text-regex comparisons. The source
    #: may be a separate poll or the proof submission response itself.
    oracle_response_contract: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_oracle_contract(self) -> BenchmarkObjectiveAdapter:
        if not self.oracle_response_contract and not self.oracle_url:
            return self
        source = str(self.oracle_response_contract.get("source") or "poll")
        if self.oracle_url and not self.oracle_response_contract:
            raise ValueError(
                "oracle_response_contract is required when oracle_url is declared"
            )
        if source != "submit_response" and not self.oracle_url:
            raise ValueError("poll oracle contract requires oracle_url")
        return self


class ScopePolicySnapshot(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    snapshot_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    title: str = Field(default="", max_length=200)
    allowed_roots: tuple[str, ...] = Field(default_factory=tuple)
    denied_patterns: tuple[str, ...] = Field(default_factory=tuple)
    risk_mode: RiskMode = RiskMode.MANUAL_REVIEW
    quotas: LayeredQuotas = Field(default_factory=LayeredQuotas)
    time_window: TimeWindow | None = None
    credential_refs: tuple[CredentialRef, ...] = Field(default_factory=tuple)
    # Operator-authorized proof/verification channels: external services that
    # accept machine-verifiable impact proof (e.g. a benchmark evaluator's
    # /upload endpoint). They are OUTSIDE allowed_roots but explicitly
    # authorized for proof submission only, never for scanning/attack.
    proof_channels: tuple[str, ...] = Field(default_factory=tuple)
    # Benchmark/evaluator mode: when true the runtime injects benchmark
    # judgement protocol guidance and skips intermediate knowledge/skill
    # workers, concentrating tokens on the main agent. Ordinary engagements
    # leave this false; NETSEC_BENCHMARK_MODE env is the process-wide default.
    benchmark_mode: bool = False
    #: Optional declarative adapter boundary. The adapter supplies only the
    #: environment/objective/submission metadata; Host reasoning, evidence and
    #: Judge identity remain in the common Agent runtime.
    benchmark_adapter: BenchmarkObjectiveAdapter | None = None
    # Operator free-text task instruction carried permanently in the pinned
    # task_instruction context section (Strix-style instruction file):
    # RoE notes, benchmark objectives/submission hints, and an optional
    # per-project lab-module-profiles reference.
    roe_notes: str = Field(default="", max_length=4000)
    objectives: str = Field(default="", max_length=4000)
    lab_profile_ref: str = Field(default="", max_length=500)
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
    #: Which reading approved this asset: ``operator`` (a person approved it),
    #: ``platform_auto`` (the platform approved it inside the confirmed scope), or
    #: ``gate`` (an approved gate).  Empty while the asset is not approved.  The fact used
    #: to live only in the reason sentence of an approval event, so a console could not
    #: tell an auto-approved target from a person-approved one -- and the target-selection
    #: gate is supposed to present exactly the auto-approved set.
    approval_basis: str = ""
    # Stage 1 web coverage state: "uncovered" | "probing" | "live" |
    # "waf_blocked" | "no_response" | "assessed". Set by the deterministic
    # probe/assessment pipeline; informational, not a vulnerability verdict.
    web_coverage: str | None = None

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
    information_source: Literal["observation"] = "observation"
    evidence_id: str = Field(min_length=1)
    mission_id: str | None = None
    conversation_id: str | None = None
    graph_run_id: str | None = None
    stage: EvidenceStage
    target_binding: TargetBinding
    artifact_uri: str = Field(min_length=1)
    artifact_hash: str | None = None
    evidence_type: EvidenceType
    observed_at: datetime = Field(default_factory=utc_now)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class ToolArtifactReference(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    artifact_uri: str = Field(min_length=1)
    artifact_hash: str | None = None
    artifact_kind: ToolArtifactKind = ToolArtifactKind.OTHER
    mime_type: str = Field(default="text/plain", min_length=1)
    byte_count: int | None = Field(default=None, ge=0)
    preview: str = Field(default="", max_length=1200)
    read_modes: tuple[str, ...] = Field(default=("head", "tail", "range", "grep"))

    @field_validator("read_modes")
    @classmethod
    def normalize_read_modes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        allowed = {"head", "tail", "range", "grep", "jsonpath", "full"}
        modes = tuple(dict.fromkeys(str(item).strip().lower() for item in value if str(item).strip()))
        invalid = tuple(item for item in modes if item not in allowed)
        if invalid:
            raise ValueError(f"unsupported artifact read modes: {invalid}")
        return modes or ("head", "tail", "range", "grep")


class ToolResourceReadHint(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    uri: str = Field(min_length=1)
    label: str = Field(default="", max_length=160)
    reason: str = Field(default="", max_length=500)
    read_modes: tuple[str, ...] = Field(default=("head", "tail", "range", "grep"))
    suggested_query: str = Field(default="", max_length=260)
    max_preview_chars: int = Field(default=4000, ge=1, le=200_000)

    @field_validator("read_modes")
    @classmethod
    def normalize_read_modes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        allowed = {"head", "tail", "range", "grep", "jsonpath", "full"}
        modes = tuple(dict.fromkeys(str(item).strip().lower() for item in value if str(item).strip()))
        invalid = tuple(item for item in modes if item not in allowed)
        if invalid:
            raise ValueError(f"unsupported resource read modes: {invalid}")
        return modes or ("head", "tail", "range", "grep")


class ToolResourceReadRequest(ContractModel):
    """Focused on-demand read of a deferred tool artifact/resource.

    Agents should request a narrow slice first, then expand only when exact
    evidence, parser repair, or failure attribution requires it.
    """

    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    actor_id: str = Field(default="agent", min_length=1, max_length=120)
    uri: str = Field(min_length=1)
    mode: ToolResourceReadMode = ToolResourceReadMode.HEAD
    query: str = Field(default="", max_length=1000)
    start_line: int | None = Field(default=None, ge=1)
    line_count: int = Field(default=80, ge=1, le=2000)
    context_lines: int = Field(default=1, ge=0, le=12)
    max_matches: int = Field(default=40, ge=1, le=500)
    max_chars: int = Field(default=8000, ge=1, le=200_000)
    case_sensitive: bool = False
    expected_hash: str | None = Field(default=None, max_length=160)
    reason: str = Field(default="", max_length=600)


class ToolResourceReadMatch(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    line_number: int = Field(ge=1)
    text: str = Field(default="", max_length=4000)
    before: tuple[str, ...] = Field(default_factory=tuple)
    after: tuple[str, ...] = Field(default_factory=tuple)


class ToolResourceReadResponse(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    uri: str = Field(min_length=1)
    resolved_uri: str = Field(default="", max_length=2000)
    mode: ToolResourceReadMode
    status: Literal["ok", "not_found", "blocked", "unsupported", "error"] = "ok"
    mime_type: str = Field(default="text/plain", max_length=120)
    artifact_hash: str = Field(default="", max_length=160)
    byte_count: int = Field(default=0, ge=0)
    line_count: int = Field(default=0, ge=0)
    returned_line_start: int | None = Field(default=None, ge=1)
    returned_line_end: int | None = Field(default=None, ge=1)
    text: str = Field(default="", max_length=200_000)
    matches: tuple[ToolResourceReadMatch, ...] = Field(default_factory=tuple)
    json_value: Any | None = None
    truncated: bool = False
    cacheable: bool = True
    source_envelope_id: str = Field(default="", max_length=160)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class ToolResultContextPolicy(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    lane: ToolResultContextLane = ToolResultContextLane.HOT
    summary_in_prompt: bool = True
    facts_in_prompt: bool = True
    raw_body_in_prompt: bool = False
    cacheable: bool = True
    token_budget_hint: int = Field(default=900, ge=0)
    max_prompt_chars: int = Field(default=1400, ge=0, le=20_000)
    refresh_policy: str = Field(
        default="Keep compact facts hot; load raw artifacts on demand through resource_read/local_file_read.",
        max_length=500,
    )


class ToolResultEnvelope(ContractModel):
    """Versioned, model-facing summary for one tool execution.

    The envelope is the stable bridge between raw tool artifacts and LLM
    planning.  It keeps exact evidence addressable without forcing long
    stdout/stderr into every prompt turn.
    """

    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    information_source: Literal["observation", "knowledge"] = "observation"
    envelope_id: str = Field(min_length=1)
    engagement_id: str | None = None
    mission_id: str | None = None
    conversation_id: str | None = None
    graph_run_id: str | None = None
    run_id: str | None = None
    agent_role: str = Field(default="", max_length=120)
    worker_kind: str = Field(default="", max_length=120)
    tool_id: str = Field(min_length=1)
    tool_family: str = Field(default="", max_length=120)
    tool_version: str = Field(default="", max_length=160)
    command: tuple[str, ...] = Field(default_factory=tuple)
    request_arguments: dict[str, Any] = Field(default_factory=dict)
    status: str = Field(min_length=1, max_length=80)
    execution_status: str = Field(default="", max_length=80)
    observation_status: Literal[
        "captured",
        "not_captured",
        "blocked",
        "not_executed",
        "unknown",
    ] = "unknown"
    http_status_code: int | None = Field(default=None, ge=100, le=599)
    returncode: int | None = None
    summary: str = Field(default="", max_length=1600)
    result_preview: str = Field(default="", max_length=2400)
    key_facts: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    parsed_findings_preview: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    analyst_findings: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    failure_category: str = Field(default="", max_length=160)
    failure_class: str = Field(default="", max_length=160)
    target_binding: TargetBinding | None = None
    evidence_level: str = Field(default="", max_length=80)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[ToolArtifactReference, ...] = Field(default_factory=tuple)
    resource_hints: tuple[ToolResourceReadHint, ...] = Field(default_factory=tuple)
    observed_at: datetime = Field(default_factory=utc_now)
    valid_until: datetime | None = None
    freshness: ToolResultFreshness = ToolResultFreshness.FRESH
    supersedes: tuple[str, ...] = Field(default_factory=tuple)
    superseded_by: str | None = None
    staleness_reason: str = Field(default="", max_length=600)
    input_hash: str = Field(default="", max_length=160)
    output_hash: str = Field(default="", max_length=160)
    context_policy: ToolResultContextPolicy = Field(default_factory=ToolResultContextPolicy)
    warnings: tuple[str, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def validate_lifecycle_reason(self) -> ToolResultEnvelope:
        if self.freshness in {ToolResultFreshness.STALE, ToolResultFreshness.EXPIRED} and not self.staleness_reason:
            raise ValueError("stale or expired tool results require staleness_reason")
        if self.freshness is ToolResultFreshness.SUPERSEDED and not (self.superseded_by or self.staleness_reason):
            raise ValueError("superseded tool results require superseded_by or staleness_reason")
        return self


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
    channel_type: str = Field(default="", max_length=80)
    url: str = Field(default="", max_length=2048)
    param: str = Field(default="", max_length=200)
    method: str = Field(default="", max_length=16)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    # Deterministic Stage 2 validation plan derived from the channel/category:
    # {"tool": ..., "gate": ..., "command": ..., "phase": "l3_validation", "notes": ...}
    validation_plan: dict[str, Any] | None = None


# --- ASM -> Host hypothesis contract ---------------------------------------
#
# Stage 1 (ASM) reaches L4: it produces *hypotheses* with evidence criteria and
# suggested probes.  Stage 2 (Host) does the proving.  Both stages used to
# speak different vocabularies, so the handoff was "a list of assets that were
# assessed" instead of "a list of testable claims" and Host re-discovered the
# same fingerprints from scratch.  This is the single shared contract.


class HypothesisOrigin(StrEnum):
    ASM = "asm"
    HOST = "host"


#: Highest support an ASM-produced hypothesis may claim.  ASM never asserts a
#: confirmed/proven finding -- that is Host's job, and letting Stage 1 claim it
#: is exactly the "无证据的 confirmed" failure the acceptance criteria ban.
ASM_EVIDENCE_LEVEL_CEILING = "l4_hypothesis"

_EVIDENCE_LEVEL_RANK: dict[str, int] = {
    "l0_unknown": 0,
    "l1_observed": 1,
    "l2_attributed": 2,
    "l3_fingerprinted": 3,
    "l4_hypothesis": 4,
    "l5_confirmed": 5,
}


class Hypothesis(ContractModel):
    """One testable claim, produced by ASM (L4 max) or Host (L5 max)."""

    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    hypothesis_id: str = Field(min_length=1)
    origin: HypothesisOrigin
    target_binding: str = Field(min_length=1)
    claim: str = Field(min_length=1)
    # Stable display codes: `claim`/`evidence_criteria` stay verbatim (audit),
    # while these let a UI render a localized sentence instead of the backend's
    # English label.
    claim_code: str = Field(default="", max_length=120)
    claim_detail: str = Field(default="", max_length=600)
    criteria_code: str = Field(default="", max_length=120)
    # Why we believe it: the observed signals/fingerprints that motivated it.
    why: tuple[str, ...] = Field(default_factory=tuple)
    # What would confirm it, and what would falsify it.  A hypothesis without
    # these cannot be handed to Host as a work order.
    evidence_criteria: tuple[str, ...] = Field(min_length=1)
    falsification_criteria: tuple[str, ...] = Field(default_factory=tuple)
    suggested_probes: tuple[str, ...] = Field(default_factory=tuple)
    tools: tuple[str, ...] = Field(default_factory=tuple)
    required_depth: str = Field(default="", max_length=80)
    evidence_level: str = Field(default="l1_observed", min_length=1)
    evidence_level_cap: str = Field(default=ASM_EVIDENCE_LEVEL_CEILING, min_length=1)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    provenance: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def enforce_origin_evidence_ceiling(self) -> Hypothesis:
        level = _EVIDENCE_LEVEL_RANK.get(self.evidence_level)
        cap = _EVIDENCE_LEVEL_RANK.get(self.evidence_level_cap)
        if level is None:
            raise ValueError(f"unknown evidence_level {self.evidence_level!r}")
        if cap is None:
            raise ValueError(f"unknown evidence_level_cap {self.evidence_level_cap!r}")
        if level > cap:
            raise ValueError(
                f"evidence_level {self.evidence_level!r} exceeds evidence_level_cap {self.evidence_level_cap!r}"
            )
        if self.origin is HypothesisOrigin.ASM and cap > _EVIDENCE_LEVEL_RANK[ASM_EVIDENCE_LEVEL_CEILING]:
            raise ValueError(
                "a Stage 1 (ASM) hypothesis may not exceed "
                f"{ASM_EVIDENCE_LEVEL_CEILING!r}; confirmation belongs to the Host stage"
            )
        return self


class AttackPathStep(ContractModel):
    order: int = Field(default=1, ge=1)
    kind: Literal["asset", "service", "channel", "control", "impact"] = "asset"
    value: str = Field(min_length=1)
    asset_id: str = Field(default="")
    detail: str = Field(default="")


class ValidationStep(ContractModel):
    tool: str = Field(min_length=1)
    gate: str = Field(default="manual_review", min_length=1)
    command: str = Field(default="")
    notes: str = Field(default="")


class AttackPath(ContractModel):
    path_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    rationale: str = Field(default="")
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    priority: Literal["high", "medium", "low"] = "medium"
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    finding_ids: tuple[str, ...] = Field(default_factory=tuple)
    chain: tuple[AttackPathStep, ...] = Field(default_factory=tuple)
    validation_sequence: tuple[ValidationStep, ...] = Field(default_factory=tuple)
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    knowledge_refs: tuple[str, ...] = Field(default_factory=tuple)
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
    api_specs: tuple[str, ...] = Field(default_factory=tuple)
    admin_interfaces: tuple[str, ...] = Field(default_factory=tuple)
    login_interfaces: tuple[str, ...] = Field(default_factory=tuple)
    upload_endpoints: tuple[str, ...] = Field(default_factory=tuple)
    security_headers: dict[str, str] = Field(default_factory=dict)
    cors: str | None = None
    tls: str | None = None
    error_behavior: tuple[str, ...] = Field(default_factory=tuple)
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
    # Stage 1's L4 output, carried to Host as work orders rather than as "an
    # asset that was assessed".  ASM produces these; Host proves or falsifies
    # them (see Hypothesis.origin / evidence_level_cap).
    asm_hypotheses: tuple[Hypothesis, ...] = Field(default_factory=tuple)
    attack_paths: tuple[AttackPath, ...] = Field(default_factory=tuple)
    # Cross-target attack-chain membership: when a handoff participates in a
    # multi-target chain, later steps inherit earlier steps' evidence so the
    # host agent can reason about pivots, shared infrastructure and reuse.
    chain_id: str | None = None
    chain_step: int | None = Field(default=None, ge=1)
    chain_total: int | None = Field(default=None, ge=1)
    chain_evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    # Cross-step operational artifacts (credential refs, sessions, proxy
    # endpoints, webshell URLs, tokens).  ``value_ref`` never stores raw
    # secrets; it points at a runtime secret/evidence location.
    chain_artifacts: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    risk_mode: RiskMode = RiskMode.MANUAL_REVIEW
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
    mission_id: str | None = None
    conversation_id: str | None = None
    graph_run_id: str | None = None
    handoff: PentestHandoff
    execution_backend: Literal["langgraph_agent_worker"] = "langgraph_agent_worker"
    graph_entrypoint: str = Field(default="host_context_bootstrap", min_length=1, max_length=120)
    resume_checkpoint_id: str | None = None
    status: HostRunStatus = HostRunStatus.PREPARED
    execution_requested: bool = False
    process_id: int | None = None
    log_artifact_uri: str | None = None
    last_message: str | None = None
    exit_code: int | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    started_at: datetime | None = None
    completed_at: datetime | None = None

    @model_validator(mode="after")
    def validate_host_run_identity(self) -> HostRunRecord:
        if self.engagement_id != self.handoff.scope_snapshot.engagement_id:
            raise ValueError("HostRunRecord engagement_id must match handoff scope snapshot")
        if self.run_id != self.handoff.run_isolation.run_namespace:
            raise ValueError("HostRunRecord run_id must match handoff run namespace")
        return self


class AgentActionCandidate(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    action_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    mission_id: str | None = None
    conversation_id: str | None = None
    graph_run_id: str | None = None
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


class Mission(ContractModel):
    """User-visible testing objective inside one authorized Engagement."""

    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    mission_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    mission_type: MissionType
    title: str = Field(min_length=1, max_length=240)
    objective: str = Field(min_length=1, max_length=4000)
    status: MissionStatus = MissionStatus.PLANNED
    scope_snapshot_id: str = Field(min_length=1)
    primary_conversation_id: str = Field(min_length=1)
    active_graph_run_id: str | None = None
    parent_mission_id: str | None = None
    source_handoff_id: str | None = None
    target: TargetBinding | None = None
    host_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    knowledge_refs: tuple[str, ...] = Field(default_factory=tuple)
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    report_id: str | None = None
    report_status: Literal["draft", "in_review", "final"] | None = None
    report_revision: int = Field(default=0, ge=0)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_mission_lineage(self) -> Mission:
        if self.mission_type is MissionType.HOST_PENTEST and self.target is None:
            raise ValueError("host_pentest missions require a concrete target binding")
        return self


class ConversationRecord(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    conversation_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    mission_id: str = Field(min_length=1)
    conversation_type: ConversationType = ConversationType.PRIMARY
    title: str = Field(min_length=1, max_length=240)
    status: MissionStatus = MissionStatus.PLANNED
    runtime_session_id: str = Field(min_length=1)
    graph_thread_id: str = Field(min_length=1)
    root_task_id: str | None = None
    active_graph_run_id: str | None = None
    parent_conversation_id: str | None = None
    fork_checkpoint_id: str | None = None
    message_cursor: str | None = None
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    archived: bool = False
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class AgentGraphRunRecord(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    graph_run_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    mission_id: str = Field(min_length=1)
    conversation_id: str = Field(min_length=1)
    thread_id: str = Field(min_length=1)
    backend: str = Field(default="langgraph", min_length=1, max_length=80)
    checkpoint_durable: bool = False
    status: GraphRunStatus = GraphRunStatus.PLANNED
    entrypoint: str = Field(min_length=1)
    branch_id: str = Field(default="main", max_length=240)
    checkpoint_namespace: str = Field(default="", max_length=240)
    checkpoint_id: str | None = None
    parent_graph_run_id: str | None = None
    parent_checkpoint_id: str | None = None
    host_run_id: str | None = None
    current_node: str | None = None
    interrupt_action_request_id: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class ActionRequest(ContractModel):
    """Persistent Human-in-the-Loop request bound to a graph interrupt."""

    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    action_request_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    mission_id: str = Field(min_length=1)
    conversation_id: str = Field(min_length=1)
    graph_run_id: str = Field(min_length=1)
    host_run_id: str | None = None
    gate_type: str = Field(min_length=1, max_length=120)
    risk: str = Field(min_length=1, max_length=80)
    title: str = Field(min_length=1, max_length=240)
    proposed_action: str = Field(min_length=1, max_length=4000)
    target: TargetBinding | None = None
    status: ActionRequestStatus = ActionRequestStatus.WAITING_USER
    decision: ActionRequestDecision | None = None
    decision_reason: str | None = None
    decided_by: str | None = None
    decided_at: datetime | None = None
    # Immutable LangGraph interrupt snapshot. This payload binds the request to
    # the checkpoint/thread and records the exact assets/actions presented to
    # the operator. Decision attempts must never replace it.
    resume_payload: dict[str, Any] = Field(default_factory=dict)
    # The most recent operator-supplied resume values are projected separately
    # for UI/audit purposes. The complete attempt history remains in events.
    last_requested_resume_payload: dict[str, Any] = Field(default_factory=dict)
    execution_attempts: int = Field(default=0, ge=0)
    execution_error: str | None = Field(default=None, max_length=4000)
    execution_started_at: datetime | None = None
    execution_failed_at: datetime | None = None
    created_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime | None = None
    updated_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_decision_state(self) -> ActionRequest:
        decided = self.status in {ActionRequestStatus.APPROVED, ActionRequestStatus.REJECTED}
        if decided and not (self.decision and self.decided_by and self.decided_at):
            raise ValueError("approved/rejected action requests require a complete decision audit")
        return self


class AgentEvent(ContractModel):
    schema_version: Literal["v2.contracts/1"] = SCHEMA_VERSION
    event_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    mission_id: str | None = None
    conversation_id: str | None = None
    graph_run_id: str | None = None
    event_type: str = Field(min_length=1)
    actor: str = Field(min_length=1)
    run_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=utc_now)
