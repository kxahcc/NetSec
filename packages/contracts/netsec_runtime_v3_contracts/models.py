from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime
from enum import StrEnum
from typing import Any, Iterable, Literal, Mapping

from pydantic import Field, field_validator, model_validator

from .base import V3Model, utc_now
from .base_tools import is_resident_base_capability
from .harness_metrics_contracts import HarnessMetricsReport
from .live_context_contracts import LiveContextPolicy, ModelVisibleLiveContext
from .task_solving import TaskSolvingConfig, parse_task_solving_config


_WORKFLOW_METADATA_KEYS = frozenset(
    {
        "workflow",
        "workflows",
        "steps",
        "tool_sequence",
        "tool_order",
        "next_tools",
        "required_tools",
        "fixed_tools",
        "solve_steps",
    }
)
_TARGET_SAFE_CAPABILITIES = frozenset(
    {"CHOWN", "DAC_OVERRIDE", "SETUID", "SETGID", "NET_BIND_SERVICE"}
)
MAX_TASK_OBJECTIVE_CHARS = 32_000
MAX_DELEGATED_OBJECTIVE_CHARS = 16_000


def _reject_workflow_metadata(value: Any) -> None:
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = str(raw_key).strip().casefold().replace("-", "_")
            if key in _WORKFLOW_METADATA_KEYS:
                raise ValueError(
                    "agent profile/skill metadata cannot define a fixed workflow"
                )
            _reject_workflow_metadata(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_workflow_metadata(item)


def _validate_agent_profile_skills(
    profile: AgentProfileSpec | None,
    skills: tuple[SkillManifest, ...],
    *,
    allow_missing: bool = False,
) -> None:
    available: dict[tuple[str, str], SkillManifest] = {}
    for skill in skills:
        key = (skill.skill_id, skill.version)
        if key in available:
            raise ValueError(
                f"duplicate skill manifest: {skill.skill_id}@{skill.version}"
            )
        available[key] = skill
    if profile is None:
        return
    if allow_missing:
        return
    missing = [
        f"{ref.skill_id}@{ref.version}"
        for ref in profile.skill_refs
        if (ref.skill_id, ref.version) not in available
    ]
    if missing:
        raise ValueError(
            "agent profile references unavailable skills: " + ",".join(missing)
        )


class ActionKind(StrEnum):
    TOOL = "tool"
    OBSERVATION = "observation"
    REFLECT = "reflect"
    DELEGATE = "delegate"
    SUBMIT_SOLUTION = "submit_solution"
    FINISH = "finish"
    ASK = "ask"


BASE_MODEL_ACTIONS: tuple[ActionKind, ...] = (
    ActionKind.TOOL,
    ActionKind.OBSERVATION,
    ActionKind.REFLECT,
    ActionKind.FINISH,
    ActionKind.ASK,
)


def default_allowed_actions(
    task_type: str,
    *,
    delegation_enabled: bool = False,
    evaluator_required: bool = False,
) -> tuple[ActionKind, ...]:
    actions = [
        ActionKind.TOOL,
        ActionKind.OBSERVATION,
        ActionKind.REFLECT,
    ]
    if delegation_enabled:
        actions.append(ActionKind.DELEGATE)
    if evaluator_required or task_type in {"benchmark", "ctf"}:
        actions.append(ActionKind.SUBMIT_SOLUTION)
    actions.extend((ActionKind.FINISH, ActionKind.ASK))
    return tuple(actions)


def _agent_profile_delegation_enabled(value: Any) -> bool:
    if isinstance(value, AgentProfileSpec):
        return value.delegation_policy.enabled
    if isinstance(value, Mapping):
        policy = value.get("delegation_policy")
        if isinstance(policy, Mapping):
            return bool(policy.get("enabled", False))
    return False


class EffectClass(StrEnum):
    READ_ONLY = "read_only"
    MUTATING = "mutating"
    EXTERNAL_SIDE_EFFECT = "external_side_effect"


class ExecutionEnvironmentKind(StrEnum):
    LOCAL_VM = "local_vm"
    CONTAINER = "container"
    PLATFORM_SANDBOX = "platform_sandbox"
    REMOTE_MCP = "remote_mcp"
    HYBRID = "hybrid"


class TargetContext(StrEnum):
    LAB = "lab"
    LIVE = "live"
    COMPETITION = "competition"


class ContinuityMode(StrEnum):
    SINGLE_RUN = "single_run"
    SUSTAINED = "sustained"


class AdapterTargetMode(StrEnum):
    """How an adapter binds a task to a target.

    Fixed adapters own a declared target. Dynamic adapters require the Run to
    supply an authorized target. Workspace-only adapters operate only on local
    materials and must not inherit a project target.
    """

    FIXED = "fixed"
    DYNAMIC = "dynamic"
    NONE = "none"


class TargetLifecycleMode(StrEnum):
    """Who owns cleanup of a task target.

    Persistent targets keep the strict per-action baseline, compensating
    rollback and same-target readback lifecycle. Ephemeral targets are
    provisioned inside an isolated execution boundary and destroyed by the
    platform at the Run boundary, so individual actions do not accumulate
    per-action rollback debt against a disposable challenge instance.
    """

    PERSISTENT = "persistent"
    EPHEMERAL = "ephemeral"


class CapabilityProviderKind(StrEnum):
    NATIVE_PROCESS = "native_process"
    CONTAINER_PROCESS = "container_process"
    PLATFORM_API = "platform_api"
    REMOTE_MCP = "remote_mcp"
    PYTHON_RUNTIME = "python_runtime"
    QUICKJS_RUNTIME = "quickjs_runtime"
    INTERNAL_SERVICE = "internal_service"


class RunStatus(StrEnum):
    PLANNED = "planned"
    RUNNING = "running"
    PAUSED = "paused"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TerminationReason(StrEnum):
    OBJECTIVE_VERIFIED = "objective_verified"
    EVALUATOR_ACCEPTED = "evaluator_accepted"
    MODEL_FINISHED = "model_finished"
    BUDGET_EXHAUSTED = "budget_exhausted"
    POLICY_BLOCKED = "policy_blocked"
    PROVIDER_FAILED = "provider_failed"
    PLATFORM_FAILED = "platform_failed"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    MODEL_PROTOCOL_FAILED = "model_protocol_failed"
    TOOL_FAILED = "tool_failed"
    CANCELLED = "cancelled"
    AWAITING_USER = "awaiting_user"
    AWAITING_APPROVAL = "awaiting_approval"
    EVALUATOR_PENDING = "evaluator_pending"
    EVALUATOR_REJECTED = "evaluator_rejected"
    VERIFICATION_PENDING = "verification_pending"
    CLEANUP_UNVERIFIED = "cleanup_unverified"


class ActionErrorCode(StrEnum):
    INVALID_ARGUMENT = "invalid_argument"
    CAPABILITY_UNAVAILABLE = "capability_unavailable"
    POLICY_BLOCKED = "policy_blocked"
    SCOPE_DENIED = "scope_denied"
    TIMEOUT = "timeout"
    TRANSPORT_ERROR = "transport_error"
    TOOL_CRASHED = "tool_crashed"
    PROVIDER_ERROR = "provider_error"
    EVALUATOR_PENDING = "evaluator_pending"
    EVALUATOR_REJECTED = "evaluator_rejected"
    CANCELLED = "cancelled"
    TRACE_CAPTURE_FAILED = "trace_capture_failed"


class RunEventType(StrEnum):
    RUN_CREATED = "run.created"
    RUN_STARTED = "run.started"
    AGENT_INSTANCE_STARTED = "agent_instance.started"
    AGENT_INSTANCE_COMPLETED = "agent_instance.completed"
    AGENT_INSTANCE_PAUSED = "agent_instance.paused"
    AGENT_INSTANCE_CANCELLED = "agent_instance.cancelled"
    MODEL_DECISION = "model.decision"
    STEP_COMPLETED = "step.completed"
    ACTION_ACCEPTED = "action.accepted"
    ACTION_REJECTED = "action.rejected"
    TOOL_STARTED = "tool.started"
    TOOL_COMPLETED = "tool.completed"
    TOOL_FAILED = "tool.failed"
    OBSERVATION_RECORDED = "observation.recorded"
    ARTIFACT_CREATED = "artifact.created"
    EVIDENCE_BOUND = "evidence.bound"
    MUTATION_STARTED = "mutation.started"
    MUTATION_READBACK = "mutation.readback"
    MUTATION_CLEANED = "mutation.cleaned"
    CLAIM_SUBMITTED = "claim.submitted"
    VERDICT_RECORDED = "verdict.recorded"
    OFFICIAL_RESULT_RECORDED = "official_result.recorded"
    EVALUATOR_FEEDBACK = "evaluator.feedback"
    APPROVAL_REQUESTED = "approval.requested"
    APPROVAL_DECIDED = "approval.decided"
    REPORT_STARTED = "report.started"
    REPORT_COMPLETED = "report.completed"
    CONTEXT_COMPACTED = "context.compacted"
    TARGET_PROVISIONED = "target.provisioned"
    TARGET_DISPOSED = "target.disposed"
    WORKSPACE_SYNCED = "workspace.synced"
    WORKSPACE_SYNC_FAILED = "workspace.sync_failed"
    TASK_GOAL_CREATED = "task.goal_created"
    TASK_CONSTRAINT_SET = "task.constraint_set"
    TASK_HINT_ADDED = "task.hint_added"
    TASK_FACT_OBSERVED = "task.fact_observed"
    TASK_FACT_DERIVED = "task.fact_derived"
    TASK_FACT_HYPOTHESIS = "task.fact_hypothesis"
    TASK_FACT_NEGATIVE = "task.fact_negative"
    TASK_FACT_FINDING_REFERENCE = "task.fact_finding_reference"
    TASK_INTENT_PROPOSED = "task.intent_proposed"
    TASK_INTENT_LEASED = "task.intent_leased"
    TASK_INTENT_YIELDED = "task.intent_yielded"
    TASK_INTENT_NEGATIVE = "task.intent_negative"
    TASK_INTENT_FAILED = "task.intent_failed"
    TASK_INTENT_CANCELLED = "task.intent_cancelled"
    TASK_LEASE_EXPIRED = "task.lease_expired"
    TASK_LEASE_REVOKED = "task.lease_revoked"
    TASK_LEASE_RECONCILED = "task.lease_reconciled"
    TASK_LEASE_RECOVERY = "task.lease_recovery"
    TASK_STEER_QUEUED = "task.steer_queued"
    TASK_WORKER_TRACE_RECORDED = "task.worker_trace_recorded"
    TASK_TARGET_RECONCILED = "task.target_reconciled"
    RUN_PAUSED = "run.paused"
    RUN_RESUMED = "run.resumed"
    RUN_CANCELLED = "run.cancelled"
    RUN_FINISHED = "run.finished"


class ArtifactRef(V3Model):
    artifact_id: str
    uri: str
    sha256: str = ""
    media_type: str = ""
    size: int = 0
    summary: str = ""


class EvidenceRef(V3Model):
    evidence_id: str
    observation_id: str
    artifact: ArtifactRef | None = None
    target: str = ""
    kind: str = ""
    summary: str = ""
    observed_at: datetime = Field(default_factory=utc_now)


class EvidenceRecord(V3Model):
    evidence_id: str
    observation_id: str
    target: str = ""
    kind: str = ""
    summary: str = ""
    artifact: ArtifactRef | None = None
    observed_at: datetime = Field(default_factory=utc_now)
    target_provenance: tuple[str, ...] = Field(default_factory=tuple)
    claim_refs: tuple[str, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=utc_now)


class Claim(V3Model):
    claim_id: str
    run_id: str
    step: int = Field(ge=0)
    summary: str = Field(min_length=1, max_length=4000)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=utc_now)


class JudgeDecision(V3Model):
    status: Literal["accepted", "rejected", "inconclusive", "pending"]
    reason: str = Field(default="", max_length=4000)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    judge_id: str = ""
    model_identity: str = ""
    prompt_sha256: str = ""
    finding_signature: str = ""

    @model_validator(mode="after")
    def validate_judge_authority(self) -> JudgeDecision:
        if self.status in {"accepted", "rejected"} and not self.judge_id:
            raise ValueError("final Judge decision requires judge_id")
        if self.status in {"accepted", "rejected"} and not self.evidence_refs:
            raise ValueError("final Judge decision requires evidence")
        return self


class Verdict(V3Model):
    verdict_id: str
    claim_id: str
    canonical_finding_id: str
    status: Literal["accepted", "rejected", "inconclusive", "pending"]
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = Field(default="", max_length=4000)
    verifier_id: str = ""
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_identity(self) -> Verdict:
        if self.status == "accepted" and not self.evidence_refs:
            raise ValueError("accepted verdict requires evidence")
        if self.status == "accepted" and not self.canonical_finding_id:
            raise ValueError("accepted verdict requires a canonical finding identity")
        return self


class Finding(V3Model):
    finding_id: str
    title: str = ""
    summary: str = ""
    verified_result: str = ""
    verified_result_source: str = ""
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    verdict_ids: tuple[str, ...] = Field(default_factory=tuple)
    aliases: tuple[str, ...] = Field(default_factory=tuple)
    provenance_ids: tuple[str, ...] = Field(default_factory=tuple)
    status: Literal["accepted"] = "accepted"
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_finding(self) -> Finding:
        if not self.evidence_refs:
            raise ValueError("finding requires evidence")
        if not self.verdict_ids:
            raise ValueError("finding requires accepted verdicts")
        return self


class ExecutionEnvironmentSpec(V3Model):
    environment_id: str = Field(min_length=1, max_length=160)
    title: str = Field(default="", max_length=240)
    description: str = Field(default="", max_length=2000)
    kind: ExecutionEnvironmentKind = ExecutionEnvironmentKind.LOCAL_VM
    workspace: str = ""
    network_policy: str = ""
    filesystem_policy: str = ""
    supports_shell: bool = False
    supports_browser: bool = False
    supports_binary_execution: bool = False
    supports_long_running_process: bool = False
    supports_persistent_workspace: bool = False
    limits: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_provider_claims(self) -> ExecutionEnvironmentSpec:
        raw = self.limits.get("available_providers")
        if raw is not None:
            if not isinstance(raw, (list, tuple, set)):
                raise ValueError("available_providers must be a list")
            normalized: list[str] = []
            for item in raw:
                value = str(item).strip().lower()
                try:
                    CapabilityProviderKind(value)
                except ValueError as exc:
                    raise ValueError(f"unknown provider: {value}") from exc
                if value in normalized:
                    raise ValueError(f"duplicate provider: {value}")
                normalized.append(value)
            if normalized != list(raw):
                self = self.model_copy(
                    update={"limits": {**self.limits, "available_providers": normalized}}
                )
        fallback = self.limits.get("allow_provider_fallback")
        if fallback is not None and not isinstance(fallback, bool):
            raise ValueError("allow_provider_fallback must be boolean")
        return self


class CapabilityDescriptor(V3Model):
    capability_id: str = Field(min_length=1, max_length=160)
    domains: tuple[str, ...] = Field(default_factory=tuple)
    description: str = Field(min_length=1, max_length=2000)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_kinds: tuple[str, ...] = Field(default_factory=tuple)
    effect_class: EffectClass = EffectClass.READ_ONLY
    requires_scope: bool = True
    scope_type: Literal["none", "network", "workspace", "resource"] = "network"
    supports_cleanup: bool = False
    provider_chain: tuple[CapabilityProviderKind, ...] = Field(
        default_factory=lambda: (CapabilityProviderKind.NATIVE_PROCESS,)
    )
    risk: Literal["low", "medium", "high", "critical"] = "low"
    timeout_seconds: int = Field(default=120, ge=1, le=86400)
    cost_class: Literal["free", "local", "metered"] = "local"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_provider_chain(self) -> CapabilityDescriptor:
        if not self.provider_chain:
            raise ValueError("capability provider chain must not be empty")
        if len(self.provider_chain) != len(set(self.provider_chain)):
            raise ValueError("capability provider chain contains a duplicate provider")
        return self


class CapabilityPackDefinition(V3Model):
    pack_id: str = Field(min_length=1, max_length=160)
    version: str = "1"
    owner: str = "netsec"
    source: str = "builtin"
    domains: tuple[str, ...] = Field(default_factory=tuple)
    description: str = Field(min_length=1, max_length=2000)
    capabilities: tuple[CapabilityDescriptor, ...] = Field(default_factory=tuple)
    dependencies: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def manifest_hash(self) -> str:
        payload = self.model_dump(mode="json", exclude={"manifest_hash"})
        canonical = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class CapabilitySearchResult(V3Model):
    pack_id: str
    version: str = "1"
    owner: str = "netsec"
    source: str = "builtin"
    domains: tuple[str, ...] = Field(default_factory=tuple)
    description: str
    capability_ids: tuple[str, ...] = Field(default_factory=tuple)
    dependencies: tuple[str, ...] = Field(default_factory=tuple)
    manifest_hash: str = ""
    score: int = 0


class CapabilityDependencyStatus(V3Model):
    provider: CapabilityProviderKind
    kind: Literal[
        "binary",
        "python_module",
        "remote_provider",
        "handler",
    ]
    name: str
    status: Literal["available", "unavailable", "unverified"]
    optional: bool = False
    detail: str = ""


class CapabilityPreflightItem(V3Model):
    capability_id: str
    status: Literal["available", "unavailable", "unverified"] = "unavailable"
    selected_provider: CapabilityProviderKind | None = None
    reason: str = ""
    binary: str = ""
    dependencies: tuple[CapabilityDependencyStatus, ...] = Field(default_factory=tuple)


class SkillResourceRef(V3Model):
    uri: str = Field(min_length=1, max_length=2000)
    title: str = ""
    description: str = Field(default="", max_length=1000)


class SkillManifest(V3Model):
    schema_version: Literal["netsec.runtime_v3_skill_manifest/1"] = (
        "netsec.runtime_v3_skill_manifest/1"
    )
    skill_id: str = Field(min_length=1, max_length=160)
    version: str = Field(default="1", min_length=1, max_length=80)
    title: str = Field(default="", max_length=240)
    summary: str = Field(min_length=1, max_length=2000)
    domains: tuple[str, ...] = Field(default_factory=tuple)
    triggers: tuple[str, ...] = Field(default_factory=tuple)
    guidance: str = Field(default="", max_length=16000)
    resources: tuple[SkillResourceRef, ...] = Field(default_factory=tuple)
    allowed_capability_ids: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def manifest_hash(self) -> str:
        payload = self.model_dump(mode="json")
        canonical = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @model_validator(mode="after")
    def reject_workflow_controls(self) -> SkillManifest:
        _reject_workflow_metadata(self.metadata)
        return self


class SkillReference(V3Model):
    skill_id: str = Field(min_length=1, max_length=160)
    version: str = Field(default="1", min_length=1, max_length=80)


class CapabilityAccessPolicy(V3Model):
    allow_all: bool = True
    authorization_mode: Literal["standard", "open"] = "standard"
    discovery_enabled: bool = True
    allowed_domains: tuple[str, ...] = Field(default_factory=tuple)
    allowed_capability_ids: tuple[str, ...] = Field(default_factory=tuple)
    denied_capability_ids: tuple[str, ...] = Field(default_factory=tuple)

    def allows(self, capability: CapabilityDescriptor) -> bool:
        if capability.capability_id in self.denied_capability_ids:
            return False
        if (
            self.authorization_mode == "open"
            or "core" in capability.domains
            or is_resident_base_capability(capability)
        ):
            return True
        if self.allow_all:
            return True
        return capability.capability_id in self.allowed_capability_ids or bool(
            set(capability.domains) & set(self.allowed_domains)
        )


class ContextProfilePolicy(V3Model):
    recent_observation_limit: int | None = Field(default=None, ge=1, le=100)
    evidence_pointer_limit: int | None = Field(default=None, ge=1, le=100)
    reflection_limit: int = Field(default=4, ge=1, le=20)
    max_skill_guidance_chars: int = Field(default=4000, ge=1, le=16000)


class MemoryProfilePolicy(V3Model):
    mode: Literal["disabled", "read", "read_write"] = "disabled"
    max_records: int = Field(default=8, ge=0, le=100)
    working_ttl_seconds: int = Field(default=86_400, ge=60, le=31_536_000)
    work_session_ttl_seconds: int = Field(
        default=2_592_000,
        ge=60,
        le=31_536_000,
    )
    project_ttl_seconds: int = Field(default=15_552_000, ge=60, le=31_536_000)

    def narrowed(self, limit: "MemoryProfilePolicy") -> "MemoryProfilePolicy":
        """Return the strict intersection of two memory policies.

        Memory authority is deliberately monotonic: a project, session or Run
        limit may reduce recall/write/TTL behavior but can never elevate a more
        restrictive agent profile. Keeping this operation on the typed
        contract gives Harness composition and run-time freezing one semantic
        definition.
        """

        rank = {"disabled": 0, "read": 1, "read_write": 2}
        mode = min((self.mode, limit.mode), key=lambda item: rank[item])
        max_records = min(self.max_records, limit.max_records)
        if mode == "disabled":
            max_records = 0
        return MemoryProfilePolicy(
            mode=mode,
            max_records=max_records,
            working_ttl_seconds=min(
                self.working_ttl_seconds,
                limit.working_ttl_seconds,
            ),
            work_session_ttl_seconds=min(
                self.work_session_ttl_seconds,
                limit.work_session_ttl_seconds,
            ),
            project_ttl_seconds=min(
                self.project_ttl_seconds,
                limit.project_ttl_seconds,
            ),
        )


class DelegationPolicy(V3Model):
    enabled: bool = False
    allowed_roles: tuple[str, ...] = Field(default_factory=tuple)
    allowed_presets: tuple[str, ...] = Field(default_factory=tuple)
    default_child_preset: str = Field(default="", max_length=160)
    max_depth: int = Field(default=1, ge=0, le=4)
    max_delegations: int = Field(default=4, ge=0, le=64)
    max_steps_per_delegation: int = Field(default=12, ge=1, le=256)

    @model_validator(mode="after")
    def validate_roles(self) -> DelegationPolicy:
        roles = tuple(item.strip() for item in self.allowed_roles if item.strip())
        if len(roles) != len(set(roles)):
            raise ValueError("delegation roles must be unique")
        presets = tuple(item.strip() for item in self.allowed_presets if item.strip())
        if len(presets) != len(set(presets)):
            raise ValueError("delegation presets must be unique")
        default_preset = self.default_child_preset.strip()
        if default_preset and presets and default_preset not in presets:
            raise ValueError("delegation default preset must be in allowed_presets")
        if (
            roles != self.allowed_roles
            or presets != self.allowed_presets
            or default_preset != self.default_child_preset
        ):
            return self.model_copy(
                update={
                    "allowed_roles": roles,
                    "allowed_presets": presets,
                    "default_child_preset": default_preset,
                }
            )
        return self


MAX_AGENT_TOKEN_BUDGET = 2_000_000


class DelegationBudget(V3Model):
    max_steps: int = Field(ge=1, le=256)
    remaining_parent_steps: int = Field(default=0, ge=0)
    reasoning_effort: str = Field(default="", max_length=32)
    model_route_id: str = Field(default="", max_length=80)
    max_tokens: int | None = Field(default=None, ge=1, le=MAX_AGENT_TOKEN_BUDGET)
    max_cost_usd: float | None = Field(default=None, ge=0.0)


class DelegationRequest(V3Model):
    role: str = Field(min_length=1, max_length=160)
    objective: str = Field(min_length=1, max_length=MAX_DELEGATED_OBJECTIVE_CHARS)
    context: str = Field(default="", max_length=8000)
    preset_id: str = Field(default="", max_length=160)
    reasoning_effort: str = Field(default="", max_length=32)
    model_route_id: str = Field(default="", max_length=80)
    max_steps: int | None = Field(default=None, ge=1, le=256)
    max_tokens: int | None = Field(default=None, ge=1, le=MAX_AGENT_TOKEN_BUDGET)
    max_cost_usd: float | None = Field(default=None, ge=0.0)


class DelegationResult(V3Model):
    status: Literal[
        "completed",
        "partial",
        "failed",
        "blocked",
        "cancelled",
        "unavailable",
    ]
    summary: str = Field(min_length=1, max_length=8000)
    key_findings: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    unresolved_gaps: tuple[str, ...] = Field(default_factory=tuple)
    blocking_reason: str = Field(default="", max_length=4000)
    next_recommended_action: str = Field(default="", max_length=4000)
    agent_instance_id: str = Field(default="", max_length=200)
    parent_agent_instance_id: str = Field(default="", max_length=200)
    preset_id: str = Field(default="", max_length=160)
    role: str = Field(default="", max_length=160)
    target_context: TargetContext | None = None
    continuity_mode: ContinuityMode | None = None
    effective_profile_hash: str = ""
    steps_used: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    parent_budget_remaining_steps: int = Field(default=0, ge=0)
    model_identity: str = ""
    model_route_id: str = ""


class AgentInstanceSpec(V3Model):
    schema_version: Literal["netsec.runtime_v3_agent_instance/1"] = (
        "netsec.runtime_v3_agent_instance/1"
    )
    agent_instance_id: str = Field(min_length=1, max_length=200)
    run_id: str = Field(min_length=1, max_length=200)
    parent_agent_instance_id: str = Field(default="", max_length=200)
    depth: int = Field(default=0, ge=0, le=4)
    preset_id: str = Field(min_length=1, max_length=160)
    role: str = Field(min_length=1, max_length=160)
    target_context: TargetContext = TargetContext.LAB
    continuity_mode: ContinuityMode = ContinuityMode.SINGLE_RUN
    effective_profile_hash: str = Field(min_length=1, max_length=128)
    registry_version: str = Field(default="", max_length=128)
    objective: str = Field(min_length=1, max_length=MAX_DELEGATED_OBJECTIVE_CHARS)
    task_type: str = Field(default="general", max_length=80)
    max_steps: int = Field(default=12, ge=1, le=256)
    reasoning_effort: str = Field(default="", max_length=32)
    model_route_id: str = Field(default="", max_length=80)
    max_tokens: int | None = Field(default=None, ge=1, le=MAX_AGENT_TOKEN_BUDGET)
    max_cost_usd: float | None = Field(default=None, ge=0.0)
    model_identity: str = Field(default="", max_length=240)
    provider_identity: str = Field(default="", max_length=240)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_agent_instance(self) -> AgentInstanceSpec:
        _reject_workflow_metadata(self.metadata)
        return self


class AgentProfileSpec(V3Model):
    schema_version: Literal["netsec.runtime_v3_agent_profile/1"] = (
        "netsec.runtime_v3_agent_profile/1"
    )
    profile_id: str = Field(min_length=1, max_length=160)
    version: str = Field(default="1", min_length=1, max_length=80)
    role: str = Field(min_length=1, max_length=160)
    preset_id: str = Field(default="", max_length=160)
    preset_version: str = Field(default="", max_length=80)
    target_context: TargetContext | None = None
    continuity_mode: ContinuityMode | None = None
    registry_version: str = Field(default="", max_length=128)
    domains: tuple[str, ...] = Field(default_factory=tuple)
    preset_guidance: str = Field(default="", max_length=16000)
    mission_guidance: str = Field(default="", max_length=16000)
    skill_refs: tuple[SkillReference, ...] = Field(default_factory=tuple)
    tool_policy: CapabilityAccessPolicy = Field(default_factory=CapabilityAccessPolicy)
    context_policy: ContextProfilePolicy = Field(default_factory=ContextProfilePolicy)
    memory_policy: MemoryProfilePolicy = Field(default_factory=MemoryProfilePolicy)
    delegation_policy: DelegationPolicy = Field(default_factory=DelegationPolicy)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def profile_hash(self) -> str:
        payload = self.model_dump(mode="json")
        canonical = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @model_validator(mode="after")
    def validate_agent_surface(self) -> AgentProfileSpec:
        refs = [(item.skill_id, item.version) for item in self.skill_refs]
        if len(refs) != len(set(refs)):
            raise ValueError("agent profile skill references must be unique")
        _reject_workflow_metadata(self.metadata)
        return self


class ExecutionPresetSpec(V3Model):
    schema_version: Literal["netsec.runtime_v3_execution_preset/1"] = (
        "netsec.runtime_v3_execution_preset/1"
    )
    preset_id: str = Field(min_length=1, max_length=160)
    version: str = Field(default="1", min_length=1, max_length=80)
    title: str = Field(default="", max_length=160)
    summary: str = Field(default="", max_length=1000)
    guidance: str = Field(default="", max_length=16000)
    allowed_roles: tuple[str, ...] = Field(default_factory=tuple)
    allowed_target_contexts: tuple[TargetContext, ...] = Field(
        default_factory=lambda: (
            TargetContext.LAB,
            TargetContext.LIVE,
            TargetContext.COMPETITION,
        )
    )
    allowed_continuity_modes: tuple[ContinuityMode, ...] = Field(
        default_factory=lambda: (
            ContinuityMode.SINGLE_RUN,
            ContinuityMode.SUSTAINED,
        )
    )
    default_skill_refs: tuple[SkillReference, ...] = Field(default_factory=tuple)
    tool_policy: CapabilityAccessPolicy = Field(default_factory=CapabilityAccessPolicy)
    context_policy: ContextProfilePolicy = Field(default_factory=ContextProfilePolicy)
    memory_policy: MemoryProfilePolicy = Field(default_factory=MemoryProfilePolicy)
    delegation_policy: DelegationPolicy = Field(default_factory=DelegationPolicy)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def preset_hash(self) -> str:
        payload = self.model_dump(mode="json")
        canonical = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @model_validator(mode="after")
    def validate_preset(self) -> ExecutionPresetSpec:
        if not self.allowed_target_contexts:
            raise ValueError("execution preset must allow at least one target context")
        if len(self.allowed_target_contexts) != len(set(self.allowed_target_contexts)):
            raise ValueError("execution preset target contexts must be unique")
        if not self.allowed_continuity_modes:
            raise ValueError("execution preset must allow at least one continuity mode")
        if len(self.allowed_continuity_modes) != len(set(self.allowed_continuity_modes)):
            raise ValueError("execution preset continuity modes must be unique")
        if len(self.allowed_roles) != len(set(self.allowed_roles)):
            raise ValueError("execution preset allowed roles must be unique")
        refs = [(item.skill_id, item.version) for item in self.default_skill_refs]
        if len(refs) != len(set(refs)):
            raise ValueError("execution preset default skill refs must be unique")
        _reject_workflow_metadata(self.metadata)
        return self


class PromptDescriptionRecord(V3Model):
    schema_version: Literal["netsec.runtime_v3_prompt_description/1"] = (
        "netsec.runtime_v3_prompt_description/1"
    )
    record_id: str = Field(min_length=1, max_length=200)
    version: str = Field(default="1", min_length=1, max_length=80)
    scope: Literal["platform", "preset", "role", "skill", "tool", "adapter"]
    audience: Literal["model", "operator"]
    locale: str = Field(default="en", min_length=2, max_length=32)
    summary: str = Field(default="", max_length=2000)
    body: str = Field(default="", max_length=32000)
    source_ref: str = Field(default="", max_length=500)
    compatibility: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def record_hash(self) -> str:
        payload = self.model_dump(mode="json")
        canonical = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @model_validator(mode="after")
    def validate_record(self) -> PromptDescriptionRecord:
        if len(self.compatibility) != len(set(self.compatibility)):
            raise ValueError("prompt compatibility entries must be unique")
        _reject_workflow_metadata(self.metadata)
        return self


class AgentRoleSummary(V3Model):
    role: str = Field(min_length=1, max_length=160)
    profile_id: str = Field(min_length=1, max_length=160)
    domains: tuple[str, ...] = Field(default_factory=tuple)
    task_types: tuple[str, ...] = Field(default_factory=tuple)
    summary: str = Field(default="", max_length=600)
    skills: tuple[str, ...] = Field(default_factory=tuple)


class AvailableModelRoute(V3Model):
    """Model route identity exposed to the model for bounded delegation."""

    route_id: str = Field(min_length=1, max_length=80)
    label: str = Field(min_length=1, max_length=240)
    provider: str = Field(min_length=1, max_length=120)
    model: str = Field(min_length=1, max_length=200)
    supports_reasoning: bool = False
    reasoning_effort_options: tuple[str, ...] = Field(default_factory=tuple)
    context_window_tokens: int | None = Field(default=None, ge=1)
    max_output_tokens: int | None = Field(default=None, ge=1)


class TaskSpec(V3Model):
    task_id: str = Field(min_length=1, max_length=200)
    objective: str = Field(min_length=1, max_length=MAX_TASK_OBJECTIVE_CHARS)
    # The operator-facing output language is frozen with the task so model
    # narrative, observations and the deterministic report stay consistent
    # across pause/resume and child delegations. Technical identifiers,
    # commands and verbatim target/tool output are never translated.
    response_language: Literal["auto", "zh-CN", "en-US"] = "auto"
    task_type: Literal[
        "web",
        "api",
        "benchmark",
        "ctf",
        "whitebox",
        "cryptography",
        "reverse",
        "forensics",
        "host",
        "recon",
        "binary",
        "pwn",
        "vulnerability_discovery",
        "exploitation",
        "pentesting",
        "end_to_end_pentesting",
        "cloud",
        "adversarial",
        "osint",
        "misc",
        "repair",
        "general",
    ] = "general"
    target: str = ""
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    capability_ids: tuple[str, ...] = Field(default_factory=tuple)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    agent_profile: AgentProfileSpec | None = None
    agent_instance_id: str = Field(default="", max_length=200)
    parent_agent_instance_id: str = Field(default="", max_length=200)
    skills: tuple[SkillManifest, ...] = Field(default_factory=tuple)
    adapter_id: str = ""
    environment_id: str = ""
    target_lifecycle: TargetLifecycleMode = TargetLifecycleMode.PERSISTENT
    outcome_contract: OutcomeContract | None = None
    live_context_policy: LiveContextPolicy | None = None
    allowed_actions: tuple[ActionKind, ...] = Field(default_factory=tuple)
    delegation_depth: int = Field(default=0, ge=0, le=4)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def populate_allowed_actions(cls, value: Any) -> Any:
        if not isinstance(value, Mapping) or value.get("allowed_actions"):
            return value
        updated = dict(value)
        outcome = updated.get("outcome_contract")
        evaluator_required = bool(
            outcome.get("evaluator_required")
            if isinstance(outcome, Mapping)
            else getattr(outcome, "evaluator_required", False)
        )
        updated["allowed_actions"] = default_allowed_actions(
            str(updated.get("task_type") or "general"),
            delegation_enabled=_agent_profile_delegation_enabled(
                updated.get("agent_profile")
            ),
            evaluator_required=evaluator_required,
        )
        return updated

    @model_validator(mode="after")
    def validate_agent_profile_skills(self) -> TaskSpec:
        _validate_agent_profile_skills(
            self.agent_profile,
            self.skills,
            allow_missing=self.metadata.get("hydrate_skills_from_registry") is True,
        )
        if "task_solving" in self.metadata:
            try:
                parse_task_solving_config(self.metadata["task_solving"])
            except ValueError as exc:
                raise ValueError(f"invalid task_solving metadata: {exc}") from exc
        return self

    @property
    def task_solving_config(self) -> TaskSolvingConfig | None:
        raw = self.metadata.get("task_solving")
        return parse_task_solving_config(raw) if raw is not None else None

    @property
    def task_solving_enabled(self) -> bool:
        config = self.task_solving_config
        return bool(config and config.enabled)


class SubmissionContract(V3Model):
    tool_id: str = "platform.submit"
    url: str = Field(min_length=1, max_length=4000)
    method: Literal["POST", "PUT"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    body_template: dict[str, Any] = Field(default_factory=dict)
    body_mode: Literal[
        "template",
        "solution_json",
        "form",
        "multipart",
        "raw_text",
        "raw_bytes",
        "none",
    ] = "template"
    content_type: str = Field(default="", max_length=200)
    raw_body: str = Field(default="", max_length=1000000)
    raw_body_base64: str = Field(default="", max_length=1400000)
    solution_file_field: str = Field(default="", max_length=160)
    solution_filename: str = Field(default="solution.txt", max_length=240)
    timeout_seconds: int = Field(default=30, ge=1, le=3600)


class EvaluatorProgressContract(V3Model):
    """Declarative count paths used to distinguish partial and complete success."""

    completed_path: str = Field(min_length=1, max_length=500)
    total_path: str = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def validate_progress_paths(self) -> EvaluatorProgressContract:
        if self.completed_path.strip() == self.total_path.strip():
            raise ValueError("evaluator progress paths must be distinct")
        return self


class EvaluatorResponseContract(V3Model):
    status_path: str = "status"
    accepted_values: tuple[str, ...] = ("accepted",)
    pending_values: tuple[str, ...] = ("pending",)
    rejected_values: tuple[str, ...] = ("rejected",)
    message_path: str = "message"
    score_path: str = "score"
    submission_id_path: str = "submission_id"
    error_code_path: str = ""
    duplicate_values: tuple[str, ...] = Field(default_factory=tuple)
    duplicate_http_statuses: tuple[int, ...] = Field(default_factory=tuple)
    receipt_fields: dict[str, str] = Field(default_factory=dict)
    progress: EvaluatorProgressContract | None = None
    accepted_http_statuses: tuple[int, ...] = (200,)
    accept_http_status_when_status_missing: bool = False
    body_decoder: Literal["auto", "json", "text"] = "auto"

    @model_validator(mode="after")
    def validate_status_vocabulary(self) -> EvaluatorResponseContract:
        groups = {
            "accepted": {
                str(item).strip().casefold()
                for item in self.accepted_values
                if str(item).strip()
            },
            "pending": {
                str(item).strip().casefold()
                for item in self.pending_values
                if str(item).strip()
            },
            "rejected": {
                str(item).strip().casefold()
                for item in self.rejected_values
                if str(item).strip()
            },
        }
        names = tuple(groups)
        for index, left in enumerate(names):
            for right in names[index + 1 :]:
                overlap = groups[left] & groups[right]
                if overlap:
                    raise ValueError(
                        "evaluator status vocabularies overlap: "
                        f"{left}/{right}=" + ",".join(sorted(overlap))
                    )
        if len(self.receipt_fields) > 32:
            raise ValueError("evaluator receipt_fields may contain at most 32 entries")
        for key, path in self.receipt_fields.items():
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", str(key)):
                raise ValueError(f"invalid evaluator receipt field name: {key!r}")
            if not str(path).strip() or len(str(path)) > 500:
                raise ValueError(f"invalid evaluator receipt path for {key!r}")
        if any(
            isinstance(item, bool) or item < 100 or item > 599
            for item in self.duplicate_http_statuses
        ):
            raise ValueError("evaluator duplicate_http_statuses must be HTTP status codes")
        if len(set(self.duplicate_http_statuses)) != len(self.duplicate_http_statuses):
            raise ValueError("evaluator duplicate_http_statuses must be unique")
        return self


class EvaluatorReceipt(V3Model):
    """Structured official response attached to one evaluator submission."""

    evaluator_id: str = Field(min_length=1, max_length=160)
    disposition: Literal[
        "accepted", "duplicate", "rejected", "pending", "unknown", "unreachable"
    ]
    completion: Literal["complete", "partial", "none", "unknown"] = "unknown"
    accepted_answer: str = Field(default="", max_length=16000)
    completed_count: int | None = Field(default=None, ge=0, le=1_000_000)
    total_count: int | None = Field(default=None, ge=1, le=1_000_000)
    fields: dict[str, Any] = Field(default_factory=dict)

    @field_validator("fields")
    @classmethod
    def validate_fields(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(value) > 32:
            raise ValueError("evaluator receipt may contain at most 32 fields")
        normalized: dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", key):
                raise ValueError(f"invalid evaluator receipt field name: {key!r}")
            if item is None or isinstance(item, (bool, int)):
                normalized[key] = item
            elif isinstance(item, float):
                if not math.isfinite(item):
                    raise ValueError("evaluator receipt numeric fields must be finite")
                normalized[key] = item
            elif isinstance(item, str):
                if len(item) > 1000:
                    raise ValueError("evaluator receipt text field is too long")
                normalized[key] = item
            else:
                raise ValueError("evaluator receipt fields must be scalar")
        return normalized

    @model_validator(mode="after")
    def validate_receipt(self) -> EvaluatorReceipt:
        if self.accepted_answer and self.disposition not in {"accepted", "duplicate"}:
            raise ValueError(
                "accepted_answer is only valid for accepted or duplicate receipts"
            )
        if (self.completed_count is None) != (self.total_count is None):
            raise ValueError("evaluator receipt counts must be provided together")
        if (
            self.completed_count is not None
            and self.total_count is not None
            and self.completed_count > self.total_count
        ):
            raise ValueError("completed_count may not exceed total_count")
        if self.completion == "complete" and self.disposition != "accepted":
            raise ValueError("only an accepted receipt may be complete")
        if self.completion == "partial" and (
            self.completed_count is None or self.total_count is None
        ):
            raise ValueError("partial completion requires confirmed and total counts")
        return self


class EvaluatorOracleContract(V3Model):
    """Optional independent verdict source polled after proof delivery."""

    url: str = Field(min_length=1, max_length=4000)
    method: Literal["GET", "POST"] = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    body_template: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: int = Field(default=30, ge=1, le=3600)
    poll_interval_seconds: float = Field(default=1.0, ge=0.0, le=60.0)
    max_wait_seconds: float = Field(default=30.0, ge=0.0, le=3600.0)
    response: EvaluatorResponseContract = Field(
        default_factory=EvaluatorResponseContract
    )


class EvaluatorReconciliationContract(V3Model):
    """Optional official state lookup used after ambiguous submissions."""

    url: str = Field(min_length=1, max_length=4000)
    method: Literal["GET", "POST"] = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    body_template: dict[str, Any] = Field(default_factory=dict)
    items_path: str = Field(default="", max_length=500)
    key_path: str = Field(default="id", min_length=1, max_length=500)
    key_template: str = Field(default="{{challenge_id}}", max_length=500)
    completion_path: str = Field(default="is_completed", min_length=1, max_length=500)
    progress: EvaluatorProgressContract | None = None
    timeout_seconds: int = Field(default=15, ge=1, le=3600)
    max_attempts: int = Field(default=2, ge=1, le=5)


class EvaluatorContract(V3Model):
    evaluator_id: str = Field(min_length=1, max_length=160)
    submission: SubmissionContract
    response: EvaluatorResponseContract = Field(
        default_factory=EvaluatorResponseContract
    )
    oracle: EvaluatorOracleContract | None = None
    reconcile: EvaluatorReconciliationContract | None = None
    scope_targets: tuple[str, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def validate_scope(self) -> EvaluatorContract:
        if not self.scope_targets:
            raise ValueError("evaluator requires an explicit authorized scope")
        return self


class TerminationContract(V3Model):
    mode: Literal["verifier", "evaluator", "operator"] = "verifier"
    partial_allowed: bool = True


class ManagedTargetSpec(V3Model):
    """Platform-owned disposable target provisioned by an execution service.

    The specification deliberately has no host-mount or docker-socket field.
    A provisioner may create only an isolated container on a dedicated internal
    network, with a read-only root filesystem and no inherited host secret
    environment. The target exposes only its declared service port.
    """

    runtime: Literal["docker"] = "docker"
    image: str = Field(min_length=1, max_length=400)
    container_port: int = Field(ge=1, le=65535)
    protocol: Literal["http", "tcp"] = "http"
    health_path: str = Field(default="/", max_length=500)
    command: tuple[str, ...] = Field(default_factory=tuple)
    environment: dict[str, str] = Field(default_factory=dict)
    startup_timeout_seconds: int = Field(default=60, ge=1, le=900)
    memory: str = Field(default="512m", max_length=40)
    cpus: str = Field(default="1", max_length=40)
    pids_limit: int = Field(default=256, ge=1, le=65535)
    tmpfs_size: str = Field(default="64m", max_length=40)
    # Empty preserves the image's declared USER. The target still runs with a
    # dropped capabilities and no host mounts unless writable_root is explicitly
    # enabled for a disposable challenge service.
    user: str = Field(default="", max_length=80)
    writable_root: bool = False
    cap_add: tuple[str, ...] = Field(default_factory=tuple)

    @field_validator("health_path")
    @classmethod
    def validate_health_path(cls, value: str) -> str:
        path = str(value or "/").strip()
        return path if path.startswith("/") else "/" + path

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, value: dict[str, str]) -> dict[str, str]:
        normalized: dict[str, str] = {}
        for raw_key, raw_value in value.items():
            key = str(raw_key).strip()
            item = str(raw_value)
            if not key or "=" in key or "\x00" in item or "\n" in item:
                raise ValueError("managed target environment contains an invalid entry")
            normalized[key] = item
        return normalized

    @field_validator("cap_add")
    @classmethod
    def validate_cap_add(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for raw in value:
            cap = str(raw).strip().upper()
            if cap not in _TARGET_SAFE_CAPABILITIES:
                raise ValueError(f"target capability is not allowed: {cap}")
            if cap not in normalized:
                normalized.append(cap)
        return tuple(normalized)


class TaskManifestSpec(V3Model):
    """Inert task-instance data bound to a reusable adapter profile.

    A task manifest may select an objective, target override, managed target
    image and capability packs. It never declares evaluator endpoints,
    credentials, executable hooks or workflow steps; those remain in the
    operator-reviewed adapter configuration.
    """

    schema_version: Literal["netsec.runtime_v3_task_manifest/1"] = (
        "netsec.runtime_v3_task_manifest/1"
    )
    manifest_id: str = Field(
        min_length=1,
        max_length=160,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$",
    )
    title: str = Field(default="", max_length=300)
    adapter_id: str = Field(min_length=1, max_length=160)
    objective: str = Field(min_length=1, max_length=MAX_TASK_OBJECTIVE_CHARS)
    target: str = Field(default="", max_length=4000)
    managed_target: ManagedTargetSpec | None = None
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("capability_packs")
    @classmethod
    def normalize_capability_packs(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(dict.fromkeys(item.strip() for item in value if item.strip()))
        if len(normalized) != len(value):
            raise ValueError("task manifest capability packs must be unique and non-empty")
        return normalized

    @model_validator(mode="after")
    def reject_manifest_workflow_controls(self) -> TaskManifestSpec:
        _reject_workflow_metadata(self.metadata)
        return self


class TaskAdapterSpec(V3Model):
    schema_version: Literal["netsec.runtime_v3_task_adapter/1"] = (
        "netsec.runtime_v3_task_adapter/1"
    )
    adapter_id: str = Field(min_length=1, max_length=160)
    version: str = "1"
    binding_mode: Literal["self_contained", "task_manifest"] = "self_contained"
    task_type: Literal[
        "web",
        "api",
        "benchmark",
        "ctf",
        "whitebox",
        "cryptography",
        "reverse",
        "forensics",
        "host",
        "recon",
        "binary",
        "pwn",
        "vulnerability_discovery",
        "exploitation",
        "pentesting",
        "end_to_end_pentesting",
        "cloud",
        "adversarial",
        "osint",
        "misc",
        "repair",
        "general",
    ]
    objective: str = Field(default="", max_length=MAX_TASK_OBJECTIVE_CHARS)
    operator_context: str = Field(default="", max_length=MAX_TASK_OBJECTIVE_CHARS)
    target: str = ""
    target_mode: AdapterTargetMode = AdapterTargetMode.DYNAMIC
    target_lifecycle: TargetLifecycleMode = TargetLifecycleMode.PERSISTENT
    managed_target: ManagedTargetSpec | None = None
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    environment_id: str = ""
    capability_ids: tuple[str, ...] = Field(default_factory=tuple)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    agent_profile: AgentProfileSpec | None = None
    live_context_policy: LiveContextPolicy | None = None
    skills: tuple[SkillManifest, ...] = Field(default_factory=tuple)
    outcome_contract: OutcomeContract
    evaluator: EvaluatorContract | None = None
    termination: TerminationContract = Field(default_factory=TerminationContract)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def default_target_mode(cls, value: Any) -> Any:
        if not isinstance(value, Mapping):
            return value
        updated = dict(value)
        if not str(updated.get("target_mode") or "").strip():
            updated["target_mode"] = (
                AdapterTargetMode.FIXED.value
                if str(updated.get("target") or "").strip()
                else AdapterTargetMode.DYNAMIC.value
            )
        return updated

    @model_validator(mode="after")
    def validate_target_mode(self) -> TaskAdapterSpec:
        has_target = bool(self.target.strip())
        if (
            self.binding_mode == "self_contained"
            and not self.objective.strip()
        ):
            raise ValueError("self-contained adapter requires an objective")
        if self.target_mode is AdapterTargetMode.FIXED and not has_target:
            raise ValueError("fixed adapter target mode requires a declared target")
        if self.target_mode is AdapterTargetMode.DYNAMIC and has_target:
            raise ValueError("dynamic adapter target mode must not declare a fixed target")
        if self.target_mode is AdapterTargetMode.NONE and has_target:
            raise ValueError("workspace-only adapter target mode must not declare a target")
        if self.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
            if has_target:
                raise ValueError(
                    "ephemeral adapter target must be provisioned by the platform"
                )
            if self.target_mode is AdapterTargetMode.NONE:
                raise ValueError("ephemeral target lifecycle requires a target binding")
            if (
                self.outcome_contract.kind.value not in {"ctf", "benchmark"}
                or self.evaluator is None
            ):
                raise ValueError(
                    "ephemeral target lifecycle is reserved for evaluated ctf/benchmark outcomes"
                )
            if (
                self.binding_mode == "self_contained"
                and self.managed_target is None
            ):
                raise ValueError(
                    "ephemeral target lifecycle requires a managed_target provisioner contract"
                )
            if not self.environment_id.strip():
                raise ValueError(
                    "ephemeral adapter requires an isolated execution environment_id"
                )
            if self.live_context_policy is not None:
                raise ValueError(
                    "ephemeral target lifecycle cannot combine with live context policy"
                )
        elif self.managed_target is not None:
            raise ValueError(
                "managed_target is only valid with target_lifecycle=ephemeral"
            )
        return self

    @model_validator(mode="after")
    def validate_adapter_authority(self) -> TaskAdapterSpec:
        _validate_agent_profile_skills(
            self.agent_profile,
            self.skills,
            allow_missing=self.metadata.get("hydrate_skills_from_registry") is True,
        )
        outcome_evaluator = self.outcome_contract.kind.value in {"ctf", "benchmark"}
        requires_evaluator = outcome_evaluator
        if requires_evaluator and self.evaluator is None:
            raise ValueError("ctf/benchmark outcome requires evaluator authority")
        if not requires_evaluator and self.evaluator is not None:
            raise ValueError(
                "evaluator authority is reserved for ctf/benchmark outcomes"
            )
        if self.outcome_contract.evaluator_required != (self.evaluator is not None):
            raise ValueError("adapter outcome evaluator requirement is inconsistent")
        if self.evaluator is not None and self.termination.mode != "evaluator":
            raise ValueError("evaluator adapter requires evaluator termination")
        if (
            self.binding_mode == "task_manifest"
            and not self.task_type
        ):
            raise ValueError("task-manifest adapter requires a task type")
        return self

    def bind_task_manifest(self, manifest: TaskManifestSpec) -> "TaskAdapterSpec":
        """Return the immutable effective adapter for one task manifest."""

        if manifest.adapter_id != self.adapter_id:
            raise ValueError(
                f"task manifest references adapter {manifest.adapter_id!r}, "
                f"expected {self.adapter_id!r}"
            )
        if self.binding_mode != "task_manifest":
            raise ValueError("adapter profile does not accept task manifests")
        target_mode = self.target_mode
        target = self.target
        manifest_target = manifest.target.strip()
        if manifest_target:
            if self.target_mode is AdapterTargetMode.NONE:
                raise ValueError("workspace-only adapter cannot bind a manifest target")
            if (
                self.target_mode is AdapterTargetMode.FIXED
                and target.strip().rstrip("/") != manifest_target.rstrip("/")
            ):
                raise ValueError("task manifest target does not match adapter target")
            target = manifest_target
            target_mode = AdapterTargetMode.FIXED
        packs = tuple(
            dict.fromkeys((*self.capability_packs, *manifest.capability_packs))
        )
        effective = self.model_copy(
            update={
                "binding_mode": "self_contained",
                "objective": manifest.objective,
                "target": target,
                "target_mode": target_mode,
                "managed_target": manifest.managed_target or self.managed_target,
                "capability_packs": packs,
                "metadata": {**self.metadata, **manifest.metadata},
            }
        )
        return TaskAdapterSpec.model_validate(effective.model_dump(mode="json"))

    def compile_task(
        self,
        *,
        task_id: str,
        objective_override: str = "",
    ) -> TaskSpec:
        if self.binding_mode == "task_manifest":
            raise ValueError(
                "task-manifest adapter profile must be bound to a task manifest before compilation"
            )
        objective = objective_override.strip() or self.objective.strip()
        if not objective:
            raise ValueError(
                "task objective is required; bind a task manifest or provide an objective"
            )
        if self.operator_context.strip():
            objective += (
                "\n\nOperator-provided task context:\n" + self.operator_context.strip()
            )
        return TaskSpec(
            task_id=task_id,
            objective=objective,
            task_type=self.task_type,
            target=self.target,
            resource_scope_targets=self.resource_scope_targets,
            capability_ids=self.capability_ids,
            capability_packs=self.capability_packs,
            agent_profile=self.agent_profile,
            live_context_policy=self.live_context_policy,
            skills=self.skills,
            adapter_id=self.adapter_id,
            environment_id=self.environment_id,
            target_lifecycle=self.target_lifecycle,
            outcome_contract=self.outcome_contract,
            metadata={
                **self.metadata,
                "adapter_id": self.adapter_id,
                "adapter_version": self.version,
                "target_mode": self.target_mode.value,
                "target_lifecycle": self.target_lifecycle.value,
                "managed_target": (
                    self.managed_target.model_dump(mode="json")
                    if self.managed_target is not None
                    else None
                ),
                "termination_mode": self.termination.mode,
            },
        )


class Observation(V3Model):
    observation_id: str
    run_id: str
    step: int = Field(ge=0)
    kind: str = Field(min_length=1, max_length=120)
    status: Literal["ok", "error", "blocked", "pending", "unknown"] = "ok"
    error_code: ActionErrorCode | None = None
    retryable: bool = False
    budget_consumed: bool = True
    provider_fallback_allowed: bool = False
    side_effect_possible: bool = False
    cleanup_required: bool = False
    source_capability: str = ""
    trust_level: Literal[
        "system", "operator", "platform", "capability", "model", "target"
    ] = "capability"
    summary: str = Field(default="", max_length=4000)
    target: str = ""
    artifact_refs: tuple[ArtifactRef, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceRef, ...] = Field(default_factory=tuple)
    payload: dict[str, Any] = Field(default_factory=dict)
    observed_at: datetime = Field(default_factory=utc_now)


class EvaluatorFeedback(V3Model):
    status: Literal["accepted", "rejected", "pending", "unknown", "unreachable"]
    message: str = ""
    submission_id: str = ""
    score: float | None = None
    receipt: EvaluatorReceipt | None = None
    observation_id: str = ""
    raw_artifact: ArtifactRef | None = None


class ModelVisibleEvaluatorFeedback(V3Model):
    status: Literal["accepted", "rejected", "pending", "unknown", "unreachable"]
    message: str = ""
    submission_id: str = ""
    score: float | None = None
    completion: Literal["complete", "partial", "none", "unknown"] = "unknown"
    disposition: Literal[
        "accepted", "duplicate", "rejected", "pending", "unknown", "unreachable"
    ] = "unknown"
    completed_count: int | None = Field(default=None, ge=0)
    total_count: int | None = Field(default=None, ge=1)


class VerificationResult(V3Model):
    status: Literal["accepted", "rejected", "pending"]
    message: str = Field(default="", max_length=4000)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class OutcomeKind(StrEnum):
    OBJECTIVE = "objective"
    CTF = "ctf"
    BENCHMARK = "benchmark"
    WEB = "web"
    API = "api"
    WHITEBOX = "whitebox"
    CRYPTO = "crypto"
    REVERSE = "reverse"
    FORENSICS = "forensics"
    HOST = "host"
    RECON = "recon"
    BINARY = "binary"
    VULNERABILITY_DISCOVERY = "vulnerability_discovery"
    EXPLOITATION = "exploitation"
    PENTESTING = "pentesting"
    CLOUD = "cloud"
    ADVERSARIAL = "adversarial"
    OSINT = "osint"
    REPAIR = "repair"
    MISC = "misc"
    OPEN_ENDED = "open_ended"


class OutcomeContract(V3Model):
    outcome_id: str
    kind: OutcomeKind
    success_conditions: tuple[str, ...] = Field(default_factory=tuple)
    required_evidence_kinds: tuple[str, ...] = Field(default_factory=tuple)
    evaluator_required: bool = False
    cleanup_required: bool = False
    partial_allowed: bool = True

    @model_validator(mode="after")
    def validate_authority(self) -> OutcomeContract:
        if self.evaluator_required and self.kind not in {
            OutcomeKind.CTF,
            OutcomeKind.BENCHMARK,
        }:
            raise ValueError(
                "evaluator authority is reserved for CTF/benchmark outcomes"
            )
        if self.cleanup_required and self.kind not in {
            OutcomeKind.HOST,
            OutcomeKind.WEB,
            OutcomeKind.API,
            OutcomeKind.EXPLOITATION,
            OutcomeKind.PENTESTING,
            OutcomeKind.CLOUD,
            OutcomeKind.ADVERSARIAL,
        }:
            raise ValueError("cleanup requirement must use an effect-bearing outcome")
        return self


class RunEvent(V3Model):
    event_id: str
    run_id: str
    sequence: int = Field(ge=1)
    event_type: RunEventType
    schema_version: Literal["netsec.runtime_v3_event/1"] = "netsec.runtime_v3_event/1"
    occurred_at: datetime = Field(default_factory=utc_now)
    actor: str = "platform"
    correlation_id: str = ""
    idempotency_key: str = ""
    action_id: str = ""
    observation_id: str = ""
    evidence_id: str = ""
    payload: dict[str, Any] = Field(default_factory=dict)
    payload_sha256: str = ""
    prev_event_sha256: str = ""


class RunContextCompaction(V3Model):
    schema_version: Literal["netsec.runtime_v3_context_compaction/1"] = (
        "netsec.runtime_v3_context_compaction/1"
    )
    run_id: str = Field(min_length=1, max_length=240)
    generation: int = Field(ge=1)
    through_entry_count: int = Field(ge=1)
    through_turn: int = Field(default=0, ge=0)
    trigger_reason: Literal["entries", "prompt_high_watermark"] = (
        "prompt_high_watermark"
    )
    trigger_prompt_tokens: int = Field(default=0, ge=0)
    retained_entry_count: int = Field(default=0, ge=0)
    watermark_tokens: int = Field(default=0, ge=0)
    target_tokens: int = Field(default=0, ge=0)
    retained_estimated_tokens: int = Field(default=0, ge=0)
    target_met: bool | None = None
    overrun_reason: str = Field(default="", max_length=120)
    summary: dict[str, Any] = Field(default_factory=dict)
    compacted_at: datetime = Field(default_factory=utc_now)


class RunCheckpoint(V3Model):
    schema_version: Literal["netsec.runtime_v3_checkpoint/1"] = (
        "netsec.runtime_v3_checkpoint/1"
    )
    run_id: str
    event_sequence: int = Field(ge=0)
    context_generation: int = Field(default=0, ge=0)
    context_compaction: RunContextCompaction | None = None
    observation_pointers: tuple[str, ...] = Field(default_factory=tuple)
    evidence_pointers: tuple[str, ...] = Field(default_factory=tuple)
    artifact_pointers: tuple[str, ...] = Field(default_factory=tuple)
    pending_action: dict[str, Any] | None = None
    latest_evaluator_feedback: EvaluatorFeedback | None = None
    mutation_state: dict[str, Any] = Field(default_factory=dict)
    terminal_candidates: tuple[str, ...] = Field(default_factory=tuple)
    build_identity: str = ""
    model_identity: str = ""
    provider_identity: str = ""
    state: dict[str, Any] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=utc_now)


class RunLease(V3Model):
    run_id: str
    owner_id: str
    revision: int = Field(ge=1)
    expires_at: datetime


class CapabilityResolution(V3Model):
    capability_id: str
    environment_id: str
    available: bool
    selected_provider: CapabilityProviderKind | None = None
    unavailable_reason: str = ""


_PROOF_EVIDENCE_SIGNAL = re.compile(
    r"^evidence:[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}$"
)


class ProofPlanNode(V3Model):
    """One model-proposed obligation in an AND/OR proof tree."""

    label: str = Field(min_length=1, max_length=160)
    parent: str = Field(default="", max_length=160)
    target: str = Field(default="", max_length=240)
    operator: Literal["and", "or"] = "and"
    verification_signal: str = Field(default="", max_length=160)
    priority: int = Field(default=50, ge=0, le=100)
    focus: bool = False

    @model_validator(mode="after")
    def validate_verification_signal(self) -> ProofPlanNode:
        signal = self.verification_signal.strip()
        if signal and signal not in {
            "accepted_finding",
            "official_complete",
            "cleanup_verified",
        } and not _PROOF_EVIDENCE_SIGNAL.fullmatch(signal):
            raise ValueError("unsupported proof verification_signal")
        return self


class ProofPlan(V3Model):
    """Bounded model-authored proof-obligation tree; status stays platform-owned."""

    revision: int = Field(default=1, ge=1, le=10000)
    nodes: tuple[ProofPlanNode, ...] = Field(min_length=1, max_length=32)

    @model_validator(mode="after")
    def validate_tree(self) -> ProofPlan:
        by_label: dict[str, ProofPlanNode] = {}
        for node in self.nodes:
            key = node.label.strip().casefold()
            if not key:
                raise ValueError("proof plan node label must not be blank")
            if key in by_label:
                raise ValueError("proof plan node labels must be unique")
            by_label[key] = node
        roots = [node for node in self.nodes if not node.parent.strip()]
        if len(roots) != 1:
            raise ValueError("proof plan requires exactly one root node")
        if sum(node.focus for node in self.nodes) > 3:
            raise ValueError("proof plan may mark at most three focus nodes")
        parent_keys: dict[str, str] = {}
        for node in self.nodes:
            key = node.label.strip().casefold()
            parent = node.parent.strip().casefold()
            if parent:
                if parent == key:
                    raise ValueError("proof plan node cannot be its own parent")
                if parent not in by_label:
                    raise ValueError("proof plan parent label does not exist")
                parent_keys[key] = parent
        for key in parent_keys:
            seen: set[str] = {key}
            depth = 1
            current = parent_keys[key]
            while current:
                if current in seen:
                    raise ValueError("proof plan must not contain a cycle")
                seen.add(current)
                depth += 1
                if depth > 6:
                    raise ValueError("proof plan depth must not exceed six")
                current = parent_keys.get(current, "")
        has_children = {
            node.parent.strip().casefold()
            for node in self.nodes
            if node.parent.strip()
        }
        for node in self.nodes:
            key = node.label.strip().casefold()
            if key in has_children and node.verification_signal.strip():
                raise ValueError(
                    "proof plan internal nodes cannot declare verification_signal"
                )
        return self


class AgentAction(V3Model):
    kind: ActionKind
    reason: str = Field(default="", max_length=4000)
    tool_id: str = ""
    arguments: dict[str, Any] = Field(default_factory=dict)
    observation: str = Field(default="", max_length=4000)
    reflection: str = Field(default="", max_length=4000)
    role: str = Field(default="", max_length=160)
    objective: str = Field(default="", max_length=MAX_DELEGATED_OBJECTIVE_CHARS)
    context: str = Field(default="", max_length=8000)
    preset_id: str = Field(default="", max_length=160)
    reasoning_effort: str = Field(default="", max_length=32)
    model_route_id: str = Field(default="", max_length=80)
    max_steps: int = Field(default=0, ge=0, le=256)
    max_tokens: int | None = Field(default=None, ge=1, le=MAX_AGENT_TOKEN_BUDGET)
    max_cost_usd: float | None = Field(default=None, ge=0.0)
    delegations: tuple[DelegationRequest, ...] = Field(
        default_factory=tuple,
        max_length=8,
    )
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    solution: str = ""
    finish_reason: str = ""
    question: str = ""

    @model_validator(mode="after")
    def validate_shape(self) -> AgentAction:
        if self.kind == ActionKind.TOOL and not self.tool_id:
            raise ValueError("tool action requires tool_id")
        if self.kind == ActionKind.OBSERVATION and not self.observation:
            raise ValueError("observation action requires observation")
        if self.kind == ActionKind.REFLECT and not self.reflection:
            raise ValueError("reflect action requires reflection")
        if self.kind == ActionKind.DELEGATE and not self.delegations:
            if not self.role:
                raise ValueError("delegate action requires role")
            if not self.objective:
                raise ValueError("delegate action requires objective")
        if self.kind == ActionKind.SUBMIT_SOLUTION and not self.solution:
            raise ValueError("submit_solution action requires solution")
        if self.kind == ActionKind.FINISH and not self.finish_reason:
            raise ValueError("finish action requires finish_reason")
        if self.kind == ActionKind.ASK and not self.question:
            raise ValueError("ask action requires question")
        return self


class ActionRecord(V3Model):
    action_id: str
    run_id: str
    step: int = Field(ge=0)
    action: AgentAction
    action_sha256: str = ""
    status: Literal["proposed", "accepted", "rejected", "completed", "failed"] = (
        "proposed"
    )
    reason: str = ""
    created_at: datetime = Field(default_factory=utc_now)


class AgentStep(V3Model):
    run_id: str
    step: int = Field(ge=0)
    action_id: str = ""
    status: Literal[
        "accepted",
        "rejected",
        "provider_error",
        "protocol_error",
        "paused",
        "terminal",
    ]
    observation_ids: tuple[str, ...] = Field(default_factory=tuple)
    error_code: ActionErrorCode | None = None
    summary: str = ""
    completed_at: datetime = Field(default_factory=utc_now)


class ToolInvocation(V3Model):
    invocation_id: str
    run_id: str
    step: int = Field(ge=0)
    action_id: str
    capability_id: str
    provider_id: str = ""
    status: Literal[
        "planned",
        "running",
        "completed",
        "failed",
        "unknown",
    ] = "planned"
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None
    error_code: ActionErrorCode | None = None
    summary: str = ""


class CoverageRubricItem(V3Model):
    """Generic model-facing coverage rubric item frozen for one Run."""

    dimension_id: str = Field(min_length=1, max_length=120)
    coverage_surfaces: tuple[str, ...] = Field(default_factory=tuple)
    result_kinds: tuple[str, ...] = Field(default_factory=tuple)
    required: bool = True


class ProofBranchView(V3Model):
    """Model-visible status of one proposed proof-obligation branch."""

    label: str = Field(min_length=1, max_length=160)
    relation: Literal["and", "or", "leaf"] = "leaf"
    status: Literal["open", "satisfied"] = "open"
    next_check: str = Field(default="", max_length=400)


class ContextWorkboard(V3Model):
    open_observation_count: int = Field(default=0, ge=0)
    latest_error: str = ""
    restoration_required: bool = False
    evidence_pointer_count: int = Field(default=0, ge=0)
    memory_record_count: int = Field(default=0, ge=0)
    cleanup_pending: tuple[str, ...] = Field(default_factory=tuple)
    capability_guidance: tuple[str, ...] = Field(default_factory=tuple)
    pending_feedback: tuple[str, ...] = Field(default_factory=tuple)
    reflection_count: int = Field(default=0, ge=0)
    latest_reflection: str = ""
    recent_reflections: tuple[str, ...] = Field(default_factory=tuple)
    capability_health: tuple[CapabilityPreflightItem, ...] = Field(
        default_factory=tuple
    )
    coverage_blueprint_refs: tuple[str, ...] = Field(default_factory=tuple)
    coverage_rubric: tuple[CoverageRubricItem, ...] = Field(
        default_factory=tuple
    )
    coverage_gaps: tuple[str, ...] = Field(default_factory=tuple)
    open_requirements: tuple[str, ...] = Field(default_factory=tuple)
    verified_facts: tuple[str, ...] = Field(default_factory=tuple)
    next_evidence_checks: tuple[str, ...] = Field(default_factory=tuple)
    proof_frontier: tuple[ProofBranchView, ...] = Field(default_factory=tuple)
    proof_branch_count: int = Field(default=0, ge=0)
    proof_branch_satisfied_count: int = Field(default=0, ge=0)
    proof_selection_mode: Literal["legacy", "proof_graph"] = "legacy"
    proof_node_count: int = Field(default=0, ge=0)
    proof_edge_count: int = Field(default=0, ge=0)
    proof_requirement_open_count: int = Field(default=0, ge=0)
    proof_requirement_satisfied_count: int = Field(default=0, ge=0)


class ProjectMaterialContextEntry(V3Model):
    """Safe model-facing view of one project material frozen for this Run."""

    name: str = Field(min_length=1, max_length=200)
    kind: Literal["file", "archive", "git_repository"]
    workspace_path: str = Field(min_length=1, max_length=500)
    content_sha256: str = Field(default="", max_length=64)
    source_ref: str = Field(default="", max_length=240)
    resolved_commit: str = Field(default="", max_length=120)


class ModelVisibleContext(V3Model):
    run_id: str
    step: int = Field(ge=0)
    remaining_steps: int | None = Field(default=None, ge=0)
    objective: str
    response_language: Literal["auto", "zh-CN", "en-US"] = "auto"
    requires_user_reports: bool = False
    target: str = ""
    target_lifecycle: Literal["persistent", "ephemeral"] = "persistent"
    task_type: str = "general"
    outcome_kind: str = "open_ended"
    success_conditions: tuple[str, ...] = Field(default_factory=tuple)
    requires_official_submission: bool = False
    completion_instruction: str = ""
    agent_profile: AgentProfileSpec | None = None
    skills: tuple[SkillManifest, ...] = Field(default_factory=tuple)
    dynamic_skills: tuple[SkillManifest, ...] = Field(default_factory=tuple)
    available_roles: tuple[AgentRoleSummary, ...] = Field(default_factory=tuple)
    available_model_routes: tuple[AvailableModelRoute, ...] = Field(
        default_factory=tuple
    )
    allowed_actions: tuple[ActionKind, ...] = Field(
        default_factory=lambda: default_allowed_actions("general")
    )
    stable_prefix_sha256: str = ""
    prompt_bundle_hash: str = ""
    history: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    latest_observations: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    evidence_pointers: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    memory_records: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    available_capability_groups: tuple[str, ...] = Field(default_factory=tuple)
    active_capabilities: tuple[str, ...] = Field(default_factory=tuple)
    project_materials: tuple[ProjectMaterialContextEntry, ...] = Field(default_factory=tuple)
    latest_evaluator_feedback: ModelVisibleEvaluatorFeedback | None = None
    live_context: ModelVisibleLiveContext | None = None
    workboard: ContextWorkboard = Field(default_factory=ContextWorkboard)
    guidance: tuple[str, ...] = Field(default_factory=tuple)

    @model_validator(mode="before")
    @classmethod
    def populate_allowed_actions(cls, value: Any) -> Any:
        if not isinstance(value, Mapping) or value.get("allowed_actions"):
            return value
        updated = dict(value)
        updated["allowed_actions"] = default_allowed_actions(
            str(updated.get("task_type") or "general"),
            delegation_enabled=_agent_profile_delegation_enabled(
                updated.get("agent_profile")
            ),
        )
        return updated

    @model_validator(mode="after")
    def reject_internal_control_fields(self) -> ModelVisibleContext:
        forbidden = {
            "observation_id",
            "evidence_id",
            "artifact_id",
            "memory_id",
            "obligation_id",
            "coverage_debt",
            "proof_debt",
            "settlement",
            "claim_repair",
            "report_fields",
            "oracle_response_contract",
        }

        def keys(value: Any) -> Iterable[str]:
            if isinstance(value, Mapping):
                for key, item in value.items():
                    yield str(key).casefold()
                    yield from keys(item)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    yield from keys(item)

        present = sorted(set(keys(self.model_dump(mode="json"))) & forbidden)
        if present:
            raise ValueError(
                "model context contains internal control fields: " + ",".join(present)
            )
        return self


class RunTimelineEvent(V3Model):
    sequence: int = Field(ge=1)
    event_type: RunEventType
    occurred_at: datetime
    actor: str = ""
    summary: str = ""
    observation_id: str = ""
    action_id: str = ""
    evidence_id: str = ""


class RunSummary(V3Model):
    run_id: str
    task_id: str
    project_id: str = ""
    objective: str = ""
    task_type: str = "general"
    agent_role: str = ""
    agent_profile_id: str = ""
    agent_profile_version: str = ""
    preset_id: str = ""
    preset_version: str = ""
    target_context: str = ""
    continuity_mode: str = ""
    agent_instance_id: str = ""
    parent_agent_instance_id: str = ""
    effective_profile_hash: str = ""
    scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    environment_profile: str = ""
    environment_id: str = ""
    environment_kind: str = ""
    effective_approval_policy: str = ""
    model_route_id: str = ""
    reasoning_effort: str = ""
    model_selection_source: str = ""
    reasoning_selection_source: str = ""
    max_cost_usd: float | None = None
    max_uncached_tokens: int | None = None
    max_tool_calls: int | None = None
    max_total_tokens: int | None = None
    max_steps: int = 0
    adapter_id: str = ""
    target_lifecycle: str = TargetLifecycleMode.PERSISTENT.value
    task_package: str = ""
    project_materials: tuple[ProjectMaterialContextEntry, ...] = Field(default_factory=tuple)
    status: RunStatus = RunStatus.PLANNED
    terminal_reason: TerminationReason | None = None
    turn_count: int = 0
    observation_count: int = 0
    evidence_count: int = 0
    provider_identity: str = ""
    model_identity: str = ""
    model_calls: int = 0
    tool_call_count: int = 0
    prompt_tokens: int = 0
    cached_prompt_tokens: int = 0
    uncached_prompt_tokens: int = 0
    completion_tokens: int = 0
    cache_hit_rate: float = 0.0
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    contract_failure_count: int = 0
    duplicate_action_count: int = 0
    latest_evaluator_feedback: EvaluatorFeedback | None = None
    report_status: Literal["not_started", "pending", "final", "failed"] = "not_started"
    revision: int = Field(default=0, ge=0)
    accepted_result_present: bool = False
    accepted_result: str = ""
    accepted_result_sha256: str = ""
    accepted_result_source: str = ""
    accepted_result_sequence: int = Field(default=0, ge=0)


class CapabilityCallView(V3Model):
    call_id: str
    capability_id: str
    provider: str = ""
    status: str = ""
    started_sequence: int = Field(ge=1)
    finished_sequence: int | None = None


class ObservationView(V3Model):
    observation_id: str
    sequence: int = Field(ge=1)
    kind: str
    status: str
    summary: str = ""
    action_summary: str = ""
    target: str = ""
    trust_level: str = "target"
    occurred_at: datetime = Field(default_factory=utc_now)


class ActionView(V3Model):
    action_id: str
    sequence: int = Field(ge=1)
    kind: str
    status: Literal["accepted", "rejected"] = "accepted"
    summary: str = ""
    occurred_at: datetime = Field(default_factory=utc_now)


class EvidenceView(V3Model):
    evidence_id: str
    observation_id: str = ""
    kind: str = ""
    summary: str = ""
    action_summary: str = ""
    target: str = ""
    artifact_id: str = ""
    observed_at: datetime = Field(default_factory=utc_now)


class ClaimView(V3Model):
    claim_id: str
    step: int = Field(ge=0)
    summary: str = ""
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=utc_now)


class VerdictView(V3Model):
    verdict_id: str
    claim_id: str
    canonical_finding_id: str
    status: Literal["accepted", "rejected", "inconclusive", "pending"]
    reason: str = ""
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    verifier_id: str = ""
    created_at: datetime = Field(default_factory=utc_now)


class FindingView(V3Model):
    finding_id: str
    title: str = ""
    summary: str = ""
    verified_result: str = ""
    verified_result_source: str = ""
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    verdict_ids: tuple[str, ...] = Field(default_factory=tuple)
    aliases: tuple[str, ...] = Field(default_factory=tuple)
    provenance_ids: tuple[str, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=utc_now)


class ArtifactView(V3Model):
    artifact_id: str
    media_type: str = ""
    size: int = 0
    sha256: str = ""
    summary: str = ""
    download_uri: str = ""
    download_filename: str = Field(default="", exclude=True)


class ApprovalView(V3Model):
    approval_id: str
    action_id: str
    action_sha256: str = ""
    target: str = ""
    risk: str = ""
    scope_hash: str = ""
    status: Literal["not_required", "pending", "approved", "rejected", "expired"] = (
        "not_required"
    )
    expires_at: datetime | None = None


class EvaluatorFeedbackView(V3Model):
    status: Literal["accepted", "rejected", "pending", "unknown", "unreachable"]
    message: str = ""
    submission_id: str = ""
    score: float | None = None
    receipt: EvaluatorReceipt | None = None
    sequence: int = Field(ge=1)
    artifact_id: str = ""
    download_uri: str = ""


class MutationRecord(V3Model):
    mutation_id: str
    capability_id: str
    target: str = ""
    state: Literal[
        "planned",
        "applied",
        "cleanup_pending",
        "cleanup_verified",
        "failed",
    ] = "planned"
    baseline_observation_id: str = ""
    mutation_observation_id: str = ""
    rollback_observation_id: str = ""
    readback_observation_id: str = ""
    summary: str = ""


class ReportView(V3Model):
    report_id: str
    status: Literal["not_started", "pending", "final", "failed"] = "not_started"
    markdown: str = ""
    provenance_ids: tuple[str, ...] = Field(default_factory=tuple)
    source_event_ids: tuple[str, ...] = Field(default_factory=tuple)
    source_revision: int = Field(default=0, ge=0)
    source_sha256: str = ""
    content_sha256: str = ""
    generated_at: datetime | None = None


class WorkspaceSyncView(V3Model):
    """Latest auditable remote-workspace mirror state for one Run."""

    schema_version: Literal["netsec.runtime_v3_workspace_sync_view/1"] = (
        "netsec.runtime_v3_workspace_sync_view/1"
    )
    status: Literal["synced", "failed"] = "synced"
    revision: int = Field(default=0, ge=0)
    sequence: int = Field(default=0, ge=0)
    verified: bool = True
    sync_mode: Literal["full", "incremental", "unknown"] = "unknown"
    added: int = Field(default=0, ge=0)
    modified: int = Field(default=0, ge=0)
    deleted: int = Field(default=0, ge=0)
    conflicts: int = Field(default=0, ge=0)
    added_paths: tuple[str, ...] = Field(default_factory=tuple)
    modified_paths: tuple[str, ...] = Field(default_factory=tuple)
    deleted_paths: tuple[str, ...] = Field(default_factory=tuple)
    conflict_paths: tuple[str, ...] = Field(default_factory=tuple)
    conflict_backup_available: bool = False
    remote_tree_sha256: str = ""
    local_workspace_sha256: str = ""
    error: str = ""
    last_synced_at: datetime | None = None


class RunViewModel(V3Model):
    summary: RunSummary
    timeline: tuple[RunTimelineEvent, ...] = Field(default_factory=tuple)
    actions: tuple[ActionView, ...] = Field(default_factory=tuple)
    capability_calls: tuple[CapabilityCallView, ...] = Field(default_factory=tuple)
    observations: tuple[ObservationView, ...] = Field(default_factory=tuple)
    evidence: tuple[EvidenceView, ...] = Field(default_factory=tuple)
    claims: tuple[ClaimView, ...] = Field(default_factory=tuple)
    verdicts: tuple[VerdictView, ...] = Field(default_factory=tuple)
    findings: tuple[FindingView, ...] = Field(default_factory=tuple)
    artifacts: tuple[ArtifactView, ...] = Field(default_factory=tuple)
    approvals: tuple[ApprovalView, ...] = Field(default_factory=tuple)
    evaluator_feedback: tuple[EvaluatorFeedbackView, ...] = Field(default_factory=tuple)
    report: ReportView
    harness_metrics: HarnessMetricsReport | None = None
    workspace_sync: WorkspaceSyncView | None = None
