from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Iterable, Literal, Mapping

from pydantic import BaseModel, ConfigDict, Field, model_validator


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class V3Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ActionKind(StrEnum):
    TOOL = "tool"
    OBSERVATION = "observation"
    SUBMIT_SOLUTION = "submit_solution"
    FINISH = "finish"
    ASK = "ask"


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
    TOOL_FAILED = "tool_failed"
    CANCELLED = "cancelled"
    AWAITING_USER = "awaiting_user"
    EVALUATOR_PENDING = "evaluator_pending"
    EVALUATOR_REJECTED = "evaluator_rejected"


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


class ExecutionEnvironmentSpec(V3Model):
    environment_id: str = Field(min_length=1, max_length=160)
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


class CapabilityDescriptor(V3Model):
    capability_id: str = Field(min_length=1, max_length=160)
    domains: tuple[str, ...] = Field(default_factory=tuple)
    description: str = Field(min_length=1, max_length=2000)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_kinds: tuple[str, ...] = Field(default_factory=tuple)
    effect_class: EffectClass = EffectClass.READ_ONLY
    requires_scope: bool = True
    supports_cleanup: bool = False
    provider_chain: tuple[CapabilityProviderKind, ...] = Field(
        default_factory=lambda: (CapabilityProviderKind.NATIVE_PROCESS,)
    )
    risk: Literal["low", "medium", "high", "critical"] = "low"
    timeout_seconds: int = Field(default=120, ge=1, le=86400)
    cost_class: Literal["free", "local", "metered"] = "local"


class TaskSpec(V3Model):
    task_id: str = Field(min_length=1, max_length=200)
    objective: str = Field(min_length=1, max_length=10000)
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
        "general",
    ] = "general"
    target: str = ""
    capability_ids: tuple[str, ...] = Field(default_factory=tuple)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    adapter_id: str = ""
    environment_id: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class Observation(V3Model):
    observation_id: str
    run_id: str
    step: int = Field(ge=0)
    kind: str = Field(min_length=1, max_length=120)
    status: Literal["ok", "error", "blocked", "pending", "unknown"] = "ok"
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
    observation_id: str = ""
    raw_artifact: ArtifactRef | None = None


class VerificationResult(V3Model):
    status: Literal["accepted", "rejected", "pending"]
    message: str = Field(default="", max_length=4000)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class AgentAction(V3Model):
    kind: ActionKind
    reason: str = Field(default="", max_length=4000)
    tool_id: str = ""
    arguments: dict[str, Any] = Field(default_factory=dict)
    observation: str = ""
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
        if self.kind == ActionKind.SUBMIT_SOLUTION and not self.solution:
            raise ValueError("submit_solution action requires solution")
        if self.kind == ActionKind.FINISH and not self.finish_reason:
            raise ValueError("finish action requires finish_reason")
        if self.kind == ActionKind.ASK and not self.question:
            raise ValueError("ask action requires question")
        return self


class ModelVisibleContext(V3Model):
    run_id: str
    step: int = Field(ge=0)
    objective: str
    task_type: str = "general"
    latest_observations: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    evidence_pointers: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    available_capability_groups: tuple[str, ...] = Field(default_factory=tuple)
    active_capabilities: tuple[str, ...] = Field(default_factory=tuple)
    latest_evaluator_feedback: EvaluatorFeedback | None = None
    guidance: tuple[str, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def reject_internal_control_fields(self) -> ModelVisibleContext:
        forbidden = {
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

