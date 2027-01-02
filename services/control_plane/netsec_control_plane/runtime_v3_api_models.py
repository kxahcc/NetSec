from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agent.providers.llm.reasoning import normalize_reasoning_effort
from netsec_runtime_v3_contracts import (
    MAX_TASK_OBJECTIVE_CHARS,
    ExecutionEnvironmentSpec,
    LiveContextPolicy,
    MemoryProfilePolicy,
    ModelExchangeTrace,
    StructuredRuntimeLog,
    ToolInvocationTrace,
    TraceRequestView,
    TraceResponseView,
)
from .model_provider_types import ModelProviderRoute


class RuntimeV3RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    project_id: str = ""
    objective: str = Field(min_length=1, max_length=MAX_TASK_OBJECTIVE_CHARS)
    response_language: Literal["auto", "zh-CN", "en-US"] = "auto"
    target: str = ""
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
    scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    agent_profile_id: str = Field(default="", max_length=160)
    agent_role: str = Field(default="", max_length=120)
    preset_id: str = Field(default="", max_length=160)
    target_context: Literal["lab", "live", "competition"] = "lab"
    continuity_mode: Literal["single_run", "sustained"] = "single_run"
    live_context_policy: LiveContextPolicy | None = None
    adapter_id: str = Field(default="", max_length=160)
    environment: ExecutionEnvironmentSpec | None = None
    environment_profile: str = Field(default="", max_length=160)
    metadata: dict[str, Any] = Field(default_factory=dict)
    task_package: str = Field(default="", max_length=160)
    max_steps: int = Field(default=96, ge=1, le=10000)
    max_cost_usd: float | None = Field(default=None, ge=0.0)
    max_uncached_tokens: int | None = Field(default=None, ge=1)
    max_tool_calls: int | None = Field(default=None, ge=1)
    model_route: ModelProviderRoute | None = None
    reasoning_effort: str = Field(default="", max_length=32)
    memory_policy: MemoryProfilePolicy | None = None

    @field_validator("reasoning_effort")
    @classmethod
    def _validate_reasoning_effort(cls, value: str) -> str:
        return normalize_reasoning_effort(value)


class RuntimeV3ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    approved: bool


class RuntimeV3RunControlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    reason: str = Field(default="operator_request", max_length=800)
    max_steps: int | None = Field(default=None, ge=1, le=10000)
    max_cost_usd: float | None = Field(default=None, gt=0)
    max_uncached_tokens: int | None = Field(default=None, ge=1)
    max_tool_calls: int | None = Field(default=None, ge=1)
    max_total_tokens: int | None = Field(default=None, ge=1)


class RuntimeV3TaskSteerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    message: str = Field(min_length=1, max_length=4000)
    scope: Literal["run", "intent", "target"] = "run"
    intent_id: str = Field(default="", max_length=160)
    request_id: str = Field(default="", max_length=160)


class RuntimeV3TaskIntentCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    reason: str = Field(default="operator_request", min_length=1, max_length=800)


class RuntimeV3TraceExchangeListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    schema_available: bool
    exchanges: tuple[ModelExchangeTrace, ...] = ()
    next_cursor: str = ""


class RuntimeV3TraceExchangeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    exchange: ModelExchangeTrace


class RuntimeV3TraceRequestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    request: TraceRequestView


class RuntimeV3TraceResponseResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    response: TraceResponseView


class RuntimeV3TraceFacetValue(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    value: str | int
    count: int = Field(ge=0)


class RuntimeV3TraceFacetsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    schema_available: bool
    agents: tuple[RuntimeV3TraceFacetValue, ...] = ()
    roles: tuple[RuntimeV3TraceFacetValue, ...] = ()
    providers: tuple[RuntimeV3TraceFacetValue, ...] = ()
    models: tuple[RuntimeV3TraceFacetValue, ...] = ()
    statuses: tuple[RuntimeV3TraceFacetValue, ...] = ()
    error_codes: tuple[RuntimeV3TraceFacetValue, ...] = ()
    steps: tuple[RuntimeV3TraceFacetValue, ...] = ()


class RuntimeV3ToolTraceItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    sequence: int = Field(ge=1)
    event_type: str
    trace: ToolInvocationTrace


class RuntimeV3ToolTraceListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    schema_available: bool
    items: tuple[RuntimeV3ToolTraceItem, ...] = ()
    next_cursor: str = ""


class RuntimeV3RuntimeLogListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    logs: tuple[StructuredRuntimeLog, ...] = ()
    next_cursor: str = ""


class RuntimeV3CatalogCapability(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    capability_id: str
    description: str
    domains: tuple[str, ...] = ()
    output_kinds: tuple[str, ...] = ()
    scope_type: str = ""
    effect_class: str = ""
    risk: str = ""
    provider_chain: tuple[str, ...] = ()
    model_hidden: bool = False
    external_cli: bool = False


class RuntimeV3CatalogPack(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    pack_id: str
    description: str
    domains: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()
    capabilities: tuple[RuntimeV3CatalogCapability, ...] = ()


class RuntimeV3CatalogRole(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    role: str
    profile_id: str
    domains: tuple[str, ...] = ()
    task_types: tuple[str, ...] = ()
    summary: str = ""
    skills: tuple[str, ...] = ()
    delegation_enabled: bool = False


class RuntimeV3CatalogPreset(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    preset_id: str
    version: str = "1"
    title: str = ""
    summary: str = ""
    allowed_target_contexts: tuple[str, ...] = ()
    allowed_continuity_modes: tuple[str, ...] = ()
    delegation_enabled: bool = False


class RuntimeV3CatalogEnvironment(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    profile_id: str
    environment_id: str
    kind: str
    network_policy: str = ""
    filesystem_policy: str = ""
    supports_shell: bool = False
    supports_browser: bool = False
    supports_binary_execution: bool = False
    supports_long_running_process: bool = False
    supports_persistent_workspace: bool = False
    allowed_packs: tuple[str, ...] = ()


class RuntimeV3CatalogAdapter(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    adapter_id: str
    version: str
    task_type: str
    objective: str
    target: str = ""
    capability_packs: tuple[str, ...] = ()
    has_evaluator: bool = False
    target_mode: Literal["fixed", "dynamic", "none"] = "dynamic"
    target_lifecycle: Literal["persistent", "ephemeral"] = "persistent"
    environment_id: str = ""
    source: Literal["config", "task_package"] = "config"
    binding_mode: Literal["self_contained", "task_manifest"] = "self_contained"
    profile_id: str = ""
    manifest_id: str = ""
    title: str = ""
    task_package: str = ""
    available: bool = True
    error: str = ""


class RuntimeV3CatalogResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_catalog/1"] = (
        "netsec.runtime_v3_catalog/1"
    )
    task_types: tuple[str, ...]
    roles: tuple[RuntimeV3CatalogRole, ...]
    presets: tuple[RuntimeV3CatalogPreset, ...] = ()
    builtin_capabilities: tuple[RuntimeV3CatalogCapability, ...] = ()
    capability_packs: tuple[RuntimeV3CatalogPack, ...]
    environments: tuple[RuntimeV3CatalogEnvironment, ...]
    adapters: tuple[RuntimeV3CatalogAdapter, ...]
    target_contexts: tuple[str, ...] = ("lab", "live", "competition")
    continuity_modes: tuple[str, ...] = ("single_run", "sustained")
    delivery_modes: tuple[str, ...] = (
        "report",
        "flag",
        "evaluator",
        "trace",
        "repair",
    )
    default_preset_id: str = "assessment"
    default_target_context: str = "lab"
    default_continuity_mode: str = "single_run"
    default_delivery_mode: str = "report"
    default_capability_packs: tuple[str, ...] = ()
    default_environment_profile: str = ""
    default_task_type: str = "general"
    default_max_steps: int = 96
    max_steps_limit: int = 10000
    task_package_enabled: bool = False


class RuntimeV3PackageInstallResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_package_install/1"] = (
        "netsec.runtime_v3_package_install/1"
    )
    package_name: str
    filename: str
    sha256: str
    archive_bytes: int
    file_count: int
    extracted_bytes: int
    task_manifest_id: str = ""
    adapter_id: str = ""


class RuntimeV3AdapterPreflightRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    adapter_id: str = Field(min_length=1, max_length=160)


class RuntimeV3PreflightCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    status: Literal["passed", "failed", "skipped"]
    message: str = ""


class RuntimeV3AdapterPreflightResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_adapter_preflight/1"] = (
        "netsec.runtime_v3_adapter_preflight/1"
    )
    adapter_id: str
    task_type: str = ""
    task_package: str = ""
    manifest_id: str = ""
    passed: bool
    checks: tuple[RuntimeV3PreflightCheck, ...] = ()
