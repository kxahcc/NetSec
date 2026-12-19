from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_runtime_v3_contracts import ExecutionEnvironmentSpec, LiveContextPolicy


class RuntimeV3RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    engagement_id: str = ""
    objective: str = Field(min_length=1, max_length=10000)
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


class RuntimeV3ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    approved: bool


class RuntimeV3RunControlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    reason: str = Field(default="operator_request", max_length=800)
    max_steps: int | None = Field(default=None, ge=1, le=10000)


class RuntimeV3EngagementRunCreateRequest(BaseModel):
    """Product-owned V3 run creation; callers cannot supply scope targets."""

    model_config = ConfigDict(extra="forbid", frozen=True)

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
    ] = "web"
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    agent_profile_id: str = Field(default="", max_length=160)
    agent_role: str = Field(default="", max_length=120)
    preset_id: str = Field(default="", max_length=160)
    target_context: Literal["lab", "live", "competition"] = "lab"
    continuity_mode: Literal["single_run", "sustained"] = "single_run"
    adapter_id: str = Field(default="", max_length=160)
    environment: ExecutionEnvironmentSpec | None = None
    environment_profile: str = Field(default="", max_length=160)
    mission_id: str = Field(default="", max_length=160)
    conversation_id: str = Field(default="", max_length=180)
    work_session_id: str = Field(default="", max_length=200)
    title: str = Field(default="Runtime V3 execution", min_length=1, max_length=180)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)
    task_package: str = Field(default="", max_length=160)
    max_steps: int = Field(default=96, ge=1, le=10000)


class RuntimeV3CatalogCapability(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    capability_id: str
    description: str
    domains: tuple[str, ...] = ()
    scope_type: str = ""
    effect_class: str = ""
    risk: str = ""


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
    capability_packs: tuple[str, ...] = ()
    has_evaluator: bool = False


class RuntimeV3CatalogResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_catalog/1"] = (
        "netsec.runtime_v3_catalog/1"
    )
    task_types: tuple[str, ...]
    roles: tuple[RuntimeV3CatalogRole, ...]
    presets: tuple[RuntimeV3CatalogPreset, ...] = ()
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
