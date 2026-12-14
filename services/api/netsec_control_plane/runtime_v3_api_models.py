from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_runtime_v3_contracts import ExecutionEnvironmentSpec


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
    adapter_id: str = Field(default="", max_length=160)
    environment: ExecutionEnvironmentSpec | None = None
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
    adapter_id: str = Field(default="", max_length=160)
    environment: ExecutionEnvironmentSpec | None = None
    mission_id: str = Field(default="", max_length=160)
    conversation_id: str = Field(default="", max_length=180)
    title: str = Field(default="Runtime V3 execution", min_length=1, max_length=180)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)
    task_package: str = Field(default="", max_length=160)
    max_steps: int = Field(default=96, ge=1, le=10000)
