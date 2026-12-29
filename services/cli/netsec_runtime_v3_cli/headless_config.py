"""Typed challenge, execution and publication configuration for headless Runs."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_runtime_v3_contracts import (
    ContinuityMode,
    RunStatus,
    TargetContext,
    TaskAdapterSpec,
    TerminationReason,
)


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PathConfig(_Frozen):
    database: str = "state/runtime-v3.sqlite3"
    artifacts: str = "artifacts"
    workspace: str = "workspace"


class LimitConfig(_Frozen):
    max_steps: int = Field(default=96, ge=1, le=10000)
    wall_time_seconds: int = Field(default=3600, ge=1, le=86400)
    max_cost_usd: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    max_uncached_tokens: int | None = Field(default=None, ge=0)
    max_total_tokens: int | None = Field(default=None, ge=0)
    max_tool_calls: int | None = Field(default=None, ge=0)


class PublicationConfig(_Frozen):
    """Optional registration of a headless Run in the product control plane."""

    enabled: bool = False
    runtime_home: str = ""
    project_id: str = Field(default="", max_length=200)
    project_title: str = Field(default="", max_length=200)
    work_session_title: str = Field(default="", max_length=200)


class ExecutionSelection(_Frozen):
    """Optional declarative Preset/Role binding for a headless Run."""

    preset_id: str = Field(default="", max_length=160)
    role: str = Field(default="", max_length=160)
    target_context: TargetContext | None = None
    continuity_mode: ContinuityMode | None = None

    @property
    def configured(self) -> bool:
        return bool(
            self.preset_id
            or self.role
            or self.target_context is not None
            or self.continuity_mode is not None
        )


class HeadlessChallenge(_Frozen):
    schema_version: Literal["netsec.runtime_v3_headless/1"] = (
        "netsec.runtime_v3_headless/1"
    )
    run_id: str = Field(min_length=1, max_length=200)
    task: TaskAdapterSpec
    execution: ExecutionSelection = Field(default_factory=ExecutionSelection)
    provider: dict[str, Any] = Field(default_factory=dict)
    scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    tool_env_allowlist: tuple[str, ...] = Field(default_factory=tuple)
    paths: PathConfig = Field(default_factory=PathConfig)
    limits: LimitConfig = Field(default_factory=LimitConfig)
    publication: PublicationConfig = Field(default_factory=PublicationConfig)
    secret_env: str = ""
    mcp_tools: tuple[dict[str, Any], ...] = Field(default_factory=tuple)


@dataclass(frozen=True)
class LoadedHeadlessChallenge:
    config: HeadlessChallenge
    base_dir: Path
    secret_values: Mapping[str, str]
    source_path: str = ""


@dataclass(frozen=True)
class HeadlessResult:
    run_id: str
    status: RunStatus
    reason: TerminationReason
    exit_code: int
    database_path: str
    result_path: str
    report_path: str
    report_status: str
    answer: str = ""
    project_id: str = ""
    work_session_id: str = ""


class HeadlessInfrastructureError(RuntimeError):
    """Execution infrastructure failed before a Runtime V3 run was created."""


class HeadlessPersistenceError(RuntimeError):
    """Artifact persistence failed after Runtime V3 had already created the run."""


__all__ = [
    "ExecutionSelection",
    "HeadlessChallenge",
    "HeadlessInfrastructureError",
    "HeadlessPersistenceError",
    "HeadlessResult",
    "LimitConfig",
    "LoadedHeadlessChallenge",
    "PathConfig",
    "PublicationConfig",
]
