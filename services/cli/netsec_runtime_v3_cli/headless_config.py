"""Typed challenge, execution and publication configuration for headless Runs."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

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


class ExternalTargetHttpRequest(_Frozen):
    """One operator-declared control-plane request for an external target."""

    url: str = Field(min_length=1, max_length=4000)
    method: Literal["GET", "POST", "PUT"] = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] = Field(default_factory=dict)
    accepted_http_statuses: tuple[int, ...] = (200,)
    timeout_seconds: float = Field(default=30.0, ge=0.1, le=3600.0)


class ExternalTargetStatusSpec(_Frozen):
    request: ExternalTargetHttpRequest
    items_path: str = Field(default="", max_length=500)
    key_path: str = Field(default="unique_code", min_length=1, max_length=500)
    endpoint_path: str = Field(default="container_addr", min_length=1, max_length=500)
    state_path: str = Field(default="container_status", min_length=1, max_length=500)
    ready_values: tuple[str, ...] = ("available",)
    pending_values: tuple[str, ...] = ("pending", "stop_pending")
    inactive_values: tuple[str, ...] = ("stopped", "closed")


class ExternalTargetStartSpec(_Frozen):
    request: ExternalTargetHttpRequest
    response_endpoint_path: str = Field(
        default="container_addr", min_length=1, max_length=500
    )
    idempotent: bool = False


class ExternalTargetStopSpec(_Frozen):
    request: ExternalTargetHttpRequest
    closed_path: str = Field(default="closed", min_length=1, max_length=500)
    closed_values: tuple[str, ...] = ("true",)
    idempotent: bool = False


class ExternalTargetRetrySpec(_Frozen):
    max_attempts: int = Field(default=3, ge=1, le=8)
    backoff_seconds: float = Field(default=0.5, ge=0.0, le=30.0)
    retryable_http_statuses: tuple[int, ...] = (
        408,
        425,
        429,
        500,
        502,
        503,
        504,
    )


class ExternalTargetResetSpec(_Frozen):
    strategy: Literal["stop_then_start"] = "stop_then_start"
    max_attempts: int = Field(default=2, ge=1, le=4)


class ExternalTargetLifecycleSpec(_Frozen):
    """Declarative lifecycle for targets managed by an external platform."""

    schema_version: Literal[
        "netsec.runtime_v3_external_target_lifecycle/1"
    ] = "netsec.runtime_v3_external_target_lifecycle/1"
    mode: Literal["external_managed"] = "external_managed"
    target_key_field: str = Field(
        default="benchmark_challenge_id", min_length=1, max_length=120
    )
    control_scope: tuple[str, ...] = Field(min_length=1)
    target_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    allowed_auxiliary_endpoints: tuple[str, ...] = Field(default_factory=tuple)
    status: ExternalTargetStatusSpec
    start: ExternalTargetStartSpec
    stop: ExternalTargetStopSpec
    retry: ExternalTargetRetrySpec = Field(default_factory=ExternalTargetRetrySpec)
    reset: ExternalTargetResetSpec | None = None
    ready_timeout_seconds: float = Field(default=60.0, ge=1.0, le=3600.0)
    poll_interval_seconds: float = Field(default=1.0, ge=0.0, le=60.0)
    max_endpoints: int = Field(default=16, ge=1, le=64)
    max_list_items: int = Field(default=512, ge=1, le=4096)

    @model_validator(mode="after")
    def validate_external_lifecycle(self) -> ExternalTargetLifecycleSpec:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,119}", self.target_key_field):
            raise ValueError("external target_key_field is not a safe metadata key")
        if any(not str(item).strip() for item in self.control_scope):
            raise ValueError("external target control_scope entries must be non-empty")
        for endpoint in self.allowed_auxiliary_endpoints:
            value = str(endpoint)
            if (
                not value.strip()
                or len(value) > 1000
                or any(character.isspace() for character in value)
            ):
                raise ValueError(
                    "external target auxiliary endpoints must be bounded single-line values"
                )
        for label, request in (
            ("status", self.status.request),
            ("start", self.start.request),
            ("stop", self.stop.request),
        ):
            if any(character in request.url for character in "\r\n"):
                raise ValueError(f"external target {label} url must be single-line")
            for key, value in request.headers.items():
                if not str(key).strip() or any(
                    character in str(value) for character in "\r\n"
                ):
                    raise ValueError(
                        f"external target {label} headers must be single-line"
                    )
            if any(not 100 <= int(code) <= 599 for code in request.accepted_http_statuses):
                raise ValueError(
                    f"external target {label} accepted_http_statuses are invalid"
                )
        if any(
            not 100 <= int(code) <= 599
            for code in self.retry.retryable_http_statuses
        ):
            raise ValueError("external target retryable_http_statuses are invalid")
        return self


class BenchmarkHintSpec(_Frozen):
    """Optional platform-owned hint endpoint for one benchmark challenge."""

    schema_version: Literal[
        "netsec.runtime_v3_benchmark_hint/1"
    ] = "netsec.runtime_v3_benchmark_hint/1"
    request: ExternalTargetHttpRequest
    response_text_path: str = Field(default="hint", max_length=500)
    max_hints: int = Field(default=3, ge=1, le=20)
    max_attempts: int = Field(default=2, ge=1, le=8)
    backoff_seconds: float = Field(default=0.5, ge=0.0, le=30.0)

    @model_validator(mode="after")
    def validate_hint(self) -> BenchmarkHintSpec:
        if self.response_text_path and not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_.-]{0,199}",
            self.response_text_path,
        ):
            raise ValueError("benchmark hint response_text_path is invalid")
        request = self.request
        if any(character in request.url for character in "\r\n"):
            raise ValueError("benchmark hint URL must be single-line")
        for key, value in request.headers.items():
            if (
                not str(key).strip()
                or any(character in str(key) for character in "\r\n:")
                or any(character in str(value) for character in "\r\n")
            ):
                raise ValueError("benchmark hint headers must be single-line")
        if any(
            not 100 <= int(code) <= 599
            for code in request.accepted_http_statuses
        ):
            raise ValueError("benchmark hint accepted_http_statuses are invalid")
        return self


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
    external_target_lifecycle: ExternalTargetLifecycleSpec | None = None
    hint: BenchmarkHintSpec | None = None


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
    provider_failure: dict[str, Any] = field(default_factory=dict)


class HeadlessInfrastructureError(RuntimeError):
    """Execution infrastructure failed before a Runtime V3 run was created."""


class HeadlessPersistenceError(RuntimeError):
    """Artifact persistence failed after Runtime V3 had already created the run."""


def _parse_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _resolve(base: Path, value: str) -> Path:
    path = Path(value).expanduser()
    return path.resolve() if path.is_absolute() else (base / path).resolve()


def exit_code_for(status: RunStatus) -> int:
    if status == RunStatus.SUCCEEDED:
        return 0
    if status in {RunStatus.PARTIAL, RunStatus.PAUSED}:
        return 10
    return 20


__all__ = [
    "_parse_env",
    "_resolve",
    "ExecutionSelection",
    "ExternalTargetHttpRequest",
    "ExternalTargetLifecycleSpec",
    "ExternalTargetResetSpec",
    "ExternalTargetRetrySpec",
    "ExternalTargetStartSpec",
    "ExternalTargetStatusSpec",
    "ExternalTargetStopSpec",
    "HeadlessChallenge",
    "HeadlessInfrastructureError",
    "HeadlessPersistenceError",
    "HeadlessResult",
    "LimitConfig",
    "LoadedHeadlessChallenge",
    "PathConfig",
    "PublicationConfig",
    "exit_code_for",
]
