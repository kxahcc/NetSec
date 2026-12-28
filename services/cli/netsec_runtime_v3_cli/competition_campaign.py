"""Bounded, durable multi-task competition campaign orchestration."""

from __future__ import annotations

import math
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .challenge_session import ChallengeSessionManager
from .competition import (
    CompetitionHarness,
    CompetitionLimits,
    LoadedCompetitionTask,
    load_competition_task,
)
from .competition_results import (
    CompetitionRunResult,
    competition_result_payload,
)
from .headless import load_challenge


COMPETITION_CAMPAIGN_SCHEMA_VERSION = (
    "netsec.runtime_v3_competition_campaign/1"
)
COMPETITION_CAMPAIGN_RESULT_SCHEMA_VERSION = (
    "netsec.runtime_v3_competition_campaign_result/1"
)
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_LIMIT_FIELDS = (
    "max_steps",
    "wall_time_seconds",
    "max_cost_usd",
    "max_uncached_tokens",
    "max_total_tokens",
    "max_tool_calls",
)
_AGGREGATE_LIMIT_FIELDS = (
    "max_cost_usd",
    "max_uncached_tokens",
    "max_total_tokens",
    "max_tool_calls",
)


class _CampaignModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CompetitionCampaignLimits(_CampaignModel):
    """Aggregate campaign ceilings reserved across task budgets."""

    max_cost_usd: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    max_uncached_tokens: int | None = Field(default=None, ge=0)
    max_total_tokens: int | None = Field(default=None, ge=0)
    max_tool_calls: int | None = Field(default=None, ge=0)


class CompetitionCampaignTaskSpec(_CampaignModel):
    id: str = Field(min_length=1, max_length=64)
    task: str = Field(min_length=1, max_length=4000)

    @model_validator(mode="after")
    def validate_id(self) -> CompetitionCampaignTaskSpec:
        if not _SAFE_ID.fullmatch(self.id):
            raise ValueError("competition campaign task id contains unsafe characters")
        return self


class CompetitionCampaignSpec(_CampaignModel):
    schema_version: Literal[
        "netsec.runtime_v3_competition_campaign/1"
    ] = COMPETITION_CAMPAIGN_SCHEMA_VERSION
    campaign_id: str = Field(min_length=1, max_length=64)
    max_parallel: int = Field(default=1, ge=1, le=32)
    wall_time_seconds: int | None = Field(
        default=None,
        ge=1,
        le=7 * 86400,
        description="Optional overall wall deadline for the whole campaign.",
    )
    limits: CompetitionCampaignLimits = Field(
        default_factory=CompetitionCampaignLimits,
        description="Aggregate ceilings that are reserved across task caps.",
    )
    default_task_limits: CompetitionLimits | None = None
    tasks: tuple[CompetitionCampaignTaskSpec, ...] = Field(
        min_length=1,
        max_length=256,
    )

    @model_validator(mode="after")
    def validate_campaign(self) -> CompetitionCampaignSpec:
        if not _SAFE_ID.fullmatch(self.campaign_id):
            raise ValueError("competition campaign_id contains unsafe characters")
        ids = [item.id for item in self.tasks]
        if len(ids) != len(set(ids)):
            raise ValueError("competition campaign task ids must be unique")
        return self


class CompetitionCampaignTaskResult(_CampaignModel):
    entry_id: str
    challenge_id: str = ""
    session_id: str = ""
    status: str
    accepted: bool = False
    exit_code: int = 20
    terminal_reason: str = ""
    official_status: str = ""
    error: str = ""
    effective_limits: dict[str, int | float | None] = Field(default_factory=dict)
    result: dict[str, Any] | None = None


class CompetitionCampaignResult(_CampaignModel):
    schema_version: Literal[
        "netsec.runtime_v3_competition_campaign_result/1"
    ] = COMPETITION_CAMPAIGN_RESULT_SCHEMA_VERSION
    campaign_id: str
    status: Literal["completed", "completed_with_failures", "deadline_exceeded"]
    exit_code: int
    task_count: int
    succeeded_count: int
    accepted_count: int
    paused_count: int
    failed_count: int
    error_count: int
    skipped_count: int
    limits: dict[str, int | float] = Field(default_factory=dict)
    results: tuple[CompetitionCampaignTaskResult, ...]
    result_path: str = ""


@dataclass(frozen=True)
class LoadedCompetitionCampaignTask:
    entry_id: str
    task_path: Path
    task: LoadedCompetitionTask
    effective_limits: CompetitionLimits


@dataclass(frozen=True)
class LoadedCompetitionCampaign:
    spec: CompetitionCampaignSpec
    manifest_path: Path
    tasks: tuple[LoadedCompetitionCampaignTask, ...]


def _relative_task_path(base: Path, value: str) -> Path:
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(
            "competition campaign task path must stay under the campaign directory"
        )
    resolved = (base / relative).resolve()
    if not resolved.is_relative_to(base.resolve()) or not resolved.is_file():
        raise ValueError(f"competition campaign task is not a local file: {value}")
    return resolved


def _positive(value: Any) -> int | float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if math.isfinite(parsed) and parsed > 0 else None


def _effective_task_limits(
    challenge_limits: Any,
    task_limits: CompetitionLimits | None,
    default_limits: CompetitionLimits | None,
) -> CompetitionLimits:
    """Apply task overrides first, then tighten by campaign defaults."""

    values: dict[str, int | float | None] = {}
    for field in _LIMIT_FIELDS:
        raw = (
            getattr(task_limits, field)
            if task_limits is not None and getattr(task_limits, field) is not None
            else getattr(challenge_limits, field, None)
        )
        current = _positive(raw)
        if default_limits is not None:
            campaign_cap = _positive(getattr(default_limits, field, None))
            if campaign_cap is not None:
                current = (
                    min(current, campaign_cap)
                    if current is not None
                    else campaign_cap
                )
        values[field] = current
    return CompetitionLimits.model_validate(values)


def _validate_aggregate_budgets(
    campaign_limits: CompetitionCampaignLimits,
    tasks: tuple[LoadedCompetitionCampaignTask, ...],
) -> None:
    for field in _AGGREGATE_LIMIT_FIELDS:
        total_cap = _positive(getattr(campaign_limits, field))
        if total_cap is None:
            continue
        allocated: list[float] = []
        for item in tasks:
            task_cap = _positive(getattr(item.effective_limits, field))
            if task_cap is None:
                raise ValueError(
                    f"campaign {field} requires a finite per-task cap for "
                    f"entry {item.entry_id!r}"
                )
            allocated.append(float(task_cap))
        reserved = sum(allocated)
        epsilon = 1e-9 if field == "max_cost_usd" else 0
        if reserved > float(total_cap) + epsilon:
            raise ValueError(
                f"campaign {field} cap {total_cap} is smaller than the sum of "
                f"per-task caps {reserved:g}; raise the campaign cap or lower "
                "the per-task ceilings"
            )


def load_competition_campaign(
    path: str | Path,
) -> LoadedCompetitionCampaign:
    manifest_path = Path(path).expanduser().resolve()
    payload = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
    spec = CompetitionCampaignSpec.model_validate(payload)
    base = manifest_path.parent
    tasks: list[LoadedCompetitionCampaignTask] = []
    for entry in spec.tasks:
        task_path = _relative_task_path(base, entry.task)
        task = load_competition_task(task_path)
        challenge = load_challenge(task.challenge_path)
        effective_limits = _effective_task_limits(
            challenge.config.limits,
            task.spec.limits,
            spec.default_task_limits,
        )
        tasks.append(
            LoadedCompetitionCampaignTask(
                entry_id=entry.id,
                task_path=task_path,
                task=task,
                effective_limits=effective_limits,
            )
        )
    loaded_tasks = tuple(tasks)
    _validate_aggregate_budgets(spec.limits, loaded_tasks)
    return LoadedCompetitionCampaign(
        spec=spec,
        manifest_path=manifest_path,
        tasks=loaded_tasks,
    )


class CompetitionCampaignHarness:
    """Run independent competition ChallengeSessions with per-task isolation."""

    def __init__(self, sessions: ChallengeSessionManager) -> None:
        self.sessions = sessions

    def run(
        self,
        campaign_path: str | Path,
        *,
        resume: bool = False,
    ) -> CompetitionCampaignResult:
        return self.run_loaded(
            load_competition_campaign(campaign_path),
            resume=resume,
        )

    def run_loaded(
        self,
        campaign: LoadedCompetitionCampaign,
        *,
        resume: bool = False,
    ) -> CompetitionCampaignResult:
        spec = campaign.spec
        deadline = (
            time.monotonic() + spec.wall_time_seconds
            if spec.wall_time_seconds is not None
            else None
        )

        def run_one(item: LoadedCompetitionCampaignTask) -> CompetitionCampaignTaskResult:
            remaining: int | None = None
            if deadline is not None:
                remaining = max(0, int(math.floor(deadline - time.monotonic())))
                if remaining < 1:
                    return CompetitionCampaignTaskResult(
                        entry_id=item.entry_id,
                        challenge_id=item.task.spec.challenge_id,
                        session_id=f"{spec.campaign_id}-{item.entry_id}",
                        status="skipped",
                        exit_code=20,
                        error="campaign wall deadline exceeded",
                        effective_limits=item.effective_limits.model_dump(mode="json"),
                    )
            limits = item.effective_limits
            if remaining is not None:
                per_task_wall = _positive(limits.wall_time_seconds)
                bounded_wall = (
                    int(min(per_task_wall, remaining))
                    if per_task_wall is not None
                    else remaining
                )
                limits = limits.model_copy(
                    update={"wall_time_seconds": max(1, bounded_wall)}
                )
            session_id = f"{spec.campaign_id}-{item.entry_id}"
            session_exists = (
                self.sessions.root / session_id / "session.json"
            ).is_file()
            try:
                result = CompetitionHarness(self.sessions).run(
                    item.task_path,
                    session_id=session_id,
                    resume=bool(resume and session_exists),
                    limit_overrides=limits,
                )
            except Exception as exc:  # noqa: BLE001 - isolate one task failure
                return CompetitionCampaignTaskResult(
                    entry_id=item.entry_id,
                    challenge_id=item.task.spec.challenge_id,
                    session_id=session_id,
                    status="error",
                    exit_code=20,
                    error=f"{type(exc).__name__}: {exc}"[:4000],
                    effective_limits=limits.model_dump(mode="json"),
                )
            return _task_result(item, session_id, limits, result)

        with ThreadPoolExecutor(
            max_workers=spec.max_parallel,
            thread_name_prefix="competition-campaign",
        ) as executor:
            futures = [executor.submit(run_one, item) for item in campaign.tasks]
            results = tuple(future.result() for future in futures)

        succeeded_count = sum(item.exit_code == 0 for item in results)
        accepted_count = sum(item.accepted for item in results)
        paused_count = sum(item.status == "paused" for item in results)
        failed_count = sum(item.status in {"failed", "error"} for item in results)
        error_count = sum(item.status == "error" for item in results)
        skipped_count = sum(item.status == "skipped" for item in results)
        if skipped_count:
            exit_code = 20
            status: Literal[
                "completed", "completed_with_failures", "deadline_exceeded"
            ] = "deadline_exceeded"
        elif any(item.exit_code >= 20 for item in results):
            exit_code = 20
            status = "completed_with_failures"
        elif any(item.exit_code != 0 for item in results):
            exit_code = 10
            status = "completed_with_failures"
        else:
            exit_code = 0
            status = "completed"

        result = CompetitionCampaignResult(
            campaign_id=spec.campaign_id,
            status=status,
            exit_code=exit_code,
            task_count=len(results),
            succeeded_count=succeeded_count,
            accepted_count=accepted_count,
            paused_count=paused_count,
            failed_count=failed_count,
            error_count=error_count,
            skipped_count=skipped_count,
            limits={
                key: value
                for key, value in spec.limits.model_dump(mode="json").items()
                if value is not None
            },
            results=results,
        )
        result_path = self.sessions.root / f"{result.campaign_id}.campaign-result.json"
        result = result.model_copy(update={"result_path": str(result_path)})
        self._write_result(result, result_path)
        return result

    def _write_result(
        self,
        result: CompetitionCampaignResult,
        path: Path,
    ) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(
            result.model_dump_json(indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, path)


def _task_result(
    item: LoadedCompetitionCampaignTask,
    session_id: str,
    limits: CompetitionLimits,
    result: CompetitionRunResult,
) -> CompetitionCampaignTaskResult:
    return CompetitionCampaignTaskResult(
        entry_id=item.entry_id,
        challenge_id=result.challenge_id,
        session_id=session_id,
        status=result.status,
        accepted=result.accepted,
        exit_code=result.exit_code,
        terminal_reason=result.terminal_reason,
        official_status=result.official_status,
        error=result.error,
        effective_limits=limits.model_dump(mode="json"),
        result=competition_result_payload(result),
    )


def competition_campaign_result_payload(
    result: CompetitionCampaignResult,
) -> dict[str, Any]:
    return result.model_dump(mode="json")


__all__ = [
    "COMPETITION_CAMPAIGN_SCHEMA_VERSION",
    "COMPETITION_CAMPAIGN_RESULT_SCHEMA_VERSION",
    "CompetitionCampaignHarness",
    "CompetitionCampaignLimits",
    "CompetitionCampaignResult",
    "CompetitionCampaignSpec",
    "CompetitionCampaignTaskResult",
    "CompetitionCampaignTaskSpec",
    "competition_campaign_result_payload",
    "load_competition_campaign",
]
