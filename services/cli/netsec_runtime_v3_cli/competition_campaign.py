"""Bounded, durable multi-task competition campaign orchestration."""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent.runtime import ArtifactStore, ModelExchangeTraceStore
from netsec_runtime_v3_contracts import TraceInvocationContext

from .challenge_session import ChallengeSessionManager
from .competition import (
    CompetitionHarness,
    CompetitionLimits,
    LoadedCompetitionTask,
    load_competition_task,
)
from .competition_budget import (
    AGGREGATE_LIMIT_FIELDS,
    CampaignBudgetPool,
    CompetitionBudgetPolicy,
)
from .competition_results import (
    CompetitionRunResult,
    competition_result_payload,
)
from .competition_progress import (
    CampaignProgressStateStore,
    PersistedProgressEntry,
    VERIFIED_PROGRESS_SIGNAL_VERSION,
    continuation_priority,
    estimate_verified_progress,
    merge_verified_progress_metrics,
    unavailable_progress,
)
from .competition_scheduler import (
    SCHEDULER_DECISION_SCHEMA_VERSION,
    CampaignScheduler,
    CampaignSchedulerDecision,
    CampaignSchedulerSpec,
    CampaignTaskSummary,
    ProgressRoundRobinScheduler,
    build_model_campaign_scheduler,
    plan_scheduler_budget,
    resolve_scheduler_provider,
)
from .headless import LoadedHeadlessChallenge, load_challenge
from .headless_budget import persisted_budget_state
from .provider_recovery import (
    ProviderCircuitBreaker,
    ProviderCircuitEvent,
    ProviderRecoveryPolicy,
)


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
_AGGREGATE_LIMIT_FIELDS = AGGREGATE_LIMIT_FIELDS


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
    time_slice_seconds: float = Field(
        default=300.0,
        ge=0.05,
        le=86400.0,
        allow_inf_nan=False,
        description=(
            "Preferred time slice per task before cooperative pause and rotation."
        ),
    )
    pending_retry_seconds: float = Field(
        default=30.0,
        ge=0.0,
        le=86400.0,
        allow_inf_nan=False,
        description="Backoff before re-checking a task paused outside the slice timer.",
    )
    limits: CompetitionCampaignLimits = Field(
        default_factory=CompetitionCampaignLimits,
        description="Aggregate ceilings that are reserved across task caps.",
    )
    default_task_limits: CompetitionLimits | None = None
    budget_policy: CompetitionBudgetPolicy | None = Field(
        default=None,
        description=(
            "Opt-in adaptive shared budget pool with progress-gated, bounded "
            "continuations. Omitting it keeps static per-task reservations."
        ),
    )
    scheduler: CampaignSchedulerSpec | None = Field(
        default=None,
        description=(
            "Optional bounded model director for fair-wave task ordering. "
            "It cannot change scope, permissions, models or task budgets."
        ),
    )
    provider_recovery: ProviderRecoveryPolicy = Field(
        default_factory=ProviderRecoveryPolicy,
        description=(
            "Shared provider circuit breaker and bounded recovery for transient "
            "429/5xx/timeout failures during unattended campaigns."
        ),
    )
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
    preset_id: str = ""
    role: str = ""
    official_score: float | None = None
    error: str = ""
    attempt_count: int = 0
    continuation_count: int = 0
    verified_progress: float | None = None
    progress_signal_available: bool | None = None
    effective_limits: dict[str, int | float | None] = Field(default_factory=dict)
    result: dict[str, Any] | None = None


class CompetitionBudgetContinuation(_CampaignModel):
    entry_id: str
    sequence: int = Field(ge=1)
    progress_gain: float = Field(ge=0.0, allow_inf_nan=False)
    productive_posterior: float = Field(default=0.5, ge=0.0, le=1.0)
    extension_weight: float = Field(default=1.0, ge=0.5, le=1.5)
    normalized_cost: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    priority_index: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    progress_signal_version: str = ""
    previous: dict[str, int | float] = Field(default_factory=dict)
    granted: dict[str, int | float] = Field(default_factory=dict)
    effective: dict[str, int | float] = Field(default_factory=dict)
    pool_remaining: dict[str, int | float] = Field(default_factory=dict)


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
    requeued_count: int = 0
    continuations_granted: int = 0
    budget_policy: dict[str, Any] = Field(default_factory=dict)
    budget_pool: dict[str, Any] = Field(default_factory=dict)
    continuations: tuple[CompetitionBudgetContinuation, ...] = ()
    progress_state_path: str = ""
    progress_signal_version: str = ""
    time_slice_seconds: float = 0.0
    scheduling_policy: Literal[
        "evidence_progress_round_robin",
        "model_directed_round_robin",
    ] = "evidence_progress_round_robin"
    scheduler_waves: int = 0
    scheduler_model_decisions: int = 0
    scheduler_fallback_decisions: int = 0
    scheduler_usage: dict[str, Any] = Field(default_factory=dict)
    scheduler_decision_log: str = ""
    trace_database_path: str = ""
    provider_pauses: int = 0
    provider_circuits: dict[str, Any] = Field(default_factory=dict)
    provider_circuit_log: str = ""
    limits: dict[str, int | float] = Field(default_factory=dict)
    results: tuple[CompetitionCampaignTaskResult, ...]
    result_path: str = ""


@dataclass(frozen=True)
class LoadedCompetitionCampaignTask:
    entry_id: str
    task_path: Path
    task: LoadedCompetitionTask
    challenge: LoadedHeadlessChallenge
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


def _finite_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if math.isfinite(parsed) else None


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


def _effective_time_slice(spec: CompetitionCampaignSpec, task_count: int) -> float:
    """Cap a slice so every task can receive a first turn before the deadline."""

    requested = float(spec.time_slice_seconds)
    if spec.wall_time_seconds is None:
        return requested
    waves = max(1, math.ceil(max(1, task_count) / max(1, spec.max_parallel)))
    fair_slice = max(0.05, float(spec.wall_time_seconds) / waves)
    return round(min(requested, fair_slice), 6)


def _provider_circuit_key(item: LoadedCompetitionCampaignTask) -> str:
    raw = item.challenge.config.provider
    if not isinstance(raw, Mapping):
        return ProviderCircuitBreaker.binding()
    provider_type = str(raw.get("type") or "openai_compatible").strip().casefold()
    provider_identity = str(raw.get("provider_name") or "").strip()
    if not provider_identity:
        provider_identity = (
            "openai"
            if provider_type == "openai"
            else provider_type or "unknown"
        )
    return ProviderCircuitBreaker.binding(
        provider_identity,
        str(raw.get("model") or ""),
    )


def _provider_failure_details(
    outcome: CompetitionCampaignTaskResult,
) -> dict[str, Any]:
    payload = outcome.result if isinstance(outcome.result, Mapping) else {}
    raw = payload.get("provider_failure")
    return dict(raw) if isinstance(raw, Mapping) else {}


def _progress_metrics(outcome: CompetitionCampaignTaskResult) -> dict[str, int | float]:
    """Project durable Agent/tool outcomes into bounded scheduling signals."""

    empty: dict[str, int | float] = {
        "score": 0.0,
        "evidence_bound": 0,
        "artifacts_created": 0,
        "claims_submitted": 0,
        "verdicts_recorded": 0,
        "evaluator_feedback": 0,
        "rejected_actions": 0,
        "failed_tools": 0,
    }
    payload = outcome.result if isinstance(outcome.result, dict) else {}
    database_path = str(payload.get("database_path") or "")
    run_id = str(payload.get("run_id") or "")
    if not database_path or not run_id:
        return empty
    path = Path(database_path)
    if not path.is_file():
        return empty
    try:
        connection = sqlite3.connect(
            path.resolve().as_uri() + "?mode=ro",
            uri=True,
            timeout=1.0,
        )
        try:
            rows = connection.execute(
                "SELECT event_type, COUNT(*) FROM runtime_v3_events "
                "WHERE run_id = ? GROUP BY event_type",
                (run_id,),
            ).fetchall()
        finally:
            connection.close()
    except (OSError, sqlite3.Error):
        return empty
    counts = {str(event_type): int(count) for event_type, count in rows}
    evidence_bound = counts.get("evidence.bound", 0)
    artifacts_created = counts.get("artifact.created", 0)
    claims_submitted = counts.get("claim.submitted", 0)
    verdicts_recorded = counts.get("verdict.recorded", 0)
    evaluator_feedback = counts.get("evaluator.feedback", 0)
    rejected_actions = counts.get("action.rejected", 0)
    failed_tools = counts.get("tool.failed", 0)
    score = (
        3.0 * evidence_bound
        + 2.0 * artifacts_created
        + 4.0 * verdicts_recorded
        + 1.0 * claims_submitted
        + 1.0 * evaluator_feedback
        - 0.5 * rejected_actions
        - 0.5 * failed_tools
    )
    return {
        "score": round(max(0.0, score), 6),
        "evidence_bound": evidence_bound,
        "artifacts_created": artifacts_created,
        "claims_submitted": claims_submitted,
        "verdicts_recorded": verdicts_recorded,
        "evaluator_feedback": evaluator_feedback,
        "rejected_actions": rejected_actions,
        "failed_tools": failed_tools,
    }


def _progress_score(outcome: CompetitionCampaignTaskResult) -> float:
    """Return the durable evidence/verdict progress score for one task."""

    return float(_progress_metrics(outcome)["score"])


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


def _scheduler_reserve(
    spec: CompetitionCampaignSpec,
    tasks: tuple[LoadedCompetitionCampaignTask, ...],
) -> dict[str, int | float]:
    if spec.scheduler is None:
        return {}
    config, _secrets = resolve_scheduler_provider(spec.scheduler, tasks)
    campaign_cost_cap = _positive(spec.limits.max_cost_usd)
    plan = plan_scheduler_budget(
        spec.scheduler,
        config,
        task_count=len(tasks),
        require_cost_pricing=campaign_cost_cap is not None,
    )
    reserved_by_field: dict[str, int | float | None] = {
        "max_cost_usd": plan.max_cost_usd,
        "max_total_tokens": plan.max_total_tokens,
        "max_uncached_tokens": plan.max_uncached_tokens,
    }
    return {
        field: value
        for field, value in reserved_by_field.items()
        if value is not None
    }


def _prior_scheduler_state(
    path: Path,
) -> tuple[int, int, int, dict[str, Any]]:
    waves = 0
    model_decisions = 0
    fallback_decisions = 0
    usage: dict[str, Any] = {}
    if not path.is_file():
        return waves, model_decisions, fallback_decisions, usage
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return waves, model_decisions, fallback_decisions, usage
    for line in lines:
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, Mapping):
            continue
        waves += 1
        source = str(payload.get("source") or "")
        if source == "model":
            model_decisions += 1
        elif source == "fallback":
            fallback_decisions += 1
        raw_usage = payload.get("usage")
        if isinstance(raw_usage, Mapping):
            usage = dict(raw_usage)
    waves = max(
        waves,
        int(usage.get("scheduler_waves") or usage.get("waves") or 0),
    )
    model_decisions = max(
        model_decisions,
        int(usage.get("model_decisions") or 0),
    )
    fallback_decisions = max(
        fallback_decisions,
        int(usage.get("fallback_decisions") or 0),
    )
    return waves, model_decisions, fallback_decisions, usage


def _validate_scheduler_budget(
    spec: CompetitionCampaignSpec,
    tasks: tuple[LoadedCompetitionCampaignTask, ...],
    *,
    scheduler_reserve: dict[str, int | float],
) -> None:
    if spec.scheduler is None:
        return
    reserved_by_field: dict[str, int | float | None] = {
        field: scheduler_reserve.get(field)
        for field in AGGREGATE_LIMIT_FIELDS
    }
    for field, reserved in reserved_by_field.items():
        if field == "max_tool_calls":
            continue
        total_cap = _positive(getattr(spec.limits, field))
        if total_cap is None:
            continue
        if spec.budget_policy is not None:
            if reserved is not None and float(reserved) >= float(total_cap):
                raise ValueError(
                    f"campaign {field} cap {total_cap:g} leaves no shared task "
                    f"pool after scheduler reserve {float(reserved):g}"
                )
            continue
        if reserved is None:
            raise ValueError(
                f"campaign {field} requires finite scheduler budget metadata"
            )
        task_reserved = sum(
            float(_positive(getattr(item.effective_limits, field)) or 0.0)
            for item in tasks
        )
        epsilon = 1e-9 if field == "max_cost_usd" else 0
        if task_reserved + float(reserved) > float(total_cap) + epsilon:
            raise ValueError(
                f"campaign {field} cap {total_cap} must cover per-task caps "
                f"{task_reserved:g} plus scheduler reserve {float(reserved):g}"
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
                challenge=challenge,
                effective_limits=effective_limits,
            )
        )
    loaded_tasks = tuple(tasks)
    scheduler_reserve = _scheduler_reserve(spec, loaded_tasks)
    _validate_scheduler_budget(
        spec,
        loaded_tasks,
        scheduler_reserve=scheduler_reserve,
    )
    if spec.budget_policy is None:
        _validate_aggregate_budgets(spec.limits, loaded_tasks)
    else:
        CampaignBudgetPool(
            policy=spec.budget_policy,
            campaign_limits=spec.limits.model_dump(mode="json"),
            task_caps={
                item.entry_id: item.effective_limits.model_dump(mode="json")
                for item in loaded_tasks
            },
            scheduler_reserve=scheduler_reserve,
        )
    return LoadedCompetitionCampaign(
        spec=spec,
        manifest_path=manifest_path,
        tasks=loaded_tasks,
    )


class CompetitionCampaignHarness:
    """Run independent competition ChallengeSessions with per-task isolation."""

    def __init__(
        self,
        sessions: ChallengeSessionManager,
        *,
        scheduler: CampaignScheduler | None = None,
        task_finalized: Callable[
            [LoadedCompetitionCampaignTask, CompetitionCampaignTaskResult], None
        ]
        | None = None,
    ) -> None:
        self.sessions = sessions
        self.scheduler = scheduler
        self.task_finalized = task_finalized

    def _scheduler_for(self, campaign: LoadedCompetitionCampaign) -> CampaignScheduler:
        if self.scheduler is not None:
            return self.scheduler
        spec = campaign.spec
        if spec.scheduler is None:
            return ProgressRoundRobinScheduler()
        config, secrets = resolve_scheduler_provider(spec.scheduler, campaign.tasks)
        trace_database = (
            self.sessions.root / f"{spec.campaign_id}.trace.sqlite3"
        )
        trace_recorder = ModelExchangeTraceStore(
            trace_database,
            artifacts=ArtifactStore(
                self.sessions.root / f"{spec.campaign_id}.trace-artifacts"
            ),
            reference_runs=False,
        )
        trace_context = TraceInvocationContext(
            trace_id=f"campaign:{spec.campaign_id}",
            run_id=f"campaign:{spec.campaign_id}",
            work_session_id=spec.campaign_id,
            agent_instance_id=f"{spec.campaign_id}-director",
            operation_id="campaign.director.decide",
            role="campaign_director",
            metadata={
                "campaign_id": spec.campaign_id,
                "trace_database": str(trace_database),
            },
        )
        return build_model_campaign_scheduler(
            spec=spec.scheduler,
            config=config,
            secrets=secrets,
            campaign_id=spec.campaign_id,
            task_count=len(campaign.tasks),
            max_parallel=spec.max_parallel,
            require_cost_pricing=bool(
                (_positive(spec.limits.max_cost_usd) or 0.0) > 0
            ),
            trace_recorder=trace_recorder,
            trace_context=trace_context,
        )

    @staticmethod
    def _existing_log_lines(path: Path) -> int:
        if not path.is_file():
            return 0
        try:
            return sum(
                1
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            )
        except OSError:
            return 0

    @staticmethod
    def _append_decision(path: Path, payload: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
            stream.flush()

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
        decision_log_path = (
            self.sessions.root / f"{spec.campaign_id}.scheduler-decisions.jsonl"
        )
        if resume:
            (
                prior_scheduler_waves,
                prior_scheduler_model_decisions,
                prior_scheduler_fallback_decisions,
                prior_scheduler_usage,
            ) = _prior_scheduler_state(decision_log_path)
        else:
            (
                prior_scheduler_waves,
                prior_scheduler_model_decisions,
                prior_scheduler_fallback_decisions,
                prior_scheduler_usage,
            ) = (0, 0, 0, {})
        scheduler = self._scheduler_for(campaign)
        restore_scheduler_usage = getattr(scheduler, "restore_usage", None)
        if callable(restore_scheduler_usage):
            restore_scheduler_usage(
                {
                    **prior_scheduler_usage,
                    "scheduler_waves": prior_scheduler_waves,
                    "model_decisions": prior_scheduler_model_decisions,
                    "fallback_decisions": prior_scheduler_fallback_decisions,
                }
            )
        scheduler_policy = str(
            getattr(scheduler, "policy", "evidence_progress_round_robin")
        )
        if scheduler_policy not in {
            "evidence_progress_round_robin",
            "model_directed_round_robin",
        }:
            scheduler_policy = "evidence_progress_round_robin"
        scheduler_reserve = _scheduler_reserve(spec, campaign.tasks)
        budget_pool = (
            CampaignBudgetPool(
                policy=spec.budget_policy,
                campaign_limits=spec.limits.model_dump(mode="json"),
                task_caps={
                    item.entry_id: item.effective_limits.model_dump(mode="json")
                    for item in campaign.tasks
                },
                scheduler_reserve=scheduler_reserve,
            )
            if spec.budget_policy is not None
            else None
        )
        current_limits = {
            item.entry_id: (
                budget_pool.apply_to_limits(item.entry_id, item.effective_limits)
                if budget_pool is not None
                else item.effective_limits
            )
            for item in campaign.tasks
        }
        deadline = (
            time.monotonic() + spec.wall_time_seconds
            if spec.wall_time_seconds is not None
            else None
        )
        provider_circuit = ProviderCircuitBreaker(spec.provider_recovery)
        provider_circuit_log = (
            self.sessions.root / f"{spec.campaign_id}.provider-circuit.jsonl"
        )
        provider_circuit_sequence = self._existing_log_lines(provider_circuit_log)
        provider_pauses = 0

        def record_provider_event(event: ProviderCircuitEvent) -> None:
            nonlocal provider_circuit_sequence
            provider_circuit_sequence += 1
            self._append_decision(
                provider_circuit_log,
                {
                    "schema_version": "netsec.runtime_v3_provider_circuit/1",
                    "sequence": provider_circuit_sequence,
                    "campaign_id": spec.campaign_id,
                    **event.as_payload(),
                },
            )

        verified_progress_mode = bool(
            spec.budget_policy is not None
            and spec.budget_policy.mode == "verified_progress"
        )
        progress_state_path = (
            self.sessions.root / f"{spec.campaign_id}.progress-state.json"
            if verified_progress_mode
            else None
        )
        progress_state_store = (
            CampaignProgressStateStore(
                progress_state_path,
                campaign_id=spec.campaign_id,
            )
            if progress_state_path is not None
            else None
        )
        saved_progress_entries: dict[str, PersistedProgressEntry] = {}
        progress_state_invalid = False
        if progress_state_store is not None and progress_state_path.is_file():
            loaded_progress = progress_state_store.load()
            if loaded_progress is None:
                progress_state_invalid = True
            else:
                campaign_entry_ids = {item.entry_id for item in campaign.tasks}
                saved_progress_entries = {
                    entry_id: entry
                    for entry_id, entry in loaded_progress.items()
                    if entry_id in campaign_entry_ids
                }

        def session_id_for(item: LoadedCompetitionCampaignTask) -> str:
            return f"{spec.campaign_id}-{item.entry_id}"

        base_slice_seconds = _effective_time_slice(spec, len(campaign.tasks))
        minimum_slice_seconds = (
            spec.scheduler.min_time_slice_seconds
            if spec.scheduler is not None
            else 0.05
        )
        decision_sequence = prior_scheduler_waves

        def error_result(
            item: LoadedCompetitionCampaignTask,
            exc: Exception,
            attempt_count: int,
        ) -> CompetitionCampaignTaskResult:
            return CompetitionCampaignTaskResult(
                entry_id=item.entry_id,
                challenge_id=item.task.spec.challenge_id,
                session_id=session_id_for(item),
                status="error",
                exit_code=20,
                error=f"{type(exc).__name__}: {exc}"[:4000],
                attempt_count=attempt_count,
                effective_limits=current_limits[item.entry_id].model_dump(
                    mode="json"
                ),
            )

        def run_slice(
            item: LoadedCompetitionCampaignTask,
            attempt_count: int,
            slice_seconds: float,
            execution_limits: CompetitionLimits | None,
        ) -> tuple[CompetitionCampaignTaskResult, bool, float]:
            session_id = session_id_for(item)
            session_exists = (
                self.sessions.root / session_id / "session.json"
            ).is_file()
            stop_timer = threading.Event()
            slice_triggered = threading.Event()
            started = time.monotonic()

            def pause_when_due() -> None:
                wait_seconds = slice_seconds
                if deadline is not None:
                    wait_seconds = min(wait_seconds, max(0.0, deadline - time.monotonic()))
                if wait_seconds <= 0 or stop_timer.wait(wait_seconds):
                    return
                slice_triggered.set()
                try:
                    self.sessions.request_pause(
                        session_id,
                        compensate_wall_time=True,
                    )
                except Exception:  # noqa: BLE001 - completion may race the timer
                    pass

            timer = threading.Thread(
                target=pause_when_due,
                name=f"netsec-slice-{item.entry_id}",
                daemon=True,
            )
            timer.start()
            try:
                result = CompetitionHarness(self.sessions).run(
                    item.task_path,
                    session_id=session_id,
                    resume=bool(
                        session_exists and (resume or attempt_count > 1)
                    ),
                    limit_overrides=execution_limits,
                )
            except Exception as exc:  # noqa: BLE001 - isolate one task failure
                return (
                    error_result(item, exc, attempt_count),
                    False,
                    time.monotonic() - started,
                )
            finally:
                stop_timer.set()
                timer.join(timeout=1.0)
            return (
                _task_result(
                    item,
                    session_id,
                    current_limits[item.entry_id],
                    result,
                    attempt_count=attempt_count,
                ),
                slice_triggered.is_set(),
                time.monotonic() - started,
            )

        remaining = {item.entry_id: item for item in campaign.tasks}
        manifest_index = {
            item.entry_id: index for index, item in enumerate(campaign.tasks)
        }
        attempts = {item.entry_id: 0 for item in campaign.tasks}
        next_ready: dict[str, float] = {}
        active_seconds = {item.entry_id: 0.0 for item in campaign.tasks}
        progress_scores: dict[str, float] = {}
        progress_metrics: dict[str, dict[str, Any]] = {}
        progress_event_baselines = {item.entry_id: 0 for item in campaign.tasks}
        progress_signal_available = {
            item.entry_id: not progress_state_invalid for item in campaign.tasks
        }
        verified_priorities = {item.entry_id: 0.0 for item in campaign.tasks}
        persisted_progress_entries = dict(saved_progress_entries)
        latest_results: dict[str, CompetitionCampaignTaskResult] = {}
        final_results: dict[str, CompetitionCampaignTaskResult] = {}
        continuation_waiting: set[str] = set()
        continuation_baselines = {
            item.entry_id: 0.0 for item in campaign.tasks
        }
        exhausted_fields_by_entry: dict[str, tuple[str, ...]] = {}
        recovered_budget_partials_to_release: list[
            LoadedCompetitionCampaignTask
        ] = []
        continuations_granted = 0
        requeued_count = 0
        scheduler_waves = prior_scheduler_waves
        scheduler_model_decisions = prior_scheduler_model_decisions
        scheduler_fallback_decisions = prior_scheduler_fallback_decisions
        deadline_stopped = False

        def sync_progress_state(entry_id: str) -> None:
            if (
                not verified_progress_mode
                or progress_state_store is None
                or budget_pool is None
                or (
                    entry_id not in persisted_progress_entries
                    and entry_id not in progress_scores
                )
            ):
                return
            persisted_progress_entries[entry_id] = PersistedProgressEntry(
                last_event_sequence=int(
                    progress_event_baselines.get(entry_id, 0)
                ),
                cumulative_verified_gain=float(
                    progress_scores.get(entry_id, 0.0)
                ),
                continuation_baseline=float(
                    continuation_baselines.get(entry_id, 0.0)
                ),
                observed_slices=int(
                    budget_pool.slice_observations.get(entry_id, 0)
                ),
                productive_slices=int(
                    budget_pool.productive_slices.get(entry_id, 0)
                ),
                usage_baseline={
                    key: value
                    for key, value in budget_pool.usage_baselines.get(
                        entry_id, {}
                    ).items()
                },
                snapshot=dict(progress_metrics.get(entry_id, {})),
            )
            try:
                progress_state_store.save(persisted_progress_entries)
            except OSError:
                # Scheduling can continue on the in-memory state; the next
                # successful write restores durability, while resume will
                # fail closed if no valid state exists.
                pass

        def finalize_result(
            item: LoadedCompetitionCampaignTask,
            outcome: CompetitionCampaignTaskResult,
        ) -> None:
            final_results[item.entry_id] = outcome
            remaining.pop(item.entry_id, None)
            progress_scores.pop(item.entry_id, None)
            progress_metrics.pop(item.entry_id, None)
            next_ready.pop(item.entry_id, None)
            continuation_waiting.discard(item.entry_id)
            if (
                outcome.status == "partial"
                and outcome.terminal_reason == "budget_exhausted"
            ):
                try:
                    CompetitionHarness(self.sessions).release_budget_resumable(
                        session_id_for(item)
                    )
                except Exception:  # noqa: BLE001 - retain truthful result on cleanup error
                    pass
            if self.task_finalized is not None:
                try:
                    self.task_finalized(item, outcome)
                except Exception:  # noqa: BLE001 - observer cannot change result truth
                    pass

        # Recover durable progress before the first resumed scheduling wave so
        # a model director does not treat previously worked tasks as fresh.
        for item in campaign.tasks:
            session_id = session_id_for(item)
            manifest_path = self.sessions.root / session_id / "session.json"
            if not manifest_path.is_file():
                continue
            try:
                record = self.sessions.get(session_id)
            except Exception:  # noqa: BLE001 - corrupt manifests fail in the runner
                continue
            prior_payload = (
                dict(record.result) if isinstance(record.result, dict) else {}
            )
            if verified_progress_mode and budget_pool is not None:
                saved = saved_progress_entries.get(item.entry_id)
                if progress_state_invalid:
                    progress_signal_available[item.entry_id] = False
                elif saved is not None:
                    progress_event_baselines[item.entry_id] = saved.last_event_sequence
                    progress_scores[item.entry_id] = saved.cumulative_verified_gain
                    continuation_baselines[item.entry_id] = saved.continuation_baseline
                    progress_metrics[item.entry_id] = dict(saved.snapshot)
                    progress_signal_available[item.entry_id] = bool(
                        saved.snapshot.get("available", True)
                    )
                    budget_pool.restore_progress_state(
                        item.entry_id,
                        observed=saved.observed_slices,
                        productive=saved.productive_slices,
                        usage_baseline=saved.usage_baseline,
                    )
            status_value = str(getattr(record.status, "value", record.status))
            if not prior_payload:
                continue
            run_id = str(prior_payload.get("run_id") or "")
            runtime_database_path = Path(
                str(
                    prior_payload.get("database_path")
                    or (
                        Path(record.isolation_root)
                        / "state"
                        / "runtime-v3.sqlite3"
                    )
                )
            )
            budget_state = (
                persisted_budget_state(
                    runtime_database_path,
                    run_id,
                )
                if run_id
                else None
            )
            if budget_pool is not None and isinstance(budget_state, Mapping):
                snapshot = budget_state.get("snapshot")
                run_snapshot = (
                    snapshot.get("run")
                    if isinstance(snapshot, Mapping)
                    else None
                )
                limits_snapshot = (
                    run_snapshot.get("limits")
                    if isinstance(run_snapshot, Mapping)
                    else None
                )
                if isinstance(limits_snapshot, Mapping):
                    for field in AGGREGATE_LIMIT_FIELDS:
                        raw_limit = limits_snapshot.get(field)
                        if raw_limit is None:
                            continue
                        try:
                            parsed_limit = float(raw_limit)
                        except (TypeError, ValueError, OverflowError):
                            continue
                        if parsed_limit > float(
                            budget_pool.allocations[item.entry_id].get(field) or 0
                        ):
                            budget_pool.allocations[item.entry_id][field] = (
                                round(parsed_limit, 6)
                                if field == "max_cost_usd"
                                else int(parsed_limit)
                            )
                budget_pool.record_usage(
                    item.entry_id,
                    snapshot if isinstance(snapshot, Mapping) else None,
                )
                extension_count = int(budget_state.get("extension_count") or 0)
                budget_pool.continuation_counts[item.entry_id] = max(
                    budget_pool.continuation_counts[item.entry_id],
                    extension_count,
                )
                continuations_granted = max(
                    continuations_granted,
                    sum(budget_pool.continuation_counts.values()),
                )
                current_limits[item.entry_id] = budget_pool.apply_to_limits(
                    item.entry_id,
                    item.effective_limits,
                )
                raw_exhausted = budget_state.get("exhausted_fields")
                if isinstance(raw_exhausted, (list, tuple)):
                    exhausted_fields_by_entry[item.entry_id] = tuple(
                        str(field) for field in raw_exhausted
                    )
            if (
                verified_progress_mode
                and budget_pool is not None
                and spec.budget_policy is not None
                and progress_signal_available.get(item.entry_id, False)
            ):
                entry_id = item.entry_id
                progress_gain = max(
                    0.0,
                    progress_scores.get(entry_id, 0.0)
                    - continuation_baselines.get(entry_id, 0.0),
                )
                verified_priorities[entry_id] = continuation_priority(
                    verified_gain=progress_gain,
                    min_verified_gain=float(spec.budget_policy.min_progress_gain),
                    productive_posterior=budget_pool.posterior_productive(entry_id),
                    productive_uncertainty=budget_pool.posterior_uncertainty(entry_id),
                    exploration_coefficient=float(
                        spec.budget_policy.exploration_coefficient
                    ),
                    official_progress=float(
                        progress_metrics.get(entry_id, {}).get("official_progress")
                        or 0.0
                    ),
                    normalized_cost=budget_pool.normalized_usage_cost(entry_id),
                )
            terminal_budget_partial = bool(
                budget_pool is not None
                and status_value == "partial"
                and str(prior_payload.get("run_reason") or "")
                == "budget_exhausted"
            )
            raw_provider_failure = prior_payload.get("provider_failure")
            prior_provider_failure = (
                dict(raw_provider_failure)
                if isinstance(raw_provider_failure, Mapping)
                else {}
            )
            provider_failed = (
                str(prior_payload.get("run_reason") or "") == "provider_failed"
                and bool(prior_provider_failure)
            )
            resumable_provider_failure = bool(
                provider_failed
                and prior_provider_failure.get("retryable") is True
            )
            if (
                status_value not in {"queued", "running", "paused"}
                and not terminal_budget_partial
                and not resumable_provider_failure
            ):
                continue
            prior = CompetitionCampaignTaskResult(
                entry_id=item.entry_id,
                challenge_id=item.task.spec.challenge_id,
                session_id=session_id,
                status=status_value,
                exit_code=int(prior_payload.get("exit_code") or (10 if terminal_budget_partial else 20)),
                terminal_reason=str(prior_payload.get("run_reason") or ""),
                preset_id=str(prior_payload.get("preset_id") or ""),
                role=str(prior_payload.get("role") or ""),
                official_status=str(prior_payload.get("official_status") or ""),
                official_score=_finite_float(prior_payload.get("official_score")),
                attempt_count=max(1, int(
                    (budget_state or {}).get("extension_count") or 0
                ) + 1),
                effective_limits=current_limits[item.entry_id].model_dump(
                    mode="json"
                ),
                result=prior_payload,
            )
            latest_results[item.entry_id] = prior
            if provider_failed:
                circuit_key = ProviderCircuitBreaker.binding(
                    str(prior_provider_failure.get("provider_identity") or ""),
                    str(prior_provider_failure.get("model_identity") or ""),
                )
                if circuit_key == "unknown":
                    circuit_key = _provider_circuit_key(item)
                if resumable_provider_failure:
                    raw_retry_after = _finite_float(
                        prior_provider_failure.get("retry_after_seconds")
                    )
                    retry_after = (
                        min(
                            max(0.0, float(raw_retry_after)),
                            float(spec.provider_recovery.max_retry_after_seconds),
                        )
                        if raw_retry_after is not None
                        else 0.0
                    )
                    opened, delay, event = provider_circuit.record_failure(
                        item.entry_id,
                        circuit_key,
                        retryable=True,
                        retry_after_seconds=retry_after,
                    )
                    record_provider_event(event)
                    if provider_circuit.is_fatal(circuit_key):
                        finalize_result(
                            item,
                            prior.model_copy(
                                update={
                                    "status": "failed",
                                    "exit_code": 20,
                                    "terminal_reason": "provider_failed",
                                    "error": (
                                        "provider outage exceeded the configured "
                                        f"maximum for {circuit_key}"
                                    )[:4000],
                                }
                            ),
                        )
                        continue
                    attempts[item.entry_id] = prior.attempt_count
                    resume_at = time.monotonic() + max(delay, retry_after)
                    next_ready[item.entry_id] = resume_at
                    provider_pauses += 1
                    if opened:
                        retry_at = provider_circuit.retry_at(circuit_key)
                        for other in remaining.values():
                            if _provider_circuit_key(other) == circuit_key:
                                next_ready[other.entry_id] = max(
                                    next_ready.get(other.entry_id, 0.0),
                                    retry_at,
                                )
                    continue
                opened, delay, event = provider_circuit.record_failure(
                    item.entry_id,
                    circuit_key,
                    retryable=False,
                )
                record_provider_event(event)
                finalize_result(item, prior)
                continue
            if not exhausted_fields_by_entry.get(item.entry_id):
                raw_prior_exhausted = prior_payload.get("budget_exhausted_fields")
                if isinstance(raw_prior_exhausted, (list, tuple)):
                    exhausted_fields_by_entry[item.entry_id] = tuple(
                        str(field) for field in raw_prior_exhausted
                    )
            if verified_progress_mode and budget_pool is not None:
                entry_id = item.entry_id
                saved = saved_progress_entries.get(entry_id)
                if progress_state_invalid:
                    progress_signal_available[entry_id] = False
                    progress_metrics[entry_id] = {
                        "available": False,
                        "reason": "progress_state_invalid",
                    }
                elif saved is not None:
                    progress_event_baselines[entry_id] = saved.last_event_sequence
                    progress_scores[entry_id] = saved.cumulative_verified_gain
                    continuation_baselines[entry_id] = saved.continuation_baseline
                    progress_metrics[entry_id] = dict(saved.snapshot)
                    progress_signal_available[entry_id] = bool(
                        saved.snapshot.get("available", True)
                    )
                    budget_pool.restore_progress_state(
                        entry_id,
                        observed=saved.observed_slices,
                        productive=saved.productive_slices,
                        usage_baseline=saved.usage_baseline,
                    )
                else:
                    snapshot = estimate_verified_progress(
                        Path(
                            str(
                                prior_payload.get("database_path")
                                or (
                                    Path(record.isolation_root)
                                    / "state"
                                    / "runtime-v3.sqlite3"
                                )
                            )
                        ),
                        run_id,
                        after_sequence=0,
                    )
                    progress_metrics[entry_id] = snapshot.as_metrics()
                    progress_signal_available[entry_id] = snapshot.available
                    if snapshot.available:
                        progress_event_baselines[entry_id] = snapshot.last_sequence
                        progress_scores[entry_id] = snapshot.verified_gain
            else:
                progress_metrics[item.entry_id] = _progress_metrics(prior)
                progress_scores[item.entry_id] = _progress_score(prior)
            if terminal_budget_partial:
                attempts[item.entry_id] = prior.attempt_count
                resumed_gain = max(
                    0.0,
                    progress_scores.get(item.entry_id, 0.0)
                    - continuation_baselines.get(item.entry_id, 0.0),
                )
                progress_ok = (
                    progress_signal_available.get(item.entry_id, False)
                    and resumed_gain >= spec.budget_policy.min_progress_gain
                    if verified_progress_mode
                    else progress_scores.get(item.entry_id, 0.0)
                    >= spec.budget_policy.min_progress_gain
                )
                if (
                    budget_pool is not None
                    and spec.budget_policy is not None
                    and not budget_pool.continuation_limit_reached(item.entry_id)
                    and progress_ok
                ):
                    continuation_waiting.add(item.entry_id)
                    next_ready[item.entry_id] = 0.0
                else:
                    final_results[item.entry_id] = prior
                    remaining.pop(item.entry_id, None)
                    recovered_budget_partials_to_release.append(item)
            if verified_progress_mode and item.entry_id in latest_results:
                latest_results[item.entry_id] = latest_results[item.entry_id].model_copy(
                    update={
                        "verified_progress": progress_scores.get(item.entry_id, 0.0),
                        "progress_signal_available": progress_signal_available.get(
                            item.entry_id, False
                        ),
                    }
                )

        def continuation_is_eligible(entry_id: str) -> bool:
            if budget_pool is None or spec.budget_policy is None:
                return False
            if budget_pool.continuation_limit_reached(entry_id):
                return False
            if verified_progress_mode and not progress_signal_available.get(entry_id, False):
                return False
            gain = progress_scores.get(entry_id, 0.0) - continuation_baselines.get(
                entry_id, 0.0
            )
            return gain + 1e-9 >= spec.budget_policy.min_progress_gain

        for item in recovered_budget_partials_to_release:
            prior = final_results.get(item.entry_id)
            if prior is not None:
                finalize_result(item, prior)

        def waiting_order() -> list[LoadedCompetitionCampaignTask]:
            return sorted(
                remaining.values(),
                key=lambda item: (
                    -progress_scores.get(item.entry_id, 0.0),
                    manifest_index[item.entry_id],
                ),
            )

        with ThreadPoolExecutor(
            max_workers=spec.max_parallel,
            thread_name_prefix="competition-campaign",
        ) as executor:
            while remaining:
                now = time.monotonic()
                initial_round_complete = all(
                    attempts[entry_id] > 0
                    for entry_id in remaining
                    if entry_id not in final_results
                )
                if deadline is not None and now >= deadline:
                    deadline_stopped = True
                    break
                ready = [
                    item
                    for item in waiting_order()
                    if next_ready.get(item.entry_id, 0.0) <= now
                ]
                if not ready:
                    ready_times = [
                        next_ready[entry_id]
                        for entry_id in remaining
                        if entry_id in next_ready
                    ]
                    wait_until = min(ready_times) if ready_times else now + 0.25
                    wait_seconds = max(0.01, wait_until - now)
                    if deadline is not None:
                        wait_seconds = min(wait_seconds, max(0.0, deadline - now))
                        if wait_seconds <= 0:
                            deadline_stopped = True
                            break
                    time.sleep(min(wait_seconds, 0.25))
                    continue

                summaries: list[CampaignTaskSummary] = []
                for item in ready:
                    previous = latest_results.get(item.entry_id)
                    metrics = progress_metrics.get(item.entry_id, {})
                    baseline = continuation_baselines.get(item.entry_id, 0.0)
                    progress_gain = max(
                        0.0,
                        progress_scores.get(item.entry_id, 0.0) - baseline,
                    )
                    if verified_progress_mode and budget_pool is not None:
                        productive_posterior = budget_pool.posterior_productive(
                            item.entry_id
                        )
                        productive_uncertainty = (
                            budget_pool.posterior_uncertainty(item.entry_id)
                        )
                        normalized_cost = budget_pool.normalized_usage_cost(
                            item.entry_id
                        )
                        priority_index = continuation_priority(
                            verified_gain=progress_gain,
                            min_verified_gain=float(
                                spec.budget_policy.min_progress_gain
                            ),
                            productive_posterior=productive_posterior,
                            productive_uncertainty=productive_uncertainty,
                            exploration_coefficient=(
                                spec.budget_policy.exploration_coefficient
                            ),
                            official_progress=float(
                                metrics.get("official_progress") or 0.0
                            ),
                            normalized_cost=normalized_cost,
                        ) if progress_signal_available.get(item.entry_id, False) else 0.0
                        verified_priorities[item.entry_id] = priority_index
                    else:
                        productive_posterior = 0.5
                        productive_uncertainty = 0.0
                        normalized_cost = 0.0
                        priority_index = 0.0
                    summaries.append(
                        CampaignTaskSummary(
                            entry_id=item.entry_id,
                            attempts=attempts[item.entry_id],
                            active_seconds=round(
                                active_seconds.get(item.entry_id, 0.0),
                                3,
                            ),
                            progress_score=progress_scores.get(item.entry_id, 0.0),
                            last_status=previous.status if previous else "pending",
                            last_terminal_reason=(
                                previous.terminal_reason if previous else ""
                            ),
                            official_status=(
                                previous.official_status if previous else ""
                            ),
                            effective_limits={
                                key: value
                                for key, value in current_limits[
                                    item.entry_id
                                ].model_dump(
                                    mode="json"
                                ).items()
                                if value is not None
                            },
                            evidence_bound=int(metrics.get("evidence_bound") or 0),
                            artifacts_created=int(
                                metrics.get("artifacts_created") or 0
                            ),
                            claims_submitted=int(
                                metrics.get("claims_submitted") or 0
                            ),
                            verdicts_recorded=int(
                                metrics.get("verdicts_recorded") or 0
                            ),
                            evaluator_feedback=int(
                                metrics.get("evaluator_feedback") or 0
                            ),
                            rejected_actions=int(metrics.get("rejected_actions") or 0),
                            failed_tools=int(metrics.get("failed_tools") or 0),
                            continuation_eligible=(
                                item.entry_id in continuation_waiting
                                and continuation_is_eligible(item.entry_id)
                                and initial_round_complete
                            ),
                            continuation_count=(
                                budget_pool.continuation_counts[item.entry_id]
                                if budget_pool is not None
                                else 0
                            ),
                            progress_since_last_grant=round(progress_gain, 6),
                            verified_progress_gain=round(progress_gain, 6),
                            productive_posterior=round(productive_posterior, 6),
                            productive_uncertainty=round(productive_uncertainty, 6),
                            official_progress=float(
                                metrics.get("official_progress") or 0.0
                            ),
                            normalized_cost_since_grant=round(normalized_cost, 6),
                            priority_index=round(priority_index, 6),
                            progress_signal_available=progress_signal_available.get(
                                item.entry_id,
                                not progress_state_invalid,
                            ),
                        )
                    )
                remaining_wall_seconds = (
                    max(0.0, deadline - time.monotonic())
                    if deadline is not None
                    else None
                )
                try:
                    decision = scheduler.decide(
                        summaries,
                        default_slice_seconds=base_slice_seconds,
                        min_slice_seconds=minimum_slice_seconds,
                        remaining_wall_seconds=remaining_wall_seconds,
                    )
                except Exception as exc:  # noqa: BLE001 - deterministic fallback
                    decision = CampaignSchedulerDecision(
                        order=tuple(item.entry_id for item in ready),
                        slice_seconds=base_slice_seconds,
                        reason="deterministic durable-progress order",
                        source="fallback",
                        warning=f"scheduler call failed: {type(exc).__name__}",
                    )
                scheduler_continuation_weights = (
                    dict(decision.continuation_weights)
                    if spec.budget_policy is not None
                    and spec.budget_policy.adaptive_continuation
                    else {}
                )

                ready_by_id = {item.entry_id: item for item in ready}
                ordered_ready: list[LoadedCompetitionCampaignTask] = []
                for entry_id in decision.order:
                    item = ready_by_id.get(entry_id)
                    if item is not None and item not in ordered_ready:
                        ordered_ready.append(item)
                for item in ready:
                    if item not in ordered_ready:
                        ordered_ready.append(item)
                if (
                    verified_progress_mode
                    and initial_round_complete
                    and budget_pool is not None
                ):
                    continuation_slots = [
                        item
                        for item in ordered_ready
                        if item.entry_id in continuation_waiting
                    ]
                    if len(continuation_slots) > 1:
                        continuation_slots.sort(
                            key=lambda item: (
                                -verified_priorities.get(item.entry_id, 0.0),
                                budget_pool.continuation_counts[item.entry_id],
                                manifest_index[item.entry_id],
                            )
                        )
                        continuation_iter = iter(continuation_slots)
                        ordered_ready = [
                            next(continuation_iter)
                            if item.entry_id in continuation_waiting
                            else item
                            for item in ordered_ready
                        ]

                launchable: list[LoadedCompetitionCampaignTask] = []
                extension_this_round: set[str] = set()
                for item in ordered_ready:
                    entry_id = item.entry_id
                    if entry_id not in continuation_waiting:
                        launchable.append(item)
                        continue
                    if not initial_round_complete or budget_pool is None:
                        continue
                    if not continuation_is_eligible(entry_id):
                        prior = latest_results.get(entry_id)
                        if prior is not None:
                            finalize_result(item, prior)
                        continue
                    exhausted_fields = exhausted_fields_by_entry.get(
                        entry_id,
                        (),
                    )
                    if not budget_pool.structure_allows_extension(
                        entry_id,
                        exhausted_fields=exhausted_fields,
                    ):
                        prior = latest_results.get(entry_id)
                        if prior is not None:
                            finalize_result(item, prior)
                        continue
                    progress_gain = max(
                        0.0,
                        progress_scores.get(entry_id, 0.0)
                        - continuation_baselines.get(entry_id, 0.0),
                    )
                    extension = budget_pool.extension_for(
                        entry_id,
                        active_entry_ids=set(remaining),
                        progress_gain=progress_gain,
                        exhausted_fields=exhausted_fields,
                        priority_index=verified_priorities.get(entry_id, 0.0),
                        productive_posterior=(
                            budget_pool.posterior_productive(entry_id)
                            if verified_progress_mode
                            else None
                        ),
                        normalized_cost=(
                            budget_pool.normalized_usage_cost(entry_id)
                            if verified_progress_mode
                            else None
                        ),
                        extension_weight=scheduler_continuation_weights.get(
                            entry_id,
                            1.0,
                        ),
                    )
                    if extension is None:
                        # The task remains queued for a later wave while other
                        # unfinished tasks may release unused allocation.
                        continue
                    grant_record = budget_pool.apply_extension(
                        extension,
                        active_entry_ids=set(remaining),
                    )
                    continuations_granted += 1
                    continuation_baselines[entry_id] = progress_scores.get(
                        entry_id,
                        0.0,
                    )
                    sync_progress_state(entry_id)
                    current_limits[entry_id] = budget_pool.apply_to_limits(
                        entry_id,
                        item.effective_limits,
                    )
                    continuation_waiting.discard(entry_id)
                    extension_this_round.add(entry_id)
                    if entry_id in latest_results:
                        latest_results[entry_id] = latest_results[entry_id].model_copy(
                            update={
                                "continuation_count": grant_record["sequence"],
                                "effective_limits": current_limits[
                                    entry_id
                                ].model_dump(mode="json"),
                            }
                        )
                    launchable.append(item)

                if not launchable:
                    if any(
                        entry_id not in continuation_waiting
                        for entry_id in remaining
                    ):
                        time.sleep(max(0.01, min(spec.pending_retry_seconds, 0.25)))
                        continue
                    for entry_id in list(continuation_waiting):
                        item = remaining.get(entry_id)
                        prior = latest_results.get(entry_id)
                        if item is not None and prior is not None:
                            finalize_result(item, prior)
                    continue
                ready = launchable

                slice_upper = max(0.05, float(base_slice_seconds))
                slice_lower = min(
                    max(0.05, float(minimum_slice_seconds)),
                    slice_upper,
                )
                wave_slice_seconds = round(
                    min(max(float(decision.slice_seconds), slice_lower), slice_upper),
                    6,
                )
                scheduler_waves += 1
                if decision.source == "model":
                    scheduler_model_decisions += 1
                elif decision.source == "fallback":
                    scheduler_fallback_decisions += 1
                decision_sequence += 1
                self._append_decision(
                    decision_log_path,
                    {
                        "schema_version": SCHEDULER_DECISION_SCHEMA_VERSION,
                        "sequence": decision_sequence,
                        "campaign_id": spec.campaign_id,
                        "scheduling_policy": scheduler_policy,
                        "eligible_task_ids": [item.entry_id for item in summaries],
                        "requested_order": list(decision.order),
                        "final_order": [item.entry_id for item in ordered_ready],
                        "slice_seconds": wave_slice_seconds,
                        "source": decision.source,
                        "reason": decision.reason,
                        "warning": decision.warning,
                        "rejected_order_entries": list(
                            decision.rejected_order_entries
                        ),
                        "continuation_weights": dict(
                            scheduler_continuation_weights
                        ),
                        "task_progress": [
                            {
                                "entry_id": summary.entry_id,
                                "verified_progress_gain": summary.verified_progress_gain,
                                "productive_posterior": summary.productive_posterior,
                                "productive_uncertainty": summary.productive_uncertainty,
                                "official_progress": summary.official_progress,
                                "normalized_cost_since_grant": (
                                    summary.normalized_cost_since_grant
                                ),
                                "priority_index": summary.priority_index,
                                "continuation_eligible": summary.continuation_eligible,
                                "progress_signal_available": (
                                    summary.progress_signal_available
                                ),
                            }
                            for summary in summaries
                        ],
                        "usage": dict(scheduler.usage()),
                    },
                )

                pending_slices: dict[Any, LoadedCompetitionCampaignTask] = {}
                next_ready_index = 0
                while next_ready_index < len(ready) or pending_slices:
                    while (
                        len(pending_slices) < spec.max_parallel
                        and next_ready_index < len(ready)
                        and (
                            deadline is None
                            or time.monotonic() < deadline
                        )
                    ):
                        item = ready[next_ready_index]
                        next_ready_index += 1
                        circuit_key = _provider_circuit_key(item)
                        if provider_circuit.is_fatal(circuit_key):
                            finalize_result(
                                item,
                                CompetitionCampaignTaskResult(
                                    entry_id=item.entry_id,
                                    challenge_id=item.task.spec.challenge_id,
                                    session_id=session_id_for(item),
                                    status="failed",
                                    exit_code=20,
                                    terminal_reason="provider_failed",
                                    error=(
                                        "provider circuit is permanently open for "
                                        f"{circuit_key}"
                                    )[:4000],
                                    attempt_count=attempts[item.entry_id],
                                    effective_limits=current_limits[
                                        item.entry_id
                                    ].model_dump(mode="json"),
                                ),
                            )
                            continue
                        allowed, _circuit_reason = provider_circuit.claim_launch(
                            item.entry_id,
                            circuit_key,
                        )
                        if not allowed:
                            if (
                                _circuit_reason == "fatal"
                                or provider_circuit.is_fatal(circuit_key)
                            ):
                                finalize_result(
                                    item,
                                    CompetitionCampaignTaskResult(
                                        entry_id=item.entry_id,
                                        challenge_id=item.task.spec.challenge_id,
                                        session_id=session_id_for(item),
                                        status="failed",
                                        exit_code=20,
                                        terminal_reason="provider_failed",
                                        error=(
                                            "provider outage exceeded the "
                                            "configured maximum for "
                                            f"{circuit_key}"
                                        )[:4000],
                                        attempt_count=attempts[item.entry_id],
                                        effective_limits=current_limits[
                                            item.entry_id
                                        ].model_dump(mode="json"),
                                    ),
                                )
                                continue
                            next_ready[item.entry_id] = max(
                                time.monotonic() + 0.05,
                                provider_circuit.retry_at(circuit_key),
                            )
                            continue
                        attempts[item.entry_id] += 1
                        session_exists = (
                            self.sessions.root
                            / session_id_for(item)
                            / "session.json"
                        ).is_file()
                        execution_limits = (
                            current_limits[item.entry_id]
                            if (
                                not session_exists
                                or item.entry_id in extension_this_round
                            )
                            else None
                        )
                        future_slice = executor.submit(
                            run_slice,
                            item,
                            attempts[item.entry_id],
                            wave_slice_seconds,
                            execution_limits,
                        )
                        pending_slices[future_slice] = item
                    if deadline is not None and time.monotonic() >= deadline:
                        deadline_stopped = True
                    if not pending_slices:
                        break
                    completed_slices, _ = wait(
                        tuple(pending_slices),
                        return_when=FIRST_COMPLETED,
                    )
                    completed_set = set(completed_slices)
                    for future in tuple(pending_slices):
                        if future not in completed_set:
                            continue
                        item = pending_slices.pop(future)
                        try:
                            outcome, slice_triggered, elapsed = future.result()
                        except Exception as exc:  # noqa: BLE001 - campaign boundary
                            outcome = error_result(
                                item,
                                exc,
                                attempts[item.entry_id],
                            )
                            slice_triggered = False
                            elapsed = 0.0
                        active_seconds[item.entry_id] = round(
                            active_seconds.get(item.entry_id, 0.0)
                            + max(0.0, elapsed),
                            6,
                        )
                        if budget_pool is not None and isinstance(outcome.result, Mapping):
                            snapshot = outcome.result.get("execution_budget")
                            budget_pool.record_usage(
                                item.entry_id,
                                snapshot if isinstance(snapshot, Mapping) else None,
                            )
                            raw_exhausted = outcome.result.get(
                                "budget_exhausted_fields"
                            )
                            if isinstance(raw_exhausted, (list, tuple)):
                                exhausted_fields_by_entry[item.entry_id] = tuple(
                                    str(field) for field in raw_exhausted
                                )
                        failure_details = _provider_failure_details(outcome)
                        circuit_key = ProviderCircuitBreaker.binding(
                            str(failure_details.get("provider_identity") or ""),
                            str(failure_details.get("model_identity") or ""),
                        )
                        if circuit_key == "unknown":
                            circuit_key = _provider_circuit_key(item)
                        if (
                            outcome.terminal_reason == "provider_failed"
                            and failure_details
                        ):
                            retryable = failure_details.get("retryable") is True
                            raw_retry_after = _finite_float(
                                failure_details.get("retry_after_seconds")
                            )
                            retry_after = (
                                min(
                                    max(0.0, float(raw_retry_after)),
                                    float(
                                        spec.provider_recovery.max_retry_after_seconds
                                    ),
                                )
                                if raw_retry_after is not None
                                else 0.0
                            )
                            opened, provider_delay, event = (
                                provider_circuit.record_failure(
                                    item.entry_id,
                                    circuit_key,
                                    retryable=retryable,
                                    retry_after_seconds=retry_after,
                                )
                            )
                            record_provider_event(event)
                            if provider_circuit.is_fatal(circuit_key):
                                failed_outcome = outcome.model_copy(
                                    update={
                                        "status": "failed",
                                        "exit_code": 20,
                                        "terminal_reason": "provider_failed",
                                        "error": (
                                            "provider outage exceeded the "
                                            "configured maximum for "
                                            f"{circuit_key}"
                                        )[:4000],
                                    }
                                )
                                latest_results[item.entry_id] = failed_outcome
                                finalize_result(item, failed_outcome)
                                continue
                            latest_results[item.entry_id] = outcome
                            if not retryable:
                                finalize_result(item, outcome)
                                continue
                            provider_pauses += 1
                            requeued_count += 1
                            resume_at = time.monotonic() + max(
                                provider_delay,
                                retry_after,
                            )
                            next_ready[item.entry_id] = resume_at
                            if opened:
                                retry_at = provider_circuit.retry_at(circuit_key)
                                for other in remaining.values():
                                    if _provider_circuit_key(other) == circuit_key:
                                        next_ready[other.entry_id] = max(
                                            next_ready.get(other.entry_id, 0.0),
                                            retry_at,
                                        )
                            continue
                        if outcome.status == "error":
                            released = provider_circuit.release_attempt(
                                item.entry_id,
                                circuit_key,
                            )
                            if released is not None:
                                record_provider_event(released)
                        else:
                            closed_event = provider_circuit.record_success(
                                item.entry_id,
                                circuit_key,
                            )
                            if closed_event is not None:
                                record_provider_event(closed_event)
                        if verified_progress_mode and budget_pool is not None:
                            entry_id = item.entry_id
                            result_payload = (
                                outcome.result
                                if isinstance(outcome.result, Mapping)
                                else {}
                            )
                            database_path = str(
                                result_payload.get("database_path") or ""
                            )
                            run_id = str(result_payload.get("run_id") or "")
                            progress_snapshot = (
                                estimate_verified_progress(
                                    database_path,
                                    run_id,
                                    after_sequence=progress_event_baselines.get(
                                        entry_id, 0
                                    ),
                                )
                                if database_path and run_id
                                else unavailable_progress(
                                    after_sequence=progress_event_baselines.get(
                                        entry_id, 0
                                    ),
                                    reason="outcome_event_store_missing",
                                )
                            )
                            if progress_state_invalid:
                                progress_signal_available[entry_id] = False
                                progress_metrics[entry_id] = {
                                    **progress_metrics.get(entry_id, {}),
                                    "available": False,
                                    "reason": "progress_state_invalid",
                                    "last_verified_gain": 0.0,
                                }
                            elif progress_snapshot.available:
                                cumulative = (
                                    progress_scores.get(entry_id, 0.0)
                                    + progress_snapshot.verified_gain
                                )
                                progress_scores[entry_id] = round(cumulative, 6)
                                progress_event_baselines[entry_id] = (
                                    progress_snapshot.last_sequence
                                )
                                progress_metrics[entry_id] = (
                                    merge_verified_progress_metrics(
                                        progress_metrics.get(entry_id, {}),
                                        progress_snapshot,
                                        cumulative_gain=cumulative,
                                    )
                                )
                                progress_signal_available[entry_id] = True
                            else:
                                progress_signal_available[entry_id] = False
                                progress_metrics[entry_id] = {
                                    **progress_metrics.get(entry_id, {}),
                                    "available": False,
                                    "reason": progress_snapshot.reason,
                                    "last_verified_gain": 0.0,
                                }
                            budget_pool.record_slice_outcome(
                                entry_id,
                                productive=bool(
                                    not progress_state_invalid
                                    and progress_snapshot.available
                                    and progress_snapshot.verified_gain
                                    + 1e-9
                                    >= spec.budget_policy.min_progress_gain
                                ),
                            )
                            progress_gain = max(
                                0.0,
                                progress_scores.get(entry_id, 0.0)
                                - continuation_baselines.get(entry_id, 0.0),
                            )
                            verified_priorities[entry_id] = (
                                continuation_priority(
                                    verified_gain=progress_gain,
                                    min_verified_gain=float(
                                        spec.budget_policy.min_progress_gain
                                    ),
                                    productive_posterior=(
                                        budget_pool.posterior_productive(entry_id)
                                    ),
                                    productive_uncertainty=(
                                        budget_pool.posterior_uncertainty(entry_id)
                                    ),
                                    exploration_coefficient=(
                                        spec.budget_policy.exploration_coefficient
                                    ),
                                    official_progress=float(
                                        progress_metrics.get(entry_id, {}).get(
                                            "official_progress"
                                        )
                                        or 0.0
                                    ),
                                    normalized_cost=(
                                        budget_pool.normalized_usage_cost(entry_id)
                                    ),
                                )
                                if progress_signal_available.get(entry_id, False)
                                else 0.0
                            )
                            latest_results[entry_id] = outcome.model_copy(
                                update={
                                    "verified_progress": progress_scores.get(
                                        entry_id, 0.0
                                    ),
                                    "progress_signal_available": (
                                        progress_signal_available.get(entry_id, False)
                                    ),
                                }
                            )
                            sync_progress_state(entry_id)
                        else:
                            latest_results[item.entry_id] = outcome
                            progress_metrics[item.entry_id] = _progress_metrics(outcome)
                            progress_scores[item.entry_id] = _progress_score(outcome)
                        if outcome.status != "paused":
                            if (
                                budget_pool is not None
                                and outcome.status == "partial"
                                and outcome.terminal_reason == "budget_exhausted"
                                and continuation_is_eligible(item.entry_id)
                            ):
                                old = latest_results.get(item.entry_id)
                                if old is not None:
                                    latest_results[item.entry_id] = old.model_copy(
                                        update={
                                            "continuation_count": budget_pool.continuation_counts[
                                                item.entry_id
                                            ]
                                        }
                                    )
                                continuation_waiting.add(item.entry_id)
                                next_ready[item.entry_id] = time.monotonic()
                                continue
                            finalized = latest_results.get(
                                item.entry_id, outcome
                            ).model_copy(
                                update={
                                    "continuation_count": (
                                        budget_pool.continuation_counts[item.entry_id]
                                        if budget_pool is not None
                                        else 0
                                    )
                                }
                            )
                            finalize_result(item, finalized)
                            continue
                        try:
                            self.sessions.enable_pause_compensation(
                                session_id_for(item)
                            )
                        except Exception:  # noqa: BLE001 - fake/isolated managers may not persist
                            pass
                        now = time.monotonic()
                        if deadline is not None and now >= deadline:
                            deadline_stopped = True
                            continue
                        delay = (
                            0.0 if slice_triggered else spec.pending_retry_seconds
                        )
                        next_ready[item.entry_id] = now + delay
                        requeued_count += 1
                    if deadline_stopped and not pending_slices:
                        break
                if deadline_stopped:
                    break

        for item in campaign.tasks:
            if item.entry_id in final_results:
                continue
            existing = latest_results.get(item.entry_id)
            if existing is not None:
                final_results[item.entry_id] = existing
                continue
            final_results[item.entry_id] = CompetitionCampaignTaskResult(
                entry_id=item.entry_id,
                challenge_id=item.task.spec.challenge_id,
                session_id=session_id_for(item),
                status="skipped",
                exit_code=20,
                error="campaign wall deadline exceeded",
                attempt_count=attempts[item.entry_id],
                continuation_count=(
                    budget_pool.continuation_counts[item.entry_id]
                    if budget_pool is not None
                    else 0
                ),
                effective_limits=current_limits[item.entry_id].model_dump(
                    mode="json"
                ),
            )
        results = tuple(final_results[item.entry_id] for item in campaign.tasks)

        succeeded_count = sum(item.exit_code == 0 for item in results)
        accepted_count = sum(item.accepted for item in results)
        paused_count = sum(item.status == "paused" for item in results)
        failed_count = sum(item.status in {"failed", "error"} for item in results)
        error_count = sum(item.status == "error" for item in results)
        skipped_count = sum(item.status == "skipped" for item in results)
        if skipped_count or deadline_stopped:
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
            requeued_count=requeued_count,
            continuations_granted=continuations_granted,
            budget_policy=(
                spec.budget_policy.model_dump(mode="json")
                if spec.budget_policy is not None
                else {}
            ),
            budget_pool=(
                budget_pool.snapshot(set(remaining))
                if budget_pool is not None
                else {}
            ),
            continuations=tuple(
                CompetitionBudgetContinuation.model_validate(record)
                for record in (budget_pool.grant_records if budget_pool is not None else ())
            ),
            progress_state_path=(
                str(progress_state_path)
                if verified_progress_mode and progress_state_path is not None
                else ""
            ),
            progress_signal_version=(
                VERIFIED_PROGRESS_SIGNAL_VERSION
                if verified_progress_mode
                else ""
            ),
            time_slice_seconds=base_slice_seconds,
            scheduling_policy=scheduler_policy,
            scheduler_waves=scheduler_waves,
            scheduler_model_decisions=scheduler_model_decisions,
            scheduler_fallback_decisions=scheduler_fallback_decisions,
            scheduler_usage=dict(scheduler.usage()),
            scheduler_decision_log=(
                str(decision_log_path) if scheduler_waves > 0 else ""
            ),
            trace_database_path=(
                str(
                    self.sessions.root
                    / f"{spec.campaign_id}.trace.sqlite3"
                )
                if scheduler_policy == "model_directed_round_robin"
                else ""
            ),
            provider_pauses=provider_pauses,
            provider_circuits=provider_circuit.snapshot(),
            provider_circuit_log=(
                str(provider_circuit_log)
                if provider_circuit_sequence > 0
                else ""
            ),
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
    *,
    attempt_count: int = 1,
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
        preset_id=result.preset_id,
        role=result.role,
        official_score=result.official_score,
        error=result.error,
        attempt_count=attempt_count,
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
