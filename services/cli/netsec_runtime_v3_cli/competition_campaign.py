"""Bounded, durable multi-task competition campaign orchestration."""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import threading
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
    scheduler: CampaignSchedulerSpec | None = Field(
        default=None,
        description=(
            "Optional bounded model director for fair-wave task ordering. "
            "It cannot change scope, permissions, models or task budgets."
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
    error: str = ""
    attempt_count: int = 0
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
    requeued_count: int = 0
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


def _validate_scheduler_budget(
    spec: CompetitionCampaignSpec,
    tasks: tuple[LoadedCompetitionCampaignTask, ...],
) -> None:
    if spec.scheduler is None:
        return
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
    for field, reserved in reserved_by_field.items():
        total_cap = _positive(getattr(spec.limits, field))
        if total_cap is None:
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
    _validate_aggregate_budgets(spec.limits, loaded_tasks)
    _validate_scheduler_budget(spec, loaded_tasks)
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
    ) -> None:
        self.sessions = sessions
        self.scheduler = scheduler

    def _scheduler_for(self, campaign: LoadedCompetitionCampaign) -> CampaignScheduler:
        if self.scheduler is not None:
            return self.scheduler
        spec = campaign.spec
        if spec.scheduler is None:
            return ProgressRoundRobinScheduler()
        config, secrets = resolve_scheduler_provider(spec.scheduler, campaign.tasks)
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
        scheduler = self._scheduler_for(campaign)
        scheduler_policy = str(
            getattr(scheduler, "policy", "evidence_progress_round_robin")
        )
        if scheduler_policy not in {
            "evidence_progress_round_robin",
            "model_directed_round_robin",
        }:
            scheduler_policy = "evidence_progress_round_robin"
        deadline = (
            time.monotonic() + spec.wall_time_seconds
            if spec.wall_time_seconds is not None
            else None
        )

        def session_id_for(item: LoadedCompetitionCampaignTask) -> str:
            return f"{spec.campaign_id}-{item.entry_id}"

        base_slice_seconds = _effective_time_slice(spec, len(campaign.tasks))
        minimum_slice_seconds = (
            spec.scheduler.min_time_slice_seconds
            if spec.scheduler is not None
            else 0.05
        )
        decision_log_path = (
            self.sessions.root / f"{spec.campaign_id}.scheduler-decisions.jsonl"
        )
        decision_sequence = self._existing_log_lines(decision_log_path)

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
                effective_limits=item.effective_limits.model_dump(mode="json"),
            )

        def run_slice(
            item: LoadedCompetitionCampaignTask,
            attempt_count: int,
            slice_seconds: float,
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
                    limit_overrides=item.effective_limits,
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
                    item.effective_limits,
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
        progress_metrics: dict[str, dict[str, int | float]] = {}
        latest_results: dict[str, CompetitionCampaignTaskResult] = {}
        final_results: dict[str, CompetitionCampaignTaskResult] = {}
        requeued_count = 0
        scheduler_waves = 0
        scheduler_model_decisions = 0
        scheduler_fallback_decisions = 0
        deadline_stopped = False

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
            status_value = str(getattr(record.status, "value", record.status))
            if status_value not in {"queued", "running", "paused"}:
                continue
            prior_payload = dict(record.result) if isinstance(record.result, dict) else {}
            if not prior_payload:
                continue
            prior = CompetitionCampaignTaskResult(
                entry_id=item.entry_id,
                challenge_id=item.task.spec.challenge_id,
                session_id=session_id,
                status=status_value,
                exit_code=int(prior_payload.get("exit_code") or 20),
                terminal_reason=str(prior_payload.get("run_reason") or ""),
                result=prior_payload,
            )
            latest_results[item.entry_id] = prior
            progress_metrics[item.entry_id] = _progress_metrics(prior)
            progress_scores[item.entry_id] = _progress_score(prior)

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
                                for key, value in item.effective_limits.model_dump(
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

                ready_by_id = {item.entry_id: item for item in ready}
                ordered_ready: list[LoadedCompetitionCampaignTask] = []
                for entry_id in decision.order:
                    item = ready_by_id.get(entry_id)
                    if item is not None and item not in ordered_ready:
                        ordered_ready.append(item)
                for item in ready:
                    if item not in ordered_ready:
                        ordered_ready.append(item)
                ready = ordered_ready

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
                        "usage": decision.usage,
                    },
                )

                for offset in range(0, len(ready), spec.max_parallel):
                    if deadline is not None and time.monotonic() >= deadline:
                        deadline_stopped = True
                        break
                    batch = ready[offset : offset + spec.max_parallel]
                    futures = []
                    for item in batch:
                        attempts[item.entry_id] += 1
                        futures.append(
                            (
                                item,
                                executor.submit(
                                    run_slice,
                                    item,
                                    attempts[item.entry_id],
                                    wave_slice_seconds,
                                ),
                            )
                        )
                    for item, future in futures:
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
                        latest_results[item.entry_id] = outcome
                        if outcome.status != "paused":
                            final_results[item.entry_id] = outcome
                            remaining.pop(item.entry_id, None)
                            progress_scores.pop(item.entry_id, None)
                            progress_metrics.pop(item.entry_id, None)
                            next_ready.pop(item.entry_id, None)
                            continue
                        try:
                            self.sessions.enable_pause_compensation(
                                session_id_for(item)
                            )
                        except Exception:  # noqa: BLE001 - fake/isolated managers may not persist
                            pass
                        progress_metrics[item.entry_id] = _progress_metrics(outcome)
                        progress_scores[item.entry_id] = _progress_score(outcome)
                        now = time.monotonic()
                        if deadline is not None and now >= deadline:
                            deadline_stopped = True
                            continue
                        delay = (
                            0.0 if slice_triggered else spec.pending_retry_seconds
                        )
                        next_ready[item.entry_id] = now + delay
                        requeued_count += 1
                    if deadline_stopped:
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
                effective_limits=item.effective_limits.model_dump(mode="json"),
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
            time_slice_seconds=base_slice_seconds,
            scheduling_policy=scheduler_policy,
            scheduler_waves=scheduler_waves,
            scheduler_model_decisions=scheduler_model_decisions,
            scheduler_fallback_decisions=scheduler_fallback_decisions,
            scheduler_usage=dict(scheduler.usage()),
            scheduler_decision_log=(
                str(decision_log_path) if scheduler_waves > 0 else ""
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
