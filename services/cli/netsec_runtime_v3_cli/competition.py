"""Declarative competition harness over ChallengeSessionManager."""

from __future__ import annotations

import re
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent.runtime import default_runtime_v3_harness_registry
from netsec_runtime_v3_contracts import (
    MAX_TASK_OBJECTIVE_CHARS,
    ContinuityMode,
    TargetContext,
)

from .challenge_session import (
    TERMINAL_SESSION_STATUSES,
    ChallengeSessionManager,
    ChallengeSessionRecord,
    SessionStatus,
)
from .competition_bundle import (
    CompetitionResultBundle,
    CompetitionSelectionBundle,
    build_competition_bundle,
    load_competition_bundle,
    write_competition_bundle,
)
from .competition_results import (
    CompetitionRunResult,
    SolutionExtraction,
    competition_result_from_bundle,
    competition_result_payload as competition_result_payload,
    extract_competition_answer,
    persisted_solution_extraction,
)
from .headless import (
    ExecutionSelection,
    LoadedHeadlessChallenge,
    apply_execution_selection,
    load_challenge,
)
from .headless_budget import persisted_budget_state


COMPETITION_SCHEMA_VERSION = "netsec.runtime_v3_competition_task/1"
_TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$")


class CompetitionExecutionSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    preset_id: str = Field(default="main", min_length=1, max_length=160)
    role: str = Field(default="main_agent", min_length=1, max_length=160)

    @model_validator(mode="after")
    def validate_selection(self) -> CompetitionExecutionSpec:
        if not self.preset_id.strip() or not self.role.strip():
            raise ValueError("competition execution preset_id and role must be non-empty")
        return self


class CompetitionLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    max_steps: int | None = Field(default=None, ge=1, le=10000)
    wall_time_seconds: int | None = Field(default=None, ge=1, le=86400)
    max_cost_usd: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    max_uncached_tokens: int | None = Field(default=None, ge=0)
    max_total_tokens: int | None = Field(default=None, ge=0)
    max_tool_calls: int | None = Field(default=None, ge=0)


class CompetitionTaskSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_competition_task/1"] = (
        COMPETITION_SCHEMA_VERSION
    )
    challenge_id: str = Field(min_length=1, max_length=160)
    prompt: str = Field(min_length=1, max_length=MAX_TASK_OBJECTIVE_CHARS)
    target: str = ""
    challenge_file: str = Field(min_length=1, max_length=4000)
    attachments: tuple[str, ...] = Field(default_factory=tuple)
    extraction: SolutionExtraction = Field(default_factory=SolutionExtraction)
    execution: CompetitionExecutionSpec = Field(
        default_factory=CompetitionExecutionSpec
    )
    limits: CompetitionLimits | None = None


@dataclass(frozen=True)
class LoadedCompetitionTask:
    spec: CompetitionTaskSpec
    manifest_path: Path
    challenge_path: Path
    attachment_paths: tuple[tuple[str, Path], ...]


def _relative_file(base: Path, value: str, *, label: str) -> Path:
    path = (base / value).expanduser().resolve()
    root = base.resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f"{label} is not an authorized local file: {value}")
    return path


def load_competition_task(path: str | Path) -> LoadedCompetitionTask:
    manifest_path = Path(path).expanduser().resolve()
    payload = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
    spec = CompetitionTaskSpec.model_validate(payload)
    base = manifest_path.parent
    challenge_path = _relative_file(base, spec.challenge_file, label="challenge_file")
    attachments: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for raw in spec.attachments:
        relative = Path(raw)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"attachment path must stay under the task directory: {raw}")
        normalized = relative.as_posix()
        if normalized in seen:
            raise ValueError(f"duplicate competition attachment: {normalized}")
        seen.add(normalized)
        attachments.append(
            (
                normalized,
                _relative_file(base, normalized, label="attachment"),
            )
        )
    return LoadedCompetitionTask(
        spec=spec,
        manifest_path=manifest_path,
        challenge_path=challenge_path,
        attachment_paths=tuple(attachments),
    )


class CompetitionHarness:
    def __init__(
        self,
        sessions: ChallengeSessionManager,
        *,
        cleanup_staging: bool = True,
    ) -> None:
        self.sessions = sessions
        self.cleanup_staging = cleanup_staging

    def run(
        self,
        task_path: str | Path,
        *,
        session_id: str = "",
        resume: bool = False,
        limit_overrides: CompetitionLimits | None = None,
    ) -> CompetitionRunResult:
        task = load_competition_task(task_path)
        if not _TASK_ID.fullmatch(task.spec.challenge_id):
            raise ValueError("invalid competition challenge_id")
        loaded_challenge = load_challenge(task.challenge_path)
        manifest_execution = ExecutionSelection(
            preset_id=task.spec.execution.preset_id,
            role=task.spec.execution.role,
            target_context=TargetContext.COMPETITION,
            continuity_mode=ContinuityMode.SINGLE_RUN,
        )
        if resume:
            if not session_id:
                raise ValueError("resuming a competition session requires session_id")
            record = self.sessions.get(session_id)
            bundle_path = (
                Path(record.isolation_root) / "competition_bundle.json"
            )
            budget_continuable = bool(
                record.status is SessionStatus.PARTIAL
                and str(record.result.get("run_reason") or "") == "budget_exhausted"
                and limit_overrides is not None
            )
            if (
                record.status in TERMINAL_SESSION_STATUSES
                and bundle_path.is_file()
                and not budget_continuable
            ):
                bundle = load_competition_bundle(bundle_path)
                if bundle.challenge_id != task.spec.challenge_id:
                    raise ValueError(
                        "competition bundle challenge_id does not match the task manifest"
                    )
                return competition_result_from_bundle(bundle, bundle_path)
            frozen_source = Path(record.source_path)
            if frozen_source.is_file():
                loaded_challenge = load_challenge(frozen_source)
            execution = (
                loaded_challenge.config.execution
                if loaded_challenge.config.execution.configured
                else manifest_execution
            )
            self._validate_execution_selection(loaded_challenge, execution)
            if budget_continuable:
                assert limit_overrides is not None
                record = self.sessions.resume_for_budget(
                    session_id,
                    limit_overrides.model_dump(exclude_none=True),
                )
            elif record.status == SessionStatus.PAUSED:
                record = self.sessions.resume(session_id)
            if record.status in {
                SessionStatus.QUEUED,
                SessionStatus.RUNNING,
                SessionStatus.CANCELLING,
            }:
                record = self.sessions.wait(session_id, timeout=None)
            return self._finalize_result(
                task=task,
                loaded_challenge=loaded_challenge,
                record=record,
                execution=execution,
            )
        execution = manifest_execution
        self._validate_execution_selection(loaded_challenge, execution)
        chosen_session_id = session_id or self._default_session_id(
            task.spec.challenge_id
        )
        record, loaded_challenge = self._start_session(
            task=task,
            loaded_challenge=loaded_challenge,
            session_id=chosen_session_id,
            execution=execution,
            limit_overrides=limit_overrides,
        )
        return self._finalize_result(
            task=task,
            loaded_challenge=loaded_challenge,
            record=record,
            execution=execution,
        )

    @staticmethod
    def _default_session_id(challenge_id: str) -> str:
        return f"{challenge_id[:120].strip('.-_')}-{uuid.uuid4().hex[:8]}"

    @staticmethod
    def _validate_execution_selection(
        loaded_challenge: Any,
        execution: ExecutionSelection,
    ) -> None:
        registry = default_runtime_v3_harness_registry()
        raw_task = loaded_challenge.config.task.compile_task(
            task_id=f"task-{loaded_challenge.config.run_id}"
        )
        apply_execution_selection(raw_task, registry, execution)

    def _start_session(
        self,
        *,
        task: LoadedCompetitionTask,
        loaded_challenge: Any,
        session_id: str,
        execution: ExecutionSelection,
        limit_overrides: CompetitionLimits | None = None,
    ) -> tuple[ChallengeSessionRecord, Any]:
        stage_dir = (
            self.sessions.root
            / ".competition"
            / f"{task.spec.challenge_id}-{uuid.uuid4().hex[:12]}"
        )
        stage_dir.mkdir(parents=True, exist_ok=False)
        attachment_seed: dict[str, Path] = {}
        attachment_lines: list[str] = []
        for relative, source in task.attachment_paths:
            destination = stage_dir / "attachments" / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
            attachment_seed[relative] = destination
            attachment_lines.append(f"- {relative}")

        config = self._hydrated_config(
            task=task,
            loaded_challenge=loaded_challenge,
            session_id=session_id,
            execution=execution,
            attachment_lines=attachment_lines,
            limit_overrides=limit_overrides,
        )
        hydrated_path = stage_dir / "challenge.yaml"
        hydrated_path.write_text(
            yaml.safe_dump(
                config.model_dump(mode="json"),
                sort_keys=True,
                allow_unicode=True,
            ),
            encoding="utf-8",
        )
        record = self.sessions.submit(
            hydrated_path,
            session_id=session_id,
            workspace_seed=attachment_seed,
        )
        finished = self.sessions.wait(record.session_id, timeout=None)
        frozen = LoadedHeadlessChallenge(
            config=config,
            base_dir=stage_dir,
            secret_values=loaded_challenge.secret_values,
            source_path=str(hydrated_path),
        )
        return finished, frozen

    @staticmethod
    def _hydrated_config(
        *,
        task: LoadedCompetitionTask,
        loaded_challenge: Any,
        session_id: str,
        execution: ExecutionSelection,
        attachment_lines: list[str],
        limit_overrides: CompetitionLimits | None = None,
    ):
        objective = task.spec.prompt.strip()
        if attachment_lines:
            objective += (
                "\n\nAuthorized attachments are available in the workspace at:\n"
                + "\n".join(attachment_lines)
            )
        base_task = loaded_challenge.config.task
        metadata = {
            **dict(base_task.metadata),
            "competition": True,
            "competition_challenge_id": task.spec.challenge_id,
            "competition_extraction_mode": task.spec.extraction.mode,
            "competition_extraction_pattern": task.spec.extraction.pattern,
            "target_context": TargetContext.COMPETITION.value,
            "work_session_id": session_id,
        }
        task_updates: dict[str, object] = {
            "objective": objective,
            "metadata": metadata,
        }
        if task.spec.target:
            task_updates["target"] = task.spec.target
        task_spec = base_task.model_copy(update=task_updates)
        limits = loaded_challenge.config.limits
        if task.spec.limits is not None:
            overrides: dict[str, int | float] = {}
            for field in (
                "max_steps",
                "wall_time_seconds",
                "max_cost_usd",
                "max_uncached_tokens",
                "max_total_tokens",
                "max_tool_calls",
            ):
                value = getattr(task.spec.limits, field)
                if value is not None:
                    overrides[field] = value
            if overrides:
                limits = limits.model_copy(update=overrides)
        if limit_overrides is not None:
            overrides = {
                field: getattr(limit_overrides, field)
                for field in (
                    "max_steps",
                    "wall_time_seconds",
                    "max_cost_usd",
                    "max_uncached_tokens",
                    "max_total_tokens",
                    "max_tool_calls",
                )
                if getattr(limit_overrides, field) is not None
            }
            if overrides:
                limits = limits.model_copy(update=overrides)
        secret_env = loaded_challenge.config.secret_env
        if secret_env:
            secret_env = str((loaded_challenge.base_dir / secret_env).resolve())
        return loaded_challenge.config.model_copy(
            update={
                "task": task_spec,
                "execution": execution,
                "limits": limits,
                "secret_env": secret_env,
            }
        )

    def _finalize_result(
        self,
        *,
        task: LoadedCompetitionTask,
        loaded_challenge: Any,
        record: ChallengeSessionRecord,
        execution: ExecutionSelection,
    ) -> CompetitionRunResult:
        extraction = persisted_solution_extraction(
            loaded_challenge,
            task.spec.extraction,
        )
        answer, accepted = extract_competition_answer(extraction, record)
        run_id = str(
            record.result.get("run_id") or loaded_challenge.config.run_id
        )
        artifacts_root = Path(record.isolation_root) / "artifacts"
        artifact_paths = (
            tuple(
                str(path)
                for path in sorted(artifacts_root.rglob("*"))
                if path.is_file()
            )
            if artifacts_root.exists()
            else ()
        )
        attachment_names = (
            tuple(sorted(record.workspace_seed))
            if record.workspace_seed
            else tuple(relative for relative, _ in task.attachment_paths)
        )
        workspace = str(Path(record.isolation_root) / "workspace")
        selection = CompetitionSelectionBundle(
            preset_id=execution.preset_id or "",
            role=execution.role or "",
            target_context=(
                execution.target_context.value if execution.target_context else ""
            ),
            continuity_mode=(
                execution.continuity_mode.value if execution.continuity_mode else ""
            ),
            adapter_id=loaded_challenge.config.task.adapter_id,
        )
        bundle: CompetitionResultBundle = build_competition_bundle(
            challenge_id=task.spec.challenge_id,
            record=record,
            run_id=run_id,
            task_type=loaded_challenge.config.task.task_type,
            adapter_id=loaded_challenge.config.task.adapter_id,
            target=loaded_challenge.config.task.target,
            extraction_mode=extraction.mode,
            answer=answer,
            accepted=accepted,
            selection=selection,
            attachment_paths=attachment_names,
            artifact_paths=artifact_paths,
            workspace=workspace,
        )
        bundle_path = write_competition_bundle(record.isolation_root, bundle)
        if (
            self.cleanup_staging
            and record.status in TERMINAL_SESSION_STATUSES
            and not (
                record.status is SessionStatus.PARTIAL
                and str(record.result.get("run_reason") or "") == "budget_exhausted"
            )
        ):
            self._cleanup_source_stage(record)
        exit_code_value = record.result.get("exit_code")
        if exit_code_value is None:
            exit_code_value = (
                0
                if record.status is SessionStatus.SUCCEEDED
                else 10
                if record.status in {SessionStatus.PARTIAL, SessionStatus.PAUSED}
                else 20
            )
        budget_state = persisted_budget_state(bundle.database_path, run_id)
        budget_snapshot = (
            budget_state.get("snapshot")
            if isinstance(budget_state, dict)
            else None
        )
        exhausted_fields = (
            tuple(budget_state.get("exhausted_fields") or ())
            if isinstance(budget_state, dict)
            else ()
        )
        result = CompetitionRunResult(
            challenge_id=task.spec.challenge_id,
            session_id=record.session_id,
            status=record.status.value,
            accepted=accepted,
            answer=answer,
            exit_code=int(exit_code_value),
            target=loaded_challenge.config.task.target,
            database_path=bundle.database_path,
            result_path=bundle.result_path,
            report_path=bundle.report_path,
            artifact_paths=bundle.artifact_paths,
            attachment_paths=attachment_names,
            error=record.error,
            run_id=run_id,
            terminal_reason=bundle.terminal_reason,
            official_status=(
                bundle.official_verdict.status if bundle.official_verdict else ""
            ),
            evaluator_attempts=len(bundle.evaluator_attempts),
            agent_instance_count=len(bundle.agent_instances),
            bundle_path=str(bundle_path),
            execution_budget=(
                dict(budget_snapshot)
                if isinstance(budget_snapshot, dict)
                else None
            ),
            budget_exhausted_fields=exhausted_fields,
        )
        return result

    def release_budget_resumable(self, session_id: str) -> ChallengeSessionRecord:
        """Clean up a budget-exhausted session once no grant will be issued."""

        record = self.sessions.get(session_id)
        if (
            record.status is SessionStatus.PARTIAL
            and str(record.result.get("run_reason") or "") == "budget_exhausted"
        ):
            self._cleanup_source_stage(record)
            return self.sessions.finalize_budget_partial(session_id)
        return record

    def _cleanup_source_stage(self, record: ChallengeSessionRecord) -> None:
        source = Path(record.source_path).resolve()
        if source.name != "challenge.yaml":
            return
        stage_dir = source.parent
        staging_root = (self.sessions.root / ".competition").resolve()
        if stage_dir.is_relative_to(staging_root) and stage_dir != staging_root:
            shutil.rmtree(stage_dir, ignore_errors=True)
