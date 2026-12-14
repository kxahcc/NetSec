"""Declarative competition harness over ChallengeSessionManager."""

from __future__ import annotations

import re
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .challenge_session import ChallengeSessionManager, ChallengeSessionRecord
from .headless import load_challenge


COMPETITION_SCHEMA_VERSION = "netsec.runtime_v3_competition_task/1"
_TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$")


class SolutionExtraction(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: Literal["official_evaluator", "model_answer", "regex"] = (
        "official_evaluator"
    )
    pattern: str = Field(default="", max_length=500)


class CompetitionTaskSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_competition_task/1"] = (
        COMPETITION_SCHEMA_VERSION
    )
    challenge_id: str = Field(min_length=1, max_length=160)
    prompt: str = Field(min_length=1, max_length=10000)
    target: str = ""
    challenge_file: str = Field(min_length=1, max_length=4000)
    attachments: tuple[str, ...] = Field(default_factory=tuple)
    extraction: SolutionExtraction = Field(default_factory=SolutionExtraction)


@dataclass(frozen=True)
class LoadedCompetitionTask:
    spec: CompetitionTaskSpec
    manifest_path: Path
    challenge_path: Path
    attachment_paths: tuple[tuple[str, Path], ...]


@dataclass(frozen=True)
class CompetitionRunResult:
    challenge_id: str
    session_id: str
    status: str
    accepted: bool
    answer: str
    exit_code: int
    target: str
    database_path: str
    result_path: str
    report_path: str
    artifact_paths: tuple[str, ...]
    attachment_paths: tuple[str, ...]
    error: str = ""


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
    ) -> CompetitionRunResult:
        task = load_competition_task(task_path)
        if not _TASK_ID.fullmatch(task.spec.challenge_id):
            raise ValueError("invalid competition challenge_id")
        loaded_challenge = load_challenge(task.challenge_path)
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

        objective = task.spec.prompt.strip()
        if attachment_lines:
            objective += (
                "\n\nAuthorized attachments are available in the workspace at:\n"
                + "\n".join(attachment_lines)
            )
        task_updates: dict[str, object] = {"objective": objective}
        if task.spec.target:
            task_updates["target"] = task.spec.target
        task_spec = loaded_challenge.config.task.model_copy(update=task_updates)
        secret_env = loaded_challenge.config.secret_env
        if secret_env:
            secret_env = str((loaded_challenge.base_dir / secret_env).resolve())
        config = loaded_challenge.config.model_copy(
            update={"task": task_spec, "secret_env": secret_env}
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
        record = self.sessions.wait(record.session_id, timeout=None)
        answer, accepted = self._extract_answer(task, record)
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
        exit_code_value = record.result.get("exit_code")
        result = CompetitionRunResult(
            challenge_id=task.spec.challenge_id,
            session_id=record.session_id,
            status=record.status.value,
            accepted=accepted,
            answer=answer,
            exit_code=int(exit_code_value if exit_code_value is not None else 20),
            target=task.spec.target or loaded_challenge.config.task.target,
            database_path=str(record.result.get("database_path") or ""),
            result_path=str(record.result.get("result_path") or ""),
            report_path=str(record.result.get("report_path") or ""),
            artifact_paths=artifact_paths,
            attachment_paths=tuple(relative for relative, _ in task.attachment_paths),
            error=record.error,
        )
        if self.cleanup_staging:
            shutil.rmtree(stage_dir, ignore_errors=True)
        return result

    @staticmethod
    def _extract_answer(
        task: LoadedCompetitionTask,
        record: ChallengeSessionRecord,
    ) -> tuple[str, bool]:
        answer = str(record.result.get("answer") or "")
        mode = task.spec.extraction.mode
        if mode == "official_evaluator":
            accepted = (
                record.status.value == "succeeded"
                and record.result.get("run_reason") == "evaluator_accepted"
            )
            return answer, accepted
        if mode == "model_answer":
            return answer, record.status.value == "succeeded"
        if not task.spec.extraction.pattern:
            raise ValueError("regex solution extraction requires a pattern")
        candidates = [answer]
        report_path = Path(str(record.result.get("report_path") or ""))
        if report_path.is_file():
            candidates.append(report_path.read_text(encoding="utf-8", errors="replace"))
        pattern = re.compile(task.spec.extraction.pattern)
        for candidate in candidates:
            match = pattern.search(candidate)
            if match:
                return match.group(0), record.status.value == "succeeded"
        return "", False


def competition_result_payload(result: CompetitionRunResult) -> dict[str, object]:
    return {
        "schema_version": "netsec.runtime_v3_competition_result/1",
        "challenge_id": result.challenge_id,
        "session_id": result.session_id,
        "status": result.status,
        "accepted": result.accepted,
        "answer": result.answer,
        "exit_code": result.exit_code,
        "target": result.target,
        "database_path": result.database_path,
        "result_path": result.result_path,
        "report_path": result.report_path,
        "artifact_paths": list(result.artifact_paths),
        "attachment_paths": list(result.attachment_paths),
        "error": result.error,
    }
