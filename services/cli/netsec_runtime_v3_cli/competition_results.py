"""Competition result schema, extraction and bundle projection helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .challenge_session import ChallengeSessionRecord
from .competition_bundle import CompetitionResultBundle
from .headless_budget import persisted_budget_state


class SolutionExtraction(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: Literal["official_evaluator", "model_answer", "regex"] = (
        "official_evaluator"
    )
    pattern: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def validate_pattern(self) -> SolutionExtraction:
        if self.mode == "regex":
            if not self.pattern.strip():
                raise ValueError("regex solution extraction requires a pattern")
            try:
                re.compile(self.pattern)
            except re.error as exc:
                raise ValueError(f"invalid solution extraction regex: {exc}") from exc
        elif self.pattern:
            raise ValueError("regex pattern is only valid with extraction.mode=regex")
        return self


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
    run_id: str = ""
    terminal_reason: str = ""
    official_status: str = ""
    official_disposition: str = ""
    official_completion: str = ""
    confirmed_results: tuple[str, ...] = ()
    preset_id: str = ""
    role: str = ""
    official_score: float | None = None
    evaluator_attempts: int = 0
    agent_instance_count: int = 0
    bundle_path: str = ""
    execution_budget: dict[str, Any] | None = None
    budget_exhausted_fields: tuple[str, ...] = ()
    provider_failure: dict[str, Any] = field(default_factory=dict)


def persisted_solution_extraction(
    loaded_challenge: Any,
    fallback: SolutionExtraction,
) -> SolutionExtraction:
    metadata = dict(loaded_challenge.config.task.metadata)
    mode = str(metadata.get("competition_extraction_mode") or fallback.mode)
    pattern = str(
        metadata.get("competition_extraction_pattern")
        if "competition_extraction_pattern" in metadata
        else fallback.pattern
    )
    return SolutionExtraction(mode=mode, pattern=pattern)


def extract_competition_answer(
    extraction: SolutionExtraction,
    record: ChallengeSessionRecord,
) -> tuple[str, bool]:
    answer = str(record.result.get("answer") or "")
    if extraction.mode == "official_evaluator":
        accepted = (
            record.status.value == "succeeded"
            and record.result.get("run_reason") == "evaluator_accepted"
        )
        return answer, accepted
    if extraction.mode == "model_answer":
        return answer, record.status.value == "succeeded"
    candidates = [answer[:1_000_000]]
    report_path = Path(str(record.result.get("report_path") or ""))
    if report_path.is_file():
        with report_path.open("r", encoding="utf-8", errors="replace") as stream:
            candidates.append(stream.read(1_000_000))
    pattern = re.compile(extraction.pattern)
    for candidate in candidates:
        match = pattern.search(candidate)
        if match:
            return match.group(0)[:16000], record.status.value == "succeeded"
    return "", False


def competition_result_from_bundle(
    bundle: CompetitionResultBundle,
    bundle_path: Path,
) -> CompetitionRunResult:
    exit_code = (
        0
        if bundle.status == "succeeded"
        else 10
        if bundle.status in {"partial", "paused"}
        else 20
    )
    budget_state = persisted_budget_state(bundle.database_path, bundle.run_id)
    budget_snapshot = (
        budget_state.get("snapshot") if isinstance(budget_state, dict) else None
    )
    return CompetitionRunResult(
        challenge_id=bundle.challenge_id,
        session_id=bundle.session_id,
        status=bundle.status,
        accepted=bundle.accepted,
        answer=bundle.answer,
        exit_code=exit_code,
        target=bundle.target,
        database_path=bundle.database_path,
        result_path=bundle.result_path,
        report_path=bundle.report_path,
        artifact_paths=bundle.artifact_paths,
        attachment_paths=bundle.attachment_paths,
        error=bundle.error,
        run_id=bundle.run_id,
        terminal_reason=bundle.terminal_reason,
        official_status=(
            bundle.official_verdict.status if bundle.official_verdict else ""
        ),
        official_disposition=(
            bundle.official_verdict.disposition
            if bundle.official_verdict
            else ""
        ),
        official_completion=(
            bundle.official_verdict.completion
            if bundle.official_verdict
            else ""
        ),
        confirmed_results=(
            bundle.official_verdict.confirmed_results
            if bundle.official_verdict
            else ()
        ),
        preset_id=bundle.selection.preset_id,
        role=bundle.selection.role,
        official_score=(
            bundle.official_verdict.score if bundle.official_verdict else None
        ),
        evaluator_attempts=len(bundle.evaluator_attempts),
        agent_instance_count=len(bundle.agent_instances),
        bundle_path=str(bundle_path),
        execution_budget=(
            dict(budget_snapshot) if isinstance(budget_snapshot, dict) else None
        ),
        budget_exhausted_fields=(
            tuple(budget_state.get("exhausted_fields") or ())
            if isinstance(budget_state, dict)
            else ()
        ),
        provider_failure=dict(bundle.provider_failure),
    )


def competition_result_payload(result: CompetitionRunResult) -> dict[str, object]:
    return {
        "schema_version": "netsec.runtime_v3_competition_result/1",
        "challenge_id": result.challenge_id,
        "session_id": result.session_id,
        "run_id": result.run_id,
        "status": result.status,
        "terminal_reason": result.terminal_reason,
        "accepted": result.accepted,
        "official_status": result.official_status,
        "official_disposition": result.official_disposition,
        "official_completion": result.official_completion,
        "confirmed_results": list(result.confirmed_results),
        "official_score": result.official_score,
        "preset_id": result.preset_id,
        "role": result.role,
        "evaluator_attempts": result.evaluator_attempts,
        "agent_instance_count": result.agent_instance_count,
        "answer": result.answer,
        "exit_code": result.exit_code,
        "target": result.target,
        "database_path": result.database_path,
        "result_path": result.result_path,
        "report_path": result.report_path,
        "bundle_path": result.bundle_path,
        "artifact_paths": list(result.artifact_paths),
        "attachment_paths": list(result.attachment_paths),
        "error": result.error,
        "execution_budget": (
            dict(result.execution_budget)
            if isinstance(result.execution_budget, dict)
            else None
        ),
        "budget_exhausted_fields": list(result.budget_exhausted_fields),
        "provider_failure": (
            dict(result.provider_failure)
            if isinstance(result.provider_failure, dict)
            else {}
        ),
    }
