"""Durable, bounded result bundle for competition Runs."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agent.runtime import (
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from netsec_runtime_v3_contracts import EvaluatorReceipt, RunEventType

from .challenge_session import ChallengeSessionRecord
from .competition_provider_state import provider_failure_bundle_projection


COMPETITION_BUNDLE_SCHEMA_VERSION = "netsec.runtime_v3_competition_bundle/1"
COMPETITION_BUNDLE_FILENAME = "competition_bundle.json"
_MAX_AGENT_INSTANCES = 64
_MAX_ARTIFACTS = 200
_MAX_EVALUATOR_ATTEMPTS = 100


class _BundleModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CompetitionSelectionBundle(_BundleModel):
    preset_id: str = Field(default="", max_length=160)
    role: str = Field(default="", max_length=160)
    target_context: str = Field(default="", max_length=80)
    continuity_mode: str = Field(default="", max_length=80)
    adapter_id: str = Field(default="", max_length=160)
    effective_profile_hash: str = Field(default="", max_length=160)


class CompetitionEvaluatorAttempt(_BundleModel):
    sequence: int = Field(ge=1)
    status: Literal["accepted", "rejected", "pending", "unknown", "unreachable"]
    message: str = Field(default="", max_length=1000)
    submission_id: str = Field(default="", max_length=240)
    score: float | None = None
    receipt: EvaluatorReceipt | None = None


class CompetitionOfficialVerdict(_BundleModel):
    status: Literal["accepted", "rejected", "pending", "unknown", "unreachable"]
    message: str = Field(default="", max_length=1000)
    submission_id: str = Field(default="", max_length=240)
    score: float | None = None
    accepted: bool = False
    disposition: str = Field(default="", max_length=40)
    completion: str = Field(default="", max_length=40)
    completed_count: int | None = Field(default=None, ge=0)
    total_count: int | None = Field(default=None, ge=1)
    confirmed_results: tuple[str, ...] = ()
    attempt_count: int = Field(default=0, ge=0)


class CompetitionAgentInstance(_BundleModel):
    agent_instance_id: str = Field(min_length=1, max_length=240)
    parent_agent_instance_id: str = Field(default="", max_length=240)
    role: str = Field(default="", max_length=160)
    preset_id: str = Field(default="", max_length=160)
    target_context: str = Field(default="", max_length=80)
    continuity_mode: str = Field(default="", max_length=80)
    effective_profile_hash: str = Field(default="", max_length=160)
    status: str = Field(default="", max_length=80)
    terminal_reason: str = Field(default="", max_length=120)


class CompetitionTraceSummary(_BundleModel):
    turn_count: int = Field(default=0, ge=0)
    observation_count: int = Field(default=0, ge=0)
    evidence_count: int = Field(default=0, ge=0)
    capability_call_count: int = Field(default=0, ge=0)
    model_calls: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    cached_prompt_tokens: int = Field(default=0, ge=0)
    cache_hit_rate: float = 0.0
    completion_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    contract_failure_count: int = Field(default=0, ge=0)
    duplicate_action_count: int = Field(default=0, ge=0)
    report_status: str = Field(default="", max_length=40)
    revision: int = Field(default=0, ge=0)


class CompetitionResultBundle(_BundleModel):
    schema_version: Literal["netsec.runtime_v3_competition_bundle/1"] = (
        COMPETITION_BUNDLE_SCHEMA_VERSION
    )
    challenge_id: str
    session_id: str
    run_id: str
    task_type: str = ""
    adapter_id: str = ""
    target: str = ""
    status: str
    run_status: str = ""
    terminal_reason: str = ""
    accepted: bool = False
    extraction_mode: str = ""
    answer: str = ""
    official_verdict: CompetitionOfficialVerdict | None = None
    evaluator_attempts: tuple[CompetitionEvaluatorAttempt, ...] = ()
    selection: CompetitionSelectionBundle = Field(
        default_factory=CompetitionSelectionBundle
    )
    agent_instances: tuple[CompetitionAgentInstance, ...] = ()
    trace: CompetitionTraceSummary = Field(default_factory=CompetitionTraceSummary)
    artifact_count: int = Field(default=0, ge=0)
    artifact_paths: tuple[str, ...] = ()
    attachment_paths: tuple[str, ...] = ()
    database_path: str = ""
    result_path: str = ""
    report_path: str = ""
    workspace: str = ""
    projection_available: bool = False
    error: str = ""
    provider_failure: dict[str, Any] = Field(default_factory=dict)


def _bounded(value: Any, limit: int) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit]


def _value(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def _official_verdict(
    attempts: tuple[CompetitionEvaluatorAttempt, ...],
    *,
    extraction_mode: str,
    run_reason: str,
    confirmed_results: tuple[str, ...] = (),
) -> CompetitionOfficialVerdict | None:
    if attempts:
        latest = attempts[-1]
        receipt = latest.receipt
        accepted = (
            latest.status == "accepted"
            and receipt.disposition == "accepted"
            and receipt.completion == "complete"
            if receipt is not None
            else latest.status == "accepted"
        )
        return CompetitionOfficialVerdict(
            status=latest.status,
            message=latest.message,
            submission_id=latest.submission_id,
            score=latest.score,
            accepted=accepted,
            disposition=receipt.disposition if receipt is not None else latest.status,
            completion=receipt.completion if receipt is not None else "",
            completed_count=(
                receipt.completed_count if receipt is not None else None
            ),
            total_count=receipt.total_count if receipt is not None else None,
            confirmed_results=confirmed_results,
            attempt_count=len(attempts),
        )
    if extraction_mode != "official_evaluator":
        return None
    fallback = (
        "accepted"
        if run_reason == "evaluator_accepted"
        else "pending"
        if run_reason == "evaluator_pending"
        else "unknown"
    )
    return CompetitionOfficialVerdict(
        status=fallback,
        accepted=fallback == "accepted",
        completion="complete" if fallback == "accepted" else "unknown",
        confirmed_results=confirmed_results,
    )


def _agent_instances(
    *,
    root_id: str,
    run_status: str,
    run_reason: str,
    selection: CompetitionSelectionBundle,
    events: tuple[Any, ...],
) -> tuple[CompetitionAgentInstance, ...]:
    instances: dict[str, dict[str, Any]] = {}
    if root_id:
        instances[root_id] = {
            "agent_instance_id": root_id,
            "parent_agent_instance_id": "",
            "role": selection.role,
            "preset_id": selection.preset_id,
            "target_context": selection.target_context,
            "continuity_mode": selection.continuity_mode,
            "effective_profile_hash": selection.effective_profile_hash,
            "status": run_status,
            "terminal_reason": run_reason,
        }
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        instance_id = str(payload.get("agent_instance_id") or "")
        if not instance_id:
            continue
        current = instances.setdefault(
            instance_id,
            {
                "agent_instance_id": instance_id,
                "parent_agent_instance_id": str(
                    payload.get("parent_agent_instance_id") or ""
                ),
                "role": str(payload.get("role") or ""),
                "preset_id": str(payload.get("preset_id") or ""),
                "target_context": str(payload.get("target_context") or ""),
                "continuity_mode": str(payload.get("continuity_mode") or ""),
                "effective_profile_hash": str(
                    payload.get("effective_profile_hash") or ""
                ),
                "status": "running",
                "terminal_reason": "",
            },
        )
        for key in (
            "parent_agent_instance_id",
            "role",
            "preset_id",
            "target_context",
            "continuity_mode",
            "effective_profile_hash",
        ):
            if payload.get(key):
                current[key] = str(payload[key])
        if event.event_type is RunEventType.AGENT_INSTANCE_STARTED:
            current["status"] = "running"
        elif event.event_type is RunEventType.AGENT_INSTANCE_PAUSED:
            current["status"] = "paused"
            current["terminal_reason"] = str(payload.get("reason") or "")
        elif event.event_type is RunEventType.AGENT_INSTANCE_CANCELLED:
            current["status"] = "cancelled"
            current["terminal_reason"] = str(payload.get("reason") or "")
        elif event.event_type is RunEventType.AGENT_INSTANCE_COMPLETED:
            current["status"] = str(payload.get("status") or "completed")
            current["terminal_reason"] = str(
                payload.get("reason") or payload.get("terminal_reason") or ""
            )
    projected = [
        CompetitionAgentInstance(
            agent_instance_id=_bounded(item["agent_instance_id"], 240),
            parent_agent_instance_id=_bounded(
                item["parent_agent_instance_id"], 240
            ),
            role=_bounded(item["role"], 160),
            preset_id=_bounded(item["preset_id"], 160),
            target_context=_bounded(item["target_context"], 80),
            continuity_mode=_bounded(item["continuity_mode"], 80),
            effective_profile_hash=_bounded(
                item["effective_profile_hash"], 160
            ),
            status=_bounded(item["status"], 80),
            terminal_reason=_bounded(item["terminal_reason"], 120),
        )
        for item in instances.values()
    ][:_MAX_AGENT_INSTANCES]
    return tuple(projected)


def build_competition_bundle(
    *,
    challenge_id: str,
    record: ChallengeSessionRecord,
    run_id: str,
    task_type: str,
    adapter_id: str,
    target: str,
    extraction_mode: str,
    answer: str,
    accepted: bool,
    selection: CompetitionSelectionBundle,
    attachment_paths: tuple[str, ...],
    artifact_paths: tuple[str, ...],
    workspace: str,
) -> CompetitionResultBundle:
    result = dict(record.result)
    database_path = str(result.get("database_path") or "")
    view = None
    events: tuple[Any, ...] = ()
    if database_path and Path(database_path).is_file():
        store: RuntimeV3SQLiteStore | None = None
        try:
            store = RuntimeV3SQLiteStore(database_path)
            view = RuntimeV3ViewModelProjector().project(run_id, store)
            events = tuple(store.events(run_id))
        except (KeyError, ValueError, OSError, sqlite3.Error):
            view = None
            events = ()
        finally:
            if store is not None:
                store.close()

    attempts = (
        tuple(
            CompetitionEvaluatorAttempt(
                sequence=item.sequence,
                status=item.status,
                message=_bounded(item.message, 1000),
                submission_id=_bounded(item.submission_id, 240),
                score=item.score,
                receipt=item.receipt,
            )
            for item in view.evaluator_feedback[-_MAX_EVALUATOR_ATTEMPTS:]
        )
        if view is not None
        else ()
    )
    summary = view.summary if view is not None else None
    run_status = str(
        result.get("run_status") or (summary.status.value if summary else record.status.value)
    )
    run_reason = str(
        result.get("run_reason")
        or (_value(summary.terminal_reason) if summary else "")
        or record.error
    )
    root_id = str(
        (summary.agent_instance_id if summary else "")
        or result.get("agent_instance_id")
        or f"{run_id}-root"
    )
    effective_selection = selection.model_copy(
        update={
            "adapter_id": selection.adapter_id or adapter_id,
            "effective_profile_hash": (
                selection.effective_profile_hash
                or (summary.effective_profile_hash if summary else "")
            ),
        }
    )
    trace = (
        CompetitionTraceSummary(
            turn_count=summary.turn_count,
            observation_count=summary.observation_count,
            evidence_count=summary.evidence_count,
            capability_call_count=len(view.capability_calls),
            model_calls=summary.model_calls,
            prompt_tokens=summary.prompt_tokens,
            cached_prompt_tokens=summary.cached_prompt_tokens,
            cache_hit_rate=summary.cache_hit_rate,
            completion_tokens=summary.completion_tokens,
            estimated_cost_usd=summary.estimated_cost_usd,
            contract_failure_count=summary.contract_failure_count,
            duplicate_action_count=summary.duplicate_action_count,
            report_status=summary.report_status,
            revision=summary.revision,
        )
        if summary is not None
        else CompetitionTraceSummary(
            report_status=str(result.get("report_status") or ""),
        )
    )
    retained_artifacts = tuple(_bounded(item, 1000) for item in artifact_paths[:_MAX_ARTIFACTS])
    bundle = CompetitionResultBundle(
        challenge_id=challenge_id,
        session_id=record.session_id,
        run_id=run_id,
        task_type=task_type,
        adapter_id=adapter_id,
        target=_bounded(target, 2000),
        status=record.status.value,
        run_status=run_status,
        terminal_reason=_bounded(run_reason, 120),
        accepted=accepted,
        extraction_mode=extraction_mode,
        answer=_bounded(answer, 16000),
        official_verdict=_official_verdict(
            attempts,
            extraction_mode=extraction_mode,
            run_reason=run_reason,
            confirmed_results=(
                tuple(
                    dict.fromkeys(
                        item.verified_result
                        for item in (view.findings if view is not None else ())
                        if item.verified_result
                    )
                )
            ),
        ),
        evaluator_attempts=attempts,
        selection=effective_selection,
        agent_instances=_agent_instances(
            root_id=root_id,
            run_status=run_status,
            run_reason=_bounded(run_reason, 120),
            selection=effective_selection,
            events=events,
        ),
        trace=trace,
        artifact_count=len(artifact_paths),
        artifact_paths=retained_artifacts,
        attachment_paths=attachment_paths,
        database_path=database_path,
        result_path=str(result.get("result_path") or ""),
        report_path=str(result.get("report_path") or ""),
        workspace=workspace,
        projection_available=view is not None,
        error=_bounded(record.error, 1000),
        provider_failure=provider_failure_bundle_projection(
            result.get("provider_failure")
        ),
    )
    return bundle


def write_competition_bundle(
    session_root: str | Path,
    bundle: CompetitionResultBundle,
) -> Path:
    path = Path(session_root) / COMPETITION_BUNDLE_FILENAME
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    content = json.dumps(
        bundle.model_dump(mode="json"),
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    ) + "\n"
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    return path


def load_competition_bundle(path: str | Path) -> CompetitionResultBundle:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    bundle = CompetitionResultBundle.model_validate(payload)
    if bundle.schema_version != COMPETITION_BUNDLE_SCHEMA_VERSION:
        raise ValueError("unsupported competition bundle schema")
    return bundle
