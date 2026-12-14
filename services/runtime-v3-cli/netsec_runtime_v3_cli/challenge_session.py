"""Headless ChallengeSession lifecycle over the Runtime V3 kernel."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any, Mapping

import yaml
import netsec_agent_framework
import netsec_runtime_v3_contracts
from pydantic import BaseModel, ConfigDict, Field

from netsec_runtime_v3_contracts import RunStatus, TerminationReason

from .headless import (
    HeadlessInfrastructureError,
    HeadlessPersistenceError,
    HeadlessResult,
    HeadlessRunner,
    LoadedHeadlessChallenge,
    PathConfig,
    build_provider_bundle,
    load_challenge,
)


SESSION_SCHEMA_VERSION = "netsec.runtime_v3_challenge_session/1"
_SAFE_SESSION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SessionStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    CANCELLING = "cancelling"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_SESSION_STATUSES = frozenset(
    {
        SessionStatus.SUCCEEDED,
        SessionStatus.PARTIAL,
        SessionStatus.FAILED,
        SessionStatus.CANCELLED,
    }
)


class SessionRetention(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    keep_workspace_on_terminal: bool = False
    keep_artifacts_on_terminal: bool = True
    keep_database_on_terminal: bool = True


class ChallengeSessionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = SESSION_SCHEMA_VERSION
    session_id: str
    challenge_id: str
    source_path: str
    status: SessionStatus
    isolation_root: str
    retention: SessionRetention = Field(default_factory=SessionRetention)
    created_at: str
    updated_at: str
    result: dict[str, Any] = Field(default_factory=dict)
    error: str = ""
    workspace_seed: dict[str, str] = Field(default_factory=dict)


class SubprocessHeadlessRunner:
    """Run one challenge in a killable child process with a hard wall deadline."""

    def run(
        self,
        challenge: LoadedHeadlessChallenge,
        *,
        provider_builder: Any,
        cancel_event: threading.Event,
    ) -> HeadlessResult:
        del provider_builder
        runtime_config = challenge.base_dir / ".runtime-challenge.yaml"
        runtime_config.write_text(
            yaml.safe_dump(
                challenge.config.model_dump(mode="json"),
                sort_keys=True,
                allow_unicode=True,
            ),
            encoding="utf-8",
        )
        command = [
            sys.executable,
            "-m",
            "netsec_runtime_v3_cli.cli",
            "run",
            "--task",
            str(runtime_config),
        ]
        python_paths = (
            Path(__file__).resolve().parents[1],
            Path(netsec_agent_framework.__file__).resolve().parents[1],
            Path(netsec_runtime_v3_contracts.__file__).resolve().parents[1],
        )
        environment = dict(os.environ)
        existing_paths = environment.get("PYTHONPATH", "")
        environment["PYTHONPATH"] = os.pathsep.join(
            dict.fromkeys(
                (
                    *(str(path) for path in python_paths),
                    *((existing_paths,) if existing_paths else ()),
                )
            )
        )
        process = subprocess.Popen(
            command,
            cwd=challenge.base_dir,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + challenge.config.limits.wall_time_seconds
        forced_status: RunStatus | None = None
        forced_reason: TerminationReason | None = None
        while process.poll() is None:
            if cancel_event.is_set():
                forced_status = RunStatus.CANCELLED
                forced_reason = TerminationReason.CANCELLED
                break
            if time.monotonic() >= deadline:
                forced_status = RunStatus.FAILED
                forced_reason = TerminationReason.DEADLINE_EXCEEDED
                break
            time.sleep(0.05)
        if forced_status is not None:
            process.kill()
        stdout, stderr = process.communicate()
        database_path = (
            challenge.base_dir / challenge.config.paths.database
        ).resolve()
        artifact_dir = (
            challenge.base_dir / challenge.config.paths.artifacts
        ).resolve()
        result_path = artifact_dir / "result.json"
        report_path = artifact_dir / "report.md"
        if forced_status is not None:
            return HeadlessResult(
                run_id=challenge.config.run_id,
                status=forced_status,
                reason=forced_reason or TerminationReason.PLATFORM_FAILED,
                exit_code=20,
                database_path=str(database_path),
                result_path=str(result_path),
                report_path=str(report_path),
                report_status="failed"
                if forced_status == RunStatus.FAILED
                else "pending",
            )
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise HeadlessInfrastructureError(
                "headless subprocess returned invalid JSON: "
                f"{stdout[-500:]}; stderr={stderr[-500:]}"
            ) from exc
        return HeadlessResult(
            run_id=str(payload["run_id"]),
            status=RunStatus(str(payload["status"])),
            reason=TerminationReason(str(payload["reason"])),
            exit_code=int(payload["exit_code"]),
            database_path=str(payload["database_path"]),
            result_path=str(payload["result_path"]),
            report_path=str(payload["report_path"]),
            report_status=str(payload["report_status"]),
            answer=str(payload.get("answer") or ""),
        )


class ChallengeSessionManager:
    """Bounded multi-session scheduler with isolated durable session manifests."""

    def __init__(
        self,
        root: str | Path,
        *,
        max_workers: int = 2,
        runner: Any | None = None,
        provider_builder: Any = build_provider_bundle,
        recover_on_start: bool = True,
    ) -> None:
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        if runner is not None:
            self.runner = runner
        elif provider_builder is build_provider_bundle:
            self.runner = SubprocessHeadlessRunner()
        else:
            self.runner = HeadlessRunner()
        self.provider_builder = provider_builder
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)),
            thread_name_prefix="runtime-v3-session",
        )
        self._lock = threading.RLock()
        self._records: dict[str, ChallengeSessionRecord] = {}
        self._futures: dict[str, Future[ChallengeSessionRecord]] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._loaded: dict[str, LoadedHeadlessChallenge] = {}
        self._started_monotonic: dict[str, float] = {}
        if recover_on_start:
            self.recover_sessions()

    def _session_dir(self, session_id: str) -> Path:
        if not _SAFE_SESSION_ID.fullmatch(session_id):
            raise ValueError("invalid ChallengeSession id")
        return self.root / session_id

    def _manifest_path(self, session_id: str) -> Path:
        return self._session_dir(session_id) / "session.json"

    @staticmethod
    def _write_record(record: ChallengeSessionRecord, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".json.tmp")
        temporary.write_text(
            json.dumps(record.model_dump(mode="json"), ensure_ascii=False, indent=2)
            + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, path)

    def _update(
        self,
        session_id: str,
        *,
        status: SessionStatus | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> ChallengeSessionRecord:
        with self._lock:
            current = self._records[session_id]
            updated = current.model_copy(
                update={
                    "status": status or current.status,
                    "result": current.result if result is None else result,
                    "error": current.error if error is None else error,
                    "updated_at": _now(),
                }
            )
            self._records[session_id] = updated
            self._write_record(updated, self._manifest_path(session_id))
        return updated

    def _isolated_challenge(
        self,
        loaded: LoadedHeadlessChallenge,
        session_dir: Path,
    ) -> LoadedHeadlessChallenge:
        paths = PathConfig(
            database="state/runtime-v3.sqlite3",
            artifacts="artifacts",
            workspace="workspace",
        )
        return LoadedHeadlessChallenge(
            config=loaded.config.model_copy(update={"paths": paths}),
            base_dir=session_dir,
            secret_values=loaded.secret_values,
            source_path=loaded.source_path,
        )

    def submit(
        self,
        source_path: str | Path,
        *,
        session_id: str = "",
        retention: SessionRetention | None = None,
        resume: bool = False,
        workspace_seed: Mapping[str, str | Path] | None = None,
    ) -> ChallengeSessionRecord:
        source = Path(source_path).expanduser().resolve()
        loaded = load_challenge(source)
        challenge_id = loaded.config.task.adapter_id or loaded.config.run_id
        chosen_id = session_id or f"{loaded.config.run_id}-{uuid.uuid4().hex[:8]}"
        session_dir = self._session_dir(chosen_id)
        manifest = self._manifest_path(chosen_id)
        with self._lock:
            if chosen_id in self._futures and not resume:
                return self._records[chosen_id]
        if manifest.exists() and not resume:
            raise FileExistsError(f"ChallengeSession already exists: {chosen_id}")
        session_dir.mkdir(parents=True, exist_ok=True)
        existing = self._read_record(manifest) if resume and manifest.exists() else None
        timestamp = _now()
        seed_values = (
            {
                str(relative): str(Path(source).expanduser().resolve())
                for relative, source in workspace_seed.items()
            }
            if workspace_seed is not None
            else (existing.workspace_seed if existing is not None else {})
        )
        record = ChallengeSessionRecord(
            session_id=chosen_id,
            challenge_id=challenge_id,
            source_path=str(source),
            status=SessionStatus.QUEUED,
            isolation_root=str(session_dir),
            retention=(
                retention
                or (existing.retention if existing is not None else SessionRetention())
            ),
            created_at=existing.created_at if existing is not None else timestamp,
            updated_at=timestamp,
            workspace_seed=seed_values,
        )
        cancel_event = threading.Event()
        isolated = self._isolated_challenge(loaded, session_dir)
        with self._lock:
            self._records[chosen_id] = record
            self._loaded[chosen_id] = isolated
            self._cancel_events[chosen_id] = cancel_event
            self._write_record(record, manifest)
            self._futures[chosen_id] = self._executor.submit(
                self._run_session,
                chosen_id,
                cancel_event,
            )
        return record

    def _run_session(
        self,
        session_id: str,
        cancel_event: threading.Event,
    ) -> ChallengeSessionRecord:
        self._update(session_id, status=SessionStatus.RUNNING, error="")
        with self._lock:
            loaded = self._loaded[session_id]
            current = self._records[session_id]
            retention = current.retention
            workspace_seed = dict(current.workspace_seed)
            started = time.monotonic()
            self._started_monotonic[session_id] = started
        try:
            self._seed_workspace(session_id, workspace_seed)
            result = self.runner.run(
                loaded,
                provider_builder=self.provider_builder,
                cancel_event=cancel_event,
            )
        except (HeadlessInfrastructureError, HeadlessPersistenceError) as exc:
            self._cleanup_terminal(session_id, retention=retention)
            return self._update(
                session_id,
                status=SessionStatus.FAILED,
                error=f"{type(exc).__name__}: {exc}",
            )
        except Exception as exc:  # noqa: BLE001 - session boundary records truthfully
            self._cleanup_terminal(session_id, retention=retention)
            return self._update(
                session_id,
                status=SessionStatus.FAILED,
                error=f"{type(exc).__name__}: {exc}",
            )
        status = self._status_for_result(result)
        elapsed = time.monotonic() - started
        error = ""
        if (
            elapsed >= loaded.config.limits.wall_time_seconds
            and status is not SessionStatus.CANCELLED
        ):
            status = SessionStatus.FAILED
            error = (
                "ChallengeSession deadline exceeded: "
                f"{elapsed:.3f}s >= {loaded.config.limits.wall_time_seconds}s"
            )
        self._cleanup_terminal(session_id, retention=retention)
        return self._update(
            session_id,
            status=status,
            result={
                "run_id": result.run_id,
                "run_status": result.status.value,
                "run_reason": result.reason.value,
                "exit_code": result.exit_code,
                "database_path": result.database_path,
                "result_path": result.result_path,
                "report_path": result.report_path,
                "report_status": result.report_status,
                "answer": result.answer,
            },
            error=error,
        )

    @staticmethod
    def _status_for_result(result: HeadlessResult) -> SessionStatus:
        if result.exit_code == 0:
            return SessionStatus.SUCCEEDED
        if result.status.value == "cancelled":
            return SessionStatus.CANCELLED
        if result.exit_code == 10:
            return SessionStatus.PARTIAL
        return SessionStatus.FAILED

    def _cleanup_terminal(
        self,
        session_id: str,
        *,
        retention: SessionRetention,
    ) -> None:
        session_dir = self._session_dir(session_id)
        if not retention.keep_workspace_on_terminal:
            shutil.rmtree(session_dir / "workspace", ignore_errors=True)
        if not retention.keep_artifacts_on_terminal:
            shutil.rmtree(session_dir / "artifacts", ignore_errors=True)
        if not retention.keep_database_on_terminal:
            shutil.rmtree(session_dir / "state", ignore_errors=True)

    def _seed_workspace(
        self,
        session_id: str,
        workspace_seed: Mapping[str, str],
    ) -> None:
        if not workspace_seed:
            return
        workspace = self._session_dir(session_id) / "workspace"
        workspace.mkdir(parents=True, exist_ok=True)
        root = workspace.resolve()
        for relative, source_value in workspace_seed.items():
            relative_path = Path(relative)
            if relative_path.is_absolute() or ".." in relative_path.parts:
                raise HeadlessInfrastructureError(
                    f"unsafe workspace seed path: {relative}"
                )
            source = Path(source_value)
            if not source.is_file():
                raise HeadlessInfrastructureError(
                    f"workspace seed source is unavailable: {source}"
                )
            destination = (workspace / relative_path).resolve()
            if not destination.is_relative_to(root):
                raise HeadlessInfrastructureError(
                    f"workspace seed escapes session root: {relative}"
                )
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)

    def cancel(self, session_id: str) -> ChallengeSessionRecord:
        with self._lock:
            if session_id not in self._records:
                record = self._read_record(self._manifest_path(session_id))
                self._records[session_id] = record
            current = self._records[session_id]
            if current.status in TERMINAL_SESSION_STATUSES:
                return current
            event = self._cancel_events.setdefault(session_id, threading.Event())
            event.set()
            future = self._futures.get(session_id)
            if future is not None and future.cancel():
                return self._update(session_id, status=SessionStatus.CANCELLED)
        return self._update(session_id, status=SessionStatus.CANCELLING)

    def wait(
        self,
        session_id: str,
        timeout: float | None = None,
    ) -> ChallengeSessionRecord:
        with self._lock:
            future = self._futures.get(session_id)
        if future is not None:
            future.result(timeout=timeout)
        with self._lock:
            return self._records[session_id]

    def get(self, session_id: str) -> ChallengeSessionRecord:
        with self._lock:
            record = self._records.get(session_id)
        if record is not None:
            return record
        record = self._read_record(self._manifest_path(session_id))
        with self._lock:
            self._records[session_id] = record
        return record

    def records(self) -> tuple[ChallengeSessionRecord, ...]:
        records: list[ChallengeSessionRecord] = []
        for path in sorted(self.root.glob("*/session.json")):
            try:
                records.append(self._read_record(path))
            except (OSError, ValueError):
                continue
        return tuple(records)

    def recover_sessions(self) -> tuple[str, ...]:
        recovered: list[str] = []
        for record in self.records():
            if record.status in TERMINAL_SESSION_STATUSES:
                continue
            if record.status == SessionStatus.CANCELLING:
                self._records[record.session_id] = record
                self._update(
                    record.session_id,
                    status=SessionStatus.CANCELLED,
                    error="cancellation was committed before process restart",
                )
                continue
            source = Path(record.source_path)
            if not source.is_file():
                self._records[record.session_id] = record
                self._update(
                    record.session_id,
                    status=SessionStatus.FAILED,
                    error=f"recovery source is unavailable: {source}",
                )
                continue
            with self._lock:
                if record.session_id in self._futures:
                    continue
            self.submit(
                source,
                session_id=record.session_id,
                retention=record.retention,
                resume=True,
            )
            recovered.append(record.session_id)
        return tuple(recovered)

    @staticmethod
    def _read_record(path: Path) -> ChallengeSessionRecord:
        payload = json.loads(path.read_text(encoding="utf-8"))
        record = ChallengeSessionRecord.model_validate(payload)
        if record.schema_version != SESSION_SCHEMA_VERSION:
            raise ValueError("unsupported ChallengeSession manifest schema")
        return record

    def close(self, *, wait: bool = True) -> None:
        for event in tuple(self._cancel_events.values()):
            event.set()
        self._executor.shutdown(wait=wait, cancel_futures=False)

    def __enter__(self) -> ChallengeSessionManager:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
