"""Headless ChallengeSession lifecycle over the Runtime V3 kernel."""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from .challenge_process_runner import (
    SubprocessHeadlessRunner as SubprocessHeadlessRunner,
)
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
from .headless_budget import persisted_budget_state
from .headless_controls import request_control
from .challenge_session_models import (
    SESSION_SCHEMA_VERSION,
    TERMINAL_SESSION_STATUSES,
    ChallengeSessionRecord,
    SessionRetention,
    SessionStatus,
)

__all__ = [
    "ChallengeSessionManager",
    "ChallengeSessionRecord",
    "SessionRetention",
    "SessionStatus",
    "SubprocessHeadlessRunner",
]


_SAFE_SESSION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _deadline_after(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=int(seconds))).isoformat()


def _parse_timestamp(value: str) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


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
        temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        temporary.write_text(
            json.dumps(record.model_dump(mode="json"), ensure_ascii=False, indent=2)
            + "\n",
            encoding="utf-8",
        )
        for attempt in range(5):
            try:
                os.replace(temporary, path)
                return
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.02)

    def _update(
        self,
        session_id: str,
        *,
        status: SessionStatus | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        wall_deadline_at: str | None = None,
        paused_at: str | None = None,
        compensate_paused_wall_time: bool | None = None,
    ) -> ChallengeSessionRecord:
        with self._lock:
            current = self._records[session_id]
            changes: dict[str, Any] = {
                "status": status or current.status,
                "result": current.result if result is None else result,
                "error": current.error if error is None else error,
                "updated_at": _now(),
            }
            if wall_deadline_at is not None:
                changes["wall_deadline_at"] = wall_deadline_at
            if paused_at is not None:
                changes["paused_at"] = paused_at
            if compensate_paused_wall_time is not None:
                changes["compensate_paused_wall_time"] = compensate_paused_wall_time
            updated = current.model_copy(
                update=changes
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
        limit_overrides: Mapping[str, Any] | None = None,
    ) -> ChallengeSessionRecord:
        source = Path(source_path).expanduser().resolve()
        loaded = load_challenge(source)
        if limit_overrides:
            overrides: dict[str, int | float] = {}
            for key in (
                "max_steps",
                "wall_time_seconds",
                "max_cost_usd",
                "max_uncached_tokens",
                "max_total_tokens",
                "max_tool_calls",
            ):
                raw = limit_overrides.get(key)
                if raw is None:
                    continue
                if key == "max_cost_usd":
                    parsed = float(raw)
                    if not math.isfinite(parsed) or parsed <= 0:
                        raise ValueError(f"{key} must be a positive finite number")
                    overrides[key] = round(parsed, 6)
                else:
                    parsed_int = int(raw)
                    if parsed_int <= 0:
                        raise ValueError(f"{key} must be positive")
                    overrides[key] = parsed_int
            if overrides:
                loaded = LoadedHeadlessChallenge(
                    config=loaded.config.model_copy(
                        update={
                            "limits": loaded.config.limits.model_copy(
                                update=overrides
                            )
                        }
                    ),
                    base_dir=loaded.base_dir,
                    secret_values=loaded.secret_values,
                    source_path=loaded.source_path,
                )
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
        wall_deadline_at = (
            existing.wall_deadline_at
            if existing is not None and existing.wall_deadline_at
            else _deadline_after(loaded.config.limits.wall_time_seconds)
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
            wall_deadline_at=wall_deadline_at,
            result=existing.result if existing is not None else {},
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
                resume,
            )
        return record

    def _run_session(
        self,
        session_id: str,
        cancel_event: threading.Event,
        resume: bool = False,
    ) -> ChallengeSessionRecord:
        self._update(session_id, status=SessionStatus.RUNNING, error="")
        with self._lock:
            loaded = self._loaded[session_id]
            current = self._records[session_id]
            retention = current.retention
            workspace_seed = dict(current.workspace_seed)
            deadline = _parse_timestamp(current.wall_deadline_at)
            if deadline is None:
                deadline = datetime.now(timezone.utc) + timedelta(
                    seconds=loaded.config.limits.wall_time_seconds
                )
                current = current.model_copy(
                    update={"wall_deadline_at": deadline.isoformat()}
                )
                self._records[session_id] = current
                self._write_record(current, self._manifest_path(session_id))
        remaining = (
            deadline - datetime.now(timezone.utc)
        ).total_seconds()
        if remaining <= 0:
            self._cleanup_terminal(session_id, retention=retention)
            failed_result = dict(current.result)
            failed_result.update(
                {
                    "run_status": "failed",
                    "run_reason": "deadline_exceeded",
                    "exit_code": 20,
                }
            )
            return self._update(
                session_id,
                status=SessionStatus.FAILED,
                result=failed_result,
                error=(
                    "ChallengeSession deadline exceeded before resume: "
                    f"{current.wall_deadline_at}"
                ),
            )
        effective_loaded = LoadedHeadlessChallenge(
            config=loaded.config.model_copy(
                update={
                    "limits": loaded.config.limits.model_copy(
                        update={
                            "wall_time_seconds": max(1, math.ceil(remaining)),
                        }
                    )
                }
            ),
            base_dir=loaded.base_dir,
            secret_values=loaded.secret_values,
            source_path=loaded.source_path,
        )
        try:
            self._seed_workspace(
                session_id,
                workspace_seed,
                overwrite=not resume,
            )
            database_path = (
                self._session_dir(session_id) / loaded.config.paths.database
            ).resolve()
            run_resume = bool(resume and database_path.is_file())
            result = self.runner.run(
                effective_loaded,
                provider_builder=self.provider_builder,
                cancel_event=cancel_event,
                resume=run_resume,
            )
        except (HeadlessInfrastructureError, HeadlessPersistenceError) as exc:
            self._cleanup_terminal(session_id, retention=retention)
            failed_result = dict(current.result)
            failed_result.update(
                {
                    "run_status": "failed",
                    "run_reason": "platform_failed",
                    "exit_code": 20,
                }
            )
            return self._update(
                session_id,
                status=SessionStatus.FAILED,
                result=failed_result,
                error=f"{type(exc).__name__}: {exc}",
                paused_at="",
                compensate_paused_wall_time=False,
            )
        except Exception as exc:  # noqa: BLE001 - session boundary records truthfully
            self._cleanup_terminal(session_id, retention=retention)
            failed_result = dict(current.result)
            failed_result.update(
                {
                    "run_status": "failed",
                    "run_reason": "platform_failed",
                    "exit_code": 20,
                }
            )
            return self._update(
                session_id,
                status=SessionStatus.FAILED,
                result=failed_result,
                error=f"{type(exc).__name__}: {exc}",
                paused_at="",
                compensate_paused_wall_time=False,
            )
        status = self._status_for_result(result)
        error = ""
        result_run_status = result.status.value
        result_run_reason = result.reason.value
        result_exit_code = result.exit_code
        if (
            datetime.now(timezone.utc) >= deadline
            and status is not SessionStatus.CANCELLED
        ):
            status = SessionStatus.FAILED
            result_run_status = "failed"
            result_run_reason = "deadline_exceeded"
            result_exit_code = 20
            error = (
                "ChallengeSession deadline exceeded: "
                f"deadline {current.wall_deadline_at} elapsed"
            )
        resumable_budget_partial = (
            status is SessionStatus.PARTIAL
            and result_run_reason == "budget_exhausted"
        )
        if status is not SessionStatus.PAUSED and not resumable_budget_partial:
            self._cleanup_terminal(session_id, retention=retention)
            paused_at = ""
            compensate_paused_wall_time = False
        elif resumable_budget_partial:
            paused_at = ""
            compensate_paused_wall_time = False
        else:
            with self._lock:
                latest = self._records.get(session_id, current)
            compensate_paused_wall_time = bool(latest.compensate_paused_wall_time)
            paused_at = _now()
        return self._update(
            session_id,
            status=status,
            result={
                "run_id": result.run_id,
                "run_status": result_run_status,
                "run_reason": result_run_reason,
                "exit_code": result_exit_code,
                "database_path": result.database_path,
                "result_path": result.result_path,
                "report_path": result.report_path,
                "report_status": result.report_status,
                "answer": result.answer,
            },
            error=error,
            paused_at=paused_at,
            compensate_paused_wall_time=compensate_paused_wall_time,
        )

    @staticmethod
    def _status_for_result(result: HeadlessResult) -> SessionStatus:
        if result.status.value == "paused":
            return SessionStatus.PAUSED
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

    def finalize_budget_partial(self, session_id: str) -> ChallengeSessionRecord:
        """Apply normal terminal retention after continuation is no longer possible."""

        current = self.get(session_id)
        if (
            current.status is SessionStatus.PARTIAL
            and str(current.result.get("run_reason") or "") == "budget_exhausted"
        ):
            self._cleanup_terminal(
                session_id,
                retention=current.retention,
            )
        return current

    def _seed_workspace(
        self,
        session_id: str,
        workspace_seed: Mapping[str, str],
        *,
        overwrite: bool = True,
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
            if not overwrite and destination.exists():
                continue
            shutil.copy2(source, destination)

    def cancel(self, session_id: str) -> ChallengeSessionRecord:
        with self._lock:
            if session_id not in self._records:
                record = self._read_record(self._manifest_path(session_id))
                self._records[session_id] = record
            current = self._records[session_id]
            if current.status in TERMINAL_SESSION_STATUSES:
                return current
            if current.status == SessionStatus.PAUSED:
                self._cleanup_terminal(
                    session_id,
                    retention=current.retention,
                )
                return self._update(
                    session_id,
                    status=SessionStatus.CANCELLED,
                    paused_at="",
                    compensate_paused_wall_time=False,
                )
            event = self._cancel_events.setdefault(session_id, threading.Event())
            event.set()
            future = self._futures.get(session_id)
            if future is not None and future.cancel():
                return self._update(session_id, status=SessionStatus.CANCELLED)
        return self._update(session_id, status=SessionStatus.CANCELLING)

    def request_pause(
        self,
        session_id: str,
        *,
        compensate_wall_time: bool = False,
    ) -> ChallengeSessionRecord | None:
        """Ask an active session to pause at its next safe checkpoint."""

        with self._lock:
            current = self._records.get(session_id)
            if current is None:
                manifest = self._manifest_path(session_id)
                if not manifest.is_file():
                    return None
                current = self._read_record(manifest)
                self._records[session_id] = current
            if current.status not in {
                SessionStatus.QUEUED,
                SessionStatus.RUNNING,
            }:
                return current
            loaded = self._loaded.get(session_id)
            if loaded is None:
                source = Path(current.source_path)
                if not source.is_file():
                    return current
                loaded = self._isolated_challenge(
                    load_challenge(source),
                    self._session_dir(session_id),
                )
                self._loaded[session_id] = loaded
            if compensate_wall_time and not current.compensate_paused_wall_time:
                current = current.model_copy(
                    update={
                        "compensate_paused_wall_time": True,
                        "updated_at": _now(),
                    }
                )
                self._records[session_id] = current
                self._write_record(current, self._manifest_path(session_id))
            request_control(loaded, "pause")
            return current

    def enable_pause_compensation(self, session_id: str) -> ChallengeSessionRecord | None:
        """Treat the time spent in the current PAUSED state as inactive time."""

        with self._lock:
            current = self._records.get(session_id)
            if current is None:
                manifest = self._manifest_path(session_id)
                if not manifest.is_file():
                    return None
                current = self._read_record(manifest)
                self._records[session_id] = current
            if current.status != SessionStatus.PAUSED or not current.paused_at:
                return current
            if not current.compensate_paused_wall_time:
                current = current.model_copy(
                    update={
                        "compensate_paused_wall_time": True,
                        "updated_at": _now(),
                    }
                )
                self._records[session_id] = current
                self._write_record(current, self._manifest_path(session_id))
            return current

    def resume(self, session_id: str) -> ChallengeSessionRecord:
        with self._lock:
            current = self._records.get(session_id)
            if current is None:
                current = self._read_record(self._manifest_path(session_id))
                self._records[session_id] = current
            if current.status in TERMINAL_SESSION_STATUSES:
                raise ValueError(
                    f"terminal ChallengeSession cannot be resumed: {session_id}"
                )
            if current.status != SessionStatus.PAUSED:
                return current
            if current.compensate_paused_wall_time and current.paused_at:
                paused_at = _parse_timestamp(current.paused_at)
                deadline_at = _parse_timestamp(current.wall_deadline_at)
                if paused_at is not None and deadline_at is not None:
                    paused_seconds = max(
                        0.0,
                        (datetime.now(timezone.utc) - paused_at).total_seconds(),
                    )
                    current = current.model_copy(
                        update={
                            "wall_deadline_at": (
                                deadline_at + timedelta(seconds=paused_seconds)
                            ).isoformat(),
                            "paused_at": "",
                            "compensate_paused_wall_time": False,
                            "updated_at": _now(),
                        }
                    )
                    self._records[session_id] = current
                    self._write_record(current, self._manifest_path(session_id))
        return self._resume_record(current)

    def resume_for_budget(
        self,
        session_id: str,
        limit_overrides: Mapping[str, Any],
    ) -> ChallengeSessionRecord:
        """Resume one terminal budget-exhausted session with finite extensions."""

        with self._lock:
            current = self._records.get(session_id)
            if current is None:
                current = self._read_record(self._manifest_path(session_id))
                self._records[session_id] = current
        if (
            current.status is not SessionStatus.PARTIAL
            or str(current.result.get("run_reason") or "") != "budget_exhausted"
        ):
            raise ValueError(
                "only partial/budget_exhausted sessions can be resumed with more budget"
            )
        run_id = str(current.result.get("run_id") or "")
        database = (
            Path(current.isolation_root) / "state" / "runtime-v3.sqlite3"
        )
        state = persisted_budget_state(database, run_id)
        snapshot = state.get("snapshot") if isinstance(state, Mapping) else None
        run_snapshot = snapshot.get("run") if isinstance(snapshot, Mapping) else None
        current_limits = (
            run_snapshot.get("limits")
            if isinstance(run_snapshot, Mapping)
            else None
        )
        if not isinstance(current_limits, Mapping):
            raise ValueError("cannot read the persisted Run budget before continuation")
        increased = False
        for key in (
            "max_steps",
            "max_cost_usd",
            "max_uncached_tokens",
            "max_total_tokens",
            "max_tool_calls",
        ):
            raw = limit_overrides.get(key)
            if raw is None:
                continue
            current_value = float(current_limits.get(key) or 0.0)
            if current_value <= 0:
                raise ValueError(
                    f"cannot convert unlimited persisted budget field to finite: {key}"
                )
            new_value = float(raw)
            if new_value + 1e-12 < current_value:
                raise ValueError(
                    f"budget continuation cannot lower {key}: {new_value:g} < {current_value:g}"
                )
            if new_value > current_value + 1e-12:
                increased = True
        if not increased:
            raise ValueError("budget continuation must increase at least one finite limit")
        return self._resume_record(current, limit_overrides=limit_overrides)

    def _resume_record(
        self,
        current: ChallengeSessionRecord,
        *,
        limit_overrides: Mapping[str, Any] | None = None,
    ) -> ChallengeSessionRecord:
        source = Path(current.source_path)
        if not source.is_file():
            self._cleanup_terminal(
                current.session_id,
                retention=current.retention,
            )
            return self._update(
                current.session_id,
                status=SessionStatus.FAILED,
                error=f"resume source is unavailable: {source}",
            )
        return self.submit(
            source,
            session_id=current.session_id,
            retention=current.retention,
            resume=True,
            limit_overrides=limit_overrides,
        )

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
            if record.status in TERMINAL_SESSION_STATUSES or record.status == SessionStatus.PAUSED:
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
