from __future__ import annotations

import re
import os
import signal
import subprocess
import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping, Protocol

from pydantic import BaseModel, ConfigDict, Field

from agent.storage.session import SessionStore
from netsec_v2_contracts import ContractViolation, HostRunRecord, HostRunStatus
from netsec_host_agent_adapter import build_v1_resume_invocation

from .agent_actions import append_host_run_action_candidates
from .host_evidence import build_host_run_recovery_response, sync_host_run_evidence
from .store import ControlPlaneStore

HOST_EVIDENCE_SYNC_FAILED_EVENT = "host_run.evidence_sync_failed"
HOST_EVIDENCE_SYNC_SKIPPED_EVENT = "host_run.evidence_sync_skipped"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class HostRunExecutionPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    repo_root: Path = Field(default_factory=lambda: Path(__file__).resolve().parents[3])
    runtime_root: Path = Field(default_factory=lambda: Path(__file__).resolve().parents[3] / "runtime" / "host-runs")
    allowed_binaries: tuple[str, ...] = Field(default_factory=lambda: ("python", "python3", Path(sys.executable).name))
    allow_execute_flags: bool = False


class HostRunLaunchResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    status: HostRunStatus
    process_id: int | None = Field(default=None, ge=1)
    exit_code: int | None = None
    log_artifact_uri: str | None = None
    message: str | None = None


@dataclass(frozen=True)
class HostRunLaunch:
    result: HostRunLaunchResult
    process: subprocess.Popen | None = None


class HostRunExecutor(Protocol):
    def start(self, record: HostRunRecord) -> HostRunLaunch: ...


class LocalHostRunExecutor:
    """Start prepared V1 Host Agent commands without invoking a shell."""

    def __init__(
        self,
        policy: HostRunExecutionPolicy | None = None,
        *,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
    ) -> None:
        self.policy = policy or HostRunExecutionPolicy()
        self.env_provider = env_provider

    def start(self, record: HostRunRecord) -> HostRunLaunch:
        violation = self._validate_command(record.invocation_command)
        log_dir = self._log_dir(record.run_id)
        log_uri = str(log_dir)
        if violation:
            self._write_scheduler_log(log_dir, violation)
            return HostRunLaunch(
                result=HostRunLaunchResult(
                    status=HostRunStatus.FAILED,
                    exit_code=126,
                    log_artifact_uri=log_uri,
                    message=violation,
                )
            )
        log_dir.mkdir(parents=True, exist_ok=True)
        stdout_path = log_dir / "stdout.log"
        stderr_path = log_dir / "stderr.log"
        with stdout_path.open("a", encoding="utf-8") as stdout_file, stderr_path.open("a", encoding="utf-8") as stderr_file:
            try:
                process = subprocess.Popen(
                    list(record.invocation_command),
                    cwd=self.policy.repo_root,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    env=self._environment(),
                    shell=False,
                )
            except FileNotFoundError as exc:
                return HostRunLaunch(
                    result=HostRunLaunchResult(
                        status=HostRunStatus.FAILED,
                        exit_code=127,
                        log_artifact_uri=log_uri,
                        message=str(exc),
                    )
                )
        return HostRunLaunch(
            result=HostRunLaunchResult(
                status=HostRunStatus.RUNNING,
                process_id=process.pid,
                log_artifact_uri=log_uri,
                message="Host Agent process started",
            ),
            process=process,
        )

    def _validate_command(self, command: tuple[str, ...]) -> str | None:
        if not command:
            return "host run command is empty"
        binary = Path(command[0]).name
        if command[0] not in self.policy.allowed_binaries and binary not in self.policy.allowed_binaries:
            return f"binary {command[0]!r} is not allowed for Host run execution"
        if "present" in command:
            return "legacy present entrypoint cannot be started from V2 Host scheduler"
        if "run" not in command and not ("runs" in command and "resume" in command):
            return "Host scheduler can only start the V1 run or resume entrypoint"
        forbidden_flags = {"--execute", "--confirmed"}
        matched_flags = sorted(forbidden_flags & set(command))
        if matched_flags and not self.policy.allow_execute_flags:
            return f"high-risk execution flags require a dedicated Human Gate: {', '.join(matched_flags)}"
        return None

    def _log_dir(self, run_id: str) -> Path:
        return self.policy.runtime_root / safe_host_run_id(run_id)

    def _environment(self) -> Mapping[str, str] | None:
        if self.env_provider is None:
            return None
        env = dict(os.environ)
        env.update(self.env_provider())
        return env

    def _write_scheduler_log(self, log_dir: Path, message: str) -> None:
        log_dir.mkdir(parents=True, exist_ok=True)
        scheduler_log = log_dir / "scheduler.log"
        scheduler_log.write_text(message + "\n", encoding="utf-8")


class HostRunScheduler:
    def __init__(
        self,
        store: ControlPlaneStore,
        *,
        executor: HostRunExecutor | None = None,
        process_terminator: Callable[[int], str] | None = None,
    ) -> None:
        self.store = store
        self.executor = executor or LocalHostRunExecutor()
        self.process_terminator = process_terminator or terminate_process_id

    def prepare_resume_host_run(
        self,
        engagement_id: str,
        run_id: str,
        *,
        checkpoint: str | None = None,
        actor: str = "operator",
    ) -> HostRunRecord:
        record = self.store.get_host_run(engagement_id, run_id)
        if record.status is HostRunStatus.RUNNING:
            raise ContractViolation(f"host run {run_id} is currently running and cannot be resumed yet")
        session = self._session_for(record.run_id, record.log_artifact_uri)
        selected_checkpoint = self._select_checkpoint(session, checkpoint)
        invocation = build_v1_resume_invocation(
            record.handoff,
            checkpoint=selected_checkpoint,
            base_command=record.invocation_command,
        )
        now = utc_now()
        updated = record.model_copy(
            update={
                "status": HostRunStatus.PREPARED,
                "execution_requested": False,
                "process_id": None,
                "log_artifact_uri": self._log_uri(record.run_id, record.log_artifact_uri),
                "last_message": f"Resume prepared from {selected_checkpoint or 'latest checkpoint'}",
                "exit_code": None,
                "started_at": None,
                "completed_at": None,
                "updated_at": now,
                "invocation_command": invocation.command,
            }
        )
        return self.store.update_host_run(
            updated,
            actor=actor,
            event_type="host_run.resume_prepared",
            payload={
                "checkpoint": selected_checkpoint or "latest",
                "resume_ready": True,
                "previous_status": record.status.value,
                "previous_exit_code": record.exit_code,
                "invocation_command": list(invocation.command),
            },
        )

    def start_host_run(self, engagement_id: str, run_id: str, *, actor: str = "operator") -> HostRunRecord:
        record = self.store.get_host_run(engagement_id, run_id)
        if record.status is not HostRunStatus.PREPARED:
            raise ContractViolation(f"host run {run_id} cannot be started from status {record.status.value}")
        launch = self.executor.start(record)
        now = utc_now()
        updated = record.model_copy(
            update={
                "status": launch.result.status,
                "execution_requested": True,
                "process_id": launch.result.process_id,
                "log_artifact_uri": launch.result.log_artifact_uri,
                "last_message": launch.result.message,
                "exit_code": launch.result.exit_code,
                "started_at": now if launch.result.status is HostRunStatus.RUNNING else None,
                "completed_at": now if _is_terminal(launch.result.status) else None,
                "updated_at": now,
            }
        )
        event_type = "host_run.started" if launch.result.status is HostRunStatus.RUNNING else "host_run.completed"
        saved = self.store.update_host_run(
            updated,
            actor=actor,
            event_type=event_type,
            payload={"log_artifact_uri": launch.result.log_artifact_uri},
        )
        if _is_terminal(launch.result.status):
            self._sync_host_evidence_if_available(saved.engagement_id, saved.run_id, actor=actor)
        if launch.process is not None:
            self._watch_process(saved.engagement_id, saved.run_id, launch.process, actor=actor)
        return saved

    def cancel_host_run(
        self,
        engagement_id: str,
        run_id: str,
        *,
        actor: str = "operator",
        reason: str = "operator cancelled Host run",
        terminate_process: bool = True,
    ) -> HostRunRecord:
        record = self.store.get_host_run(engagement_id, run_id)
        if _is_terminal(record.status):
            raise ContractViolation(f"host run {run_id} is already terminal: {record.status.value}")
        termination_message = ""
        if record.status is HostRunStatus.RUNNING and terminate_process and record.process_id:
            termination_message = self.process_terminator(record.process_id)
        now = utc_now()
        updated = record.model_copy(
            update={
                "status": HostRunStatus.CANCELLED,
                "last_message": (
                    f"Host run cancelled by {actor}: {reason}"
                    + (f" ({termination_message})" if termination_message else "")
                ),
                "completed_at": now,
                "updated_at": now,
            }
        )
        saved = self.store.update_host_run(
            updated,
            actor=actor,
            event_type="host_run.cancelled",
            payload={
                "reason": reason,
                "previous_status": record.status.value,
                "terminate_process": terminate_process,
                "process_id": record.process_id,
                "termination_message": termination_message,
            },
        )
        self._sync_host_evidence_if_available(engagement_id, run_id, actor=actor)
        return saved

    def _session_for(self, run_id: str, log_artifact_uri: str | None = None) -> SessionStore:
        if log_artifact_uri:
            run_dir = Path(log_artifact_uri)
            if run_dir.is_file():
                run_dir = run_dir.parent
        else:
            run_dir = self.policy_runtime_root() / run_id
        return SessionStore.open_existing(run_dir, run_id)

    def _select_checkpoint(self, session: SessionStore, checkpoint: str | None) -> str | None:
        if checkpoint in (None, ""):
            latest = session.load_latest_checkpoint()
            if latest is None:
                raise ContractViolation("no checkpoint is available to resume from")
            return str(latest.get("checkpoint_id") or latest.get("checkpoint_path") or "latest.json")
        selected = session.load_checkpoint(checkpoint)
        if selected is None:
            raise ContractViolation(f"unknown checkpoint {checkpoint}")
        return str(selected.get("checkpoint_id") or selected.get("checkpoint_path") or checkpoint)

    def _log_uri(self, run_id: str, existing: str | None = None) -> str:
        return existing or str(self.policy_runtime_root() / run_id)

    def policy_runtime_root(self) -> Path:
        if isinstance(self.executor, LocalHostRunExecutor):
            return self.executor.policy.runtime_root
        return HostRunExecutionPolicy().runtime_root

    def agent_context_file_path(self, run_id: str) -> Path:
        return self.policy_runtime_root() / safe_host_run_id(run_id) / "v2-agent-context.json"

    def _watch_process(
        self,
        engagement_id: str,
        run_id: str,
        process: subprocess.Popen,
        *,
        actor: str,
    ) -> None:
        thread = threading.Thread(
            target=self._wait_and_record_completion,
            args=(engagement_id, run_id, process, actor),
            daemon=True,
            name=f"netsec-host-run-{run_id}",
        )
        thread.start()

    def _wait_and_record_completion(
        self,
        engagement_id: str,
        run_id: str,
        process: subprocess.Popen,
        actor: str,
    ) -> None:
        exit_code = process.wait()
        now = utc_now()
        current = self.store.get_host_run(engagement_id, run_id)
        if current.status is HostRunStatus.CANCELLED:
            self.store.append_event(
                engagement_id,
                event_type="host_run.cancelled_process_exited",
                actor=actor,
                run_id=run_id,
                mission_id=current.mission_id,
                conversation_id=current.conversation_id,
                graph_run_id=current.graph_run_id,
                payload={
                    "run_id": run_id,
                    "exit_code": exit_code,
                    "status": current.status.value,
                    "message": "Host Agent process exited after cancellation; terminal cancelled status preserved.",
                },
            )
            self._sync_host_evidence_if_available(engagement_id, run_id, actor=actor)
            return
        status = HostRunStatus.SUCCEEDED if exit_code == 0 else HostRunStatus.FAILED
        error_summary = self._stderr_tail(current.log_artifact_uri) if status is HostRunStatus.FAILED else ""
        updated = current.model_copy(
            update={
                "status": status,
                "exit_code": exit_code,
                "last_message": (
                    f"Host Agent failed: {error_summary}"
                    if error_summary
                    else f"Host Agent process exited with {exit_code}"
                ),
                "completed_at": now,
                "updated_at": now,
            }
        )
        self.store.update_host_run(
            updated,
            actor=actor,
            event_type="host_run.completed",
            payload={"exit_code": exit_code, "error_summary": error_summary},
        )
        self._sync_host_evidence_if_available(engagement_id, run_id, actor=actor)

    @staticmethod
    def _stderr_tail(log_artifact_uri: str | None, *, max_chars: int = 700) -> str:
        if not log_artifact_uri:
            return ""
        stderr_path = Path(log_artifact_uri) / "stderr.log"
        try:
            lines = [line.strip() for line in stderr_path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
        except OSError:
            return ""
        if not lines:
            return ""
        return " | ".join(lines[-4:])[-max_chars:]

    def _sync_host_evidence_if_available(self, engagement_id: str, run_id: str, *, actor: str) -> None:
        current = self.store.get_host_run(engagement_id, run_id)
        if not current.log_artifact_uri:
            event = self.store.append_event(
                engagement_id,
                event_type=HOST_EVIDENCE_SYNC_SKIPPED_EVENT,
                actor=actor,
                run_id=run_id,
                mission_id=current.mission_id,
                conversation_id=current.conversation_id,
                graph_run_id=current.graph_run_id,
                payload={
                    "run_id": run_id,
                    "reason": "host run does not expose a log_artifact_uri",
                    "status": current.status.value,
                },
            )
            append_host_run_action_candidates(
                self.store,
                engagement_id,
                current,
                actor=actor,
                evidence_sync_event=event,
            )
            return
        recovery = None
        try:
            recovery = build_host_run_recovery_response(engagement_id, current)
            sync_response = sync_host_run_evidence(self.store, engagement_id, current, actor=actor, recovery=recovery)
            append_host_run_action_candidates(
                self.store,
                engagement_id,
                current,
                actor=actor,
                recovery=recovery,
                evidence_sync_event=sync_response.event,
            )
        except (FileNotFoundError, OSError, ValueError) as exc:
            event = self.store.append_event(
                engagement_id,
                event_type=HOST_EVIDENCE_SYNC_FAILED_EVENT,
                actor=actor,
                run_id=run_id,
                mission_id=current.mission_id,
                conversation_id=current.conversation_id,
                graph_run_id=current.graph_run_id,
                payload={
                    "run_id": run_id,
                    "reason": str(exc),
                    "log_artifact_uri": current.log_artifact_uri,
                    "status": current.status.value,
                },
            )
            append_host_run_action_candidates(
                self.store,
                engagement_id,
                current,
                actor=actor,
                recovery=recovery,
                evidence_sync_event=event,
            )
            return


def _is_terminal(status: HostRunStatus) -> bool:
    return status in {HostRunStatus.SUCCEEDED, HostRunStatus.FAILED, HostRunStatus.CANCELLED}


def terminate_process_id(process_id: int) -> str:
    try:
        os.kill(process_id, signal.SIGTERM)
    except ProcessLookupError:
        return "process was already absent"
    except PermissionError as exc:
        raise ContractViolation(f"permission denied terminating Host run process {process_id}") from exc
    except OSError as exc:
        raise ContractViolation(f"failed to terminate Host run process {process_id}: {exc}") from exc
    return f"sent SIGTERM to process {process_id}"


def safe_host_run_id(run_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", run_id).strip("-") or "host-run"
