from __future__ import annotations
from __future__ import annotations
from netsec_control_plane.event_emitter import emit_control_plane_event

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from collections.abc import Callable
from typing import Any, Protocol

from agent.storage.session import SessionStore

from pydantic import BaseModel, ConfigDict

from netsec_v2_contracts import ContractViolation, HostRunRecord, HostRunStatus

from netsec_control_plane.agent_runtime import (
    AgentRuntimeTaskReleaseRequest,
    run_owned_tasks,
    task_with_release,
)
from netsec_control_plane.store import ControlPlaneStore


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class HostRunLaunchResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    status: HostRunStatus
    process_id: int | None = None
    exit_code: int | None = None
    log_artifact_uri: str | None = None
    message: str | None = None


@dataclass(frozen=True)
class HostRunLaunch:
    result: HostRunLaunchResult


class HostRunExecutor(Protocol):
    def start(self, record: HostRunRecord) -> HostRunLaunch: ...


class GraphHostRunExecutor:
    """Activate an isolated Host Mission in the shared Agent runtime.

    Host execution is a LangGraph/Agent Worker concern.  The scheduler owns
    only durable product state and never launches a V1 CLI subprocess.
    """

    def __init__(self, runtime_root: Path | None = None) -> None:
        self.runtime_root = runtime_root or Path(__file__).resolve().parents[3] / "runtime" / "host-runs"

    def start(self, record: HostRunRecord) -> HostRunLaunch:
        run_dir = self.runtime_root / safe_host_run_id(record.run_id)
        run_dir.mkdir(parents=True, exist_ok=True)
        return HostRunLaunch(
            result=HostRunLaunchResult(
                status=HostRunStatus.RUNNING,
                log_artifact_uri=str(run_dir),
                message="Host Mission activated in the shared LangGraph Agent runtime",
            )
        )



def _normalize_resume_checkpoint_id(value: str) -> str:
    """Reduce a checkpoint path/URI to its durable LangGraph checkpoint id."""
    text = str(value or "").strip()
    if not text:
        return text
    lowered = text.lower()
    if lowered.startswith("langgraph://checkpoint/"):
        text = text[len("langgraph://checkpoint/") :]
        if text.lower().startswith("langgraph://checkpoint/"):
            text = text[len("langgraph://checkpoint/") :]
    if "/" in text or "\\" in text or lowered.endswith(".json"):
        stem = Path(text).stem
        if stem:
            return stem
    return text


class HostRunScheduler:
    """Durable lifecycle coordinator for Stage 2 Host Missions."""

    def __init__(
        self,
        store: ControlPlaneStore,
        *,
        executor: HostRunExecutor | None = None,
        process_terminator: Callable[[int], str] | None = None,
    ) -> None:
        self.store = store
        self.executor = executor or GraphHostRunExecutor()
        self.process_terminator = process_terminator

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
        available = tuple(
            dict.fromkeys(
                (
                    *self._graph_checkpoint_ids(engagement_id, run_id),
                    *self._session_checkpoint_ids(record),
                )
            )
        )
        selected_checkpoint = checkpoint or (available[-1] if available else record.resume_checkpoint_id)
        if not selected_checkpoint:
            raise ContractViolation("no durable LangGraph checkpoint is available to resume from")
        if checkpoint and available and checkpoint not in set(available):
            raise ContractViolation(f"unknown LangGraph checkpoint {checkpoint}")
        # resume_checkpoint_id is a LangGraph checkpoint id, not a filesystem
        # path/URI.  Recovery projections may hand us a path (checkpoint
        # summary path or langgraph:// URI); normalize to the id before
        # persisting so stream_config["configurable"]["checkpoint_id"] stays
        # valid and the same checkpoint does not appear as multiple URIs.
        selected_checkpoint = _normalize_resume_checkpoint_id(selected_checkpoint)
        now = utc_now()
        updated = record.model_copy(
            update={
                "status": HostRunStatus.PREPARED,
                "execution_requested": False,
                "resume_checkpoint_id": selected_checkpoint,
                "log_artifact_uri": record.log_artifact_uri or str(self.runtime_root / safe_host_run_id(run_id)),
                "last_message": f"LangGraph resume prepared from {selected_checkpoint}",
                "exit_code": None,
                "started_at": None,
                "completed_at": None,
                "updated_at": now,
            }
        )
        return self.store.update_host_run(
            updated,
            actor=actor,
            event_type="host_run.resume_prepared",
            payload={
                "checkpoint_id": selected_checkpoint,
                "resume_ready": True,
                "execution_backend": record.execution_backend,
                "previous_status": record.status.value,
                "previous_exit_code": record.exit_code,
            },
        )

    def start_host_run(self, engagement_id: str, run_id: str, *, actor: str = "operator") -> HostRunRecord:
        original = self.store.get_host_run(engagement_id, run_id)
        if original.status is not HostRunStatus.PREPARED:
            raise ContractViolation(f"host run {run_id} cannot be started from status {original.status.value}")
        chain_blocker = self._chain_step_blocker(engagement_id, original)
        if chain_blocker:
            raise ContractViolation(chain_blocker)
        record = self._refresh_chain_evidence(engagement_id, original, actor=actor)
        launch = self.executor.start(record)
        now = utc_now()
        updated = record.model_copy(
            update={
                "status": launch.result.status,
                "execution_requested": True,
                "process_id": launch.result.process_id,
                "exit_code": launch.result.exit_code,
                "log_artifact_uri": launch.result.log_artifact_uri,
                "last_message": launch.result.message,
                "started_at": now if launch.result.status is HostRunStatus.RUNNING else None,
                "completed_at": now if _is_terminal(launch.result.status) else None,
                "updated_at": now,
            }
        )
        try:
            return self.store.update_host_run(
                updated,
                actor=actor,
                event_type="host_run.started" if launch.result.status is HostRunStatus.RUNNING else "host_run.completed",
                payload={
                    "log_artifact_uri": launch.result.log_artifact_uri,
                    "execution_backend": record.execution_backend,
                    "graph_entrypoint": record.graph_entrypoint,
                    "resume_checkpoint_id": record.resume_checkpoint_id,
                },
            )
        except Exception as exc:  # noqa: BLE001 - startup compensation must run
            # The executor may already have activated its runtime while the
            # authoritative run row failed to commit. Best-effort restore the
            # exact prepared identity so a later resume is possible; if the
            # store remains unavailable, surface both failures to the caller.
            try:
                self.store.update_host_run(
                    record,
                    actor=actor,
                    event_type="host_run.start_compensated",
                    payload={
                        "reason": "post_launch_store_commit_failed",
                        "failed_launch_status": launch.result.status.value,
                        "error_type": type(exc).__name__,
                    },
                )
            except Exception as compensation_exc:  # noqa: BLE001
                raise ContractViolation(
                    "host_run_start_commit_and_compensation_failed:"
                    f"{type(exc).__name__}:{exc};"
                    f"compensation={type(compensation_exc).__name__}:{compensation_exc}"
                ) from exc
            raise

    def rollback_host_run_start(
        self,
        engagement_id: str,
        run_id: str,
        *,
        expected_started_at: datetime,
        actor: str = "control_plane",
        reason: str = "post_launch_initialization_failed",
    ) -> HostRunRecord:
        """Compensate a start whose subsequent runtime initialization failed.

        ``expected_started_at`` is the start transaction token. Requiring the
        exact durable timestamp prevents an unrelated old ``running`` record
        from being rewound by a stale worker.
        """

        record = self.store.get_host_run(engagement_id, run_id)
        if record.status not in {HostRunStatus.RUNNING, HostRunStatus.QUEUED}:
            raise ContractViolation(
                f"host run {run_id} cannot roll back start from status {record.status.value}"
            )
        if record.started_at != expected_started_at:
            raise ContractViolation(
                f"host run {run_id} start token does not match durable started_at"
            )
        now = utc_now()
        updated = record.model_copy(
            update={
                "status": HostRunStatus.PREPARED,
                "execution_requested": False,
                "process_id": None,
                "exit_code": None,
                "started_at": None,
                "completed_at": None,
                "updated_at": now,
                "last_message": f"Host Mission start rolled back: {reason}",
            }
        )
        return self.store.update_host_run(
            updated,
            actor=actor,
            event_type="host_run.start_rolled_back",
            payload={
                "reason": reason,
                "previous_status": record.status.value,
                "resume_checkpoint_id": record.resume_checkpoint_id,
            },
        )

    def _chain_step_blocker(self, engagement_id: str, record: HostRunRecord) -> str | None:
        handoff = record.handoff
        if not handoff.chain_id or not handoff.chain_step or handoff.chain_step <= 1:
            return None
        prior_runs = tuple(
            run
            for run in self.store.list_host_runs(engagement_id)
            if run.handoff.chain_id == handoff.chain_id
            and (run.handoff.chain_step or 0) < handoff.chain_step
            and run.run_id != record.run_id
        )
        if not prior_runs:
            return (
                f"attack chain {handoff.chain_id} has no earlier step; refusing to start step "
                f"{handoff.chain_step}"
            )
        unfinished = tuple(
            run.run_id
            for run in prior_runs
            if run.status.value not in {
                "succeeded",
                "budget_exhausted",
                "failed",
                "cancelled",
            }
        )
        if unfinished:
            return (
                f"attack chain {handoff.chain_id} step {handoff.chain_step} waits for earlier "
                f"step(s) to finish: {', '.join(unfinished[:3])}"
            )
        return None

    def _refresh_chain_evidence(
        self,
        engagement_id: str,
        record: HostRunRecord,
        *,
        actor: str,
    ) -> HostRunRecord:
        """Inherit evidence from earlier terminal steps of the same attack chain."""

        handoff = record.handoff
        if not handoff.chain_id or not handoff.chain_step or handoff.chain_step <= 1:
            return record
        prior_runs = tuple(
            run
            for run in self.store.list_host_runs(engagement_id)
            if run.handoff.chain_id == handoff.chain_id
            and (run.handoff.chain_step or 0) < handoff.chain_step
            and run.run_id != record.run_id
            and run.status.value in {
                "succeeded",
                "budget_exhausted",
                "failed",
                "cancelled",
            }
        )
        inherited: dict[str, Any] = {}
        for run in prior_runs:
            for ref in (*run.handoff.chain_evidence_refs, *run.handoff.evidence_refs):
                inherited[ref.evidence_id] = ref
        existing: dict[str, Any] = {}
        for ref in (*handoff.chain_evidence_refs, *handoff.evidence_refs):
            existing[ref.evidence_id] = ref
        merged_map: dict[str, Any] = {}
        for ref in (*inherited.values(), *existing.values()):
            merged_map[ref.evidence_id] = ref
        merged_refs = tuple(merged_map.values())
        inherited_artifacts: list[dict[str, Any]] = []
        artifact_keys: set[tuple[str, str]] = set()
        for run in prior_runs:
            for artifact in run.handoff.chain_artifacts:
                key = (str(artifact.get("kind") or ""), str(artifact.get("value_ref") or ""))
                if key not in artifact_keys:
                    artifact_keys.add(key)
                    inherited_artifacts.append(artifact)
        existing_artifacts = list(handoff.chain_artifacts)
        existing_artifact_keys = {
            (str(item.get("kind") or ""), str(item.get("value_ref") or ""))
            for item in existing_artifacts
        }
        merged_artifacts = list(existing_artifacts)
        for artifact in inherited_artifacts:
            key = (str(artifact.get("kind") or ""), str(artifact.get("value_ref") or ""))
            if key not in existing_artifact_keys:
                merged_artifacts.append(artifact)
                existing_artifact_keys.add(key)
        if len(merged_refs) <= len(existing) and len(merged_artifacts) <= len(existing_artifacts):
            return record
        updated = record.model_copy(
            update={
                "handoff": handoff.model_copy(
                    update={
                        "chain_evidence_refs": merged_refs,
                        "evidence_refs": merged_refs,
                        "chain_artifacts": tuple(merged_artifacts),
                    }
                ),
                "updated_at": utc_now(),
            }
        )
        return self.store.update_host_run(
            updated,
            actor=actor,
            event_type="host_run.chain_evidence_refreshed",
            payload={
                "chain_id": handoff.chain_id,
                "chain_step": handoff.chain_step,
                "inherited_evidence_count": len(inherited),
                "total_evidence_count": len(merged_refs),
            },
        )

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
        if terminate_process and record.process_id and self.process_terminator is not None:
            termination_message = self.process_terminator(record.process_id)
        now = utc_now()
        updated = record.model_copy(
            update={
                "status": HostRunStatus.CANCELLED,
                "last_message": (
                    f"Host Mission cancelled by {actor}: {reason}"
                    + (f"; process termination: {termination_message}" if termination_message else "")
                ),
                "completed_at": now,
                "updated_at": now,
            }
        )
        return self.store.update_host_run(
            updated,
            actor=actor,
            event_type="host_run.cancelled",
            payload={
                "reason": reason,
                "previous_status": record.status.value,
                "terminate_process": terminate_process,
                "process_id": record.process_id,
                "termination_message": termination_message,
                "execution_backend": record.execution_backend,
            },
        )

    def pause_host_run(
        self,
        engagement_id: str,
        run_id: str,
        *,
        actor: str = "operator",
        reason: str = "operator paused Host run",
    ) -> HostRunRecord:
        """Pause a running Host run (resumable, not terminal).

        A paused run keeps its checkpoint, evidence and leaseable tasks intact;
        the worker pool stops dispatching new claims but the run can be resumed
        later. This is distinct from cancel_host_run, which is terminal.
        """
        record = self.store.get_host_run(engagement_id, run_id)
        if record.status not in {HostRunStatus.RUNNING, HostRunStatus.QUEUED, HostRunStatus.PREPARED}:
            return record
        now = utc_now()
        updated = record.model_copy(
            update={
                "status": HostRunStatus.PAUSED,
                "last_message": f"Host Mission paused by {actor}: {reason}",
                "updated_at": now,
            }
        )
        return self.store.update_host_run(
            updated,
            actor=actor,
            event_type="host_run.paused",
            payload={"reason": reason, "previous_status": record.status.value},
        )

    def resume_host_run(
        self,
        engagement_id: str,
        run_id: str,
        *,
        actor: str = "operator",
        reason: str = "operator resumed Host run",
    ) -> HostRunRecord:
        """Resume a paused Host run back to running."""
        record = self.store.get_host_run(engagement_id, run_id)
        if record.status is not HostRunStatus.PAUSED:
            return record
        now = utc_now()
        updated = record.model_copy(
            update={
                "status": HostRunStatus.RUNNING,
                "last_message": f"Host Mission resumed by {actor}: {reason}",
                "updated_at": now,
            }
        )
        return self.store.update_host_run(
            updated,
            actor=actor,
            event_type="host_run.resumed",
            payload={"reason": reason, "previous_status": record.status.value},
        )

    def complete_host_run(
        self,
        engagement_id: str,
        run_id: str,
        *,
        actor: str = "agent_runtime",
        message: str = "Host Mission completed its LangGraph proof loop",
        metadata: dict[str, Any] | None = None,
        outcome: HostRunStatus = HostRunStatus.SUCCEEDED,
    ) -> HostRunRecord:
        """Commit the terminal Host graph result to the product lifecycle.

        LangGraph owns node execution; the scheduler owns the durable Host run.
        Keeping this transition here prevents graph completion, Missions and the
        global engagement graph from disagreeing about whether Stage 2 ended.
        """

        if outcome not in {
            HostRunStatus.SUCCEEDED,
            HostRunStatus.BUDGET_EXHAUSTED,
            HostRunStatus.FAILED,
        }:
            raise ContractViolation(
                f"host run completion outcome must be terminal, got {outcome.value}"
            )
        record = self.store.get_host_run(engagement_id, run_id)
        if _is_terminal(record.status):
            return record
        if not record.execution_requested or record.status not in {HostRunStatus.RUNNING, HostRunStatus.QUEUED}:
            raise ContractViolation(
                f"host run {run_id} cannot complete before execution starts: {record.status.value}"
            )
        now = utc_now()
        # F66 invariant I-A: a terminal run leaves no open work behind.  The
        # graph has reached its terminal node, so nothing is left to drive the
        # tasks this run still owns: closing them here (with a reason, one
        # event each) is what makes "terminal" and the task board agree.
        # r21 instead left 154 ``ready`` retries on the board for ~12 hours.
        terminal_closure_ids = self._close_run_owned_tasks(
            engagement_id,
            run_id,
            actor=actor,
            reason="terminal_closure",
            next_action=(
                f"inspect_host_run_recovery:{run_id}"
                if outcome is HostRunStatus.FAILED
                else "host_run_terminal_task_closed"
            ),
        )
        updated = record.model_copy(
            update={
                "status": outcome,
                "last_message": message,
                "exit_code": 0 if outcome is HostRunStatus.SUCCEEDED else None,
                "completed_at": now,
                "updated_at": now,
            }
        )
        updated_record = self.store.update_host_run(
            updated,
            actor=actor,
            event_type="host_run.completed",
            payload={
                "previous_status": record.status.value,
                "execution_backend": record.execution_backend,
                "graph_entrypoint": record.graph_entrypoint,
                "message": message,
                "completion_outcome": outcome.value,
                "terminal_closure_task_ids": list(terminal_closure_ids),
                "terminal_closure_reason": f"terminal_closure:{outcome.value}",
                **dict(metadata or {}),
            },
        )
        self._chain_advance_after_completion(engagement_id, updated_record)
        return updated_record

    def _close_run_owned_tasks(
        self,
        engagement_id: str,
        run_id: str,
        *,
        actor: str,
        reason: str,
        next_action: str = "host_run_terminal_task_closed",
    ) -> tuple[str, ...]:
        """Close every task the run still owns (F66 invariant I-A)."""

        owned_tasks = run_owned_tasks(
            engagement_id=engagement_id,
            events=self.store.list_events(engagement_id),
            host_run_id=run_id,
        )
        closed: list[str] = []
        terminal_statuses = {"completed", "failed", "cancelled"}
        for task in owned_tasks:
            task_is_open = task.status not in terminal_statuses
            has_active_lease = task.lease is not None and task.lease.status == "active"
            if not task_is_open and not has_active_lease:
                continue
            if task_is_open:
                emit_control_plane_event(self.store,
                    engagement_id,
                    event_type="agent_runtime.task_updated",
                    actor=actor,
                    run_id=run_id,
                    payload={
                        "task_id": task.task_id,
                        "update": {
                            "status": "cancelled",
                            "next_action": next_action,
                            "metadata": {
                                "terminal_closure": True,
                                "terminal_closure_reason": reason,
                                "terminal_closure_run_id": run_id,
                                "terminal_closure_previous_status": task.status,
                            },
                        },
                    },
                )
            if has_active_lease:
                assert task.lease is not None
                released_task = task_with_release(
                    task,
                    AgentRuntimeTaskReleaseRequest(
                        lease_id=task.lease.lease_id,
                        # A terminal row keeps its outcome. Only live work is
                        # cancelled by terminal closure.
                        status="cancelled" if task_is_open else task.status,
                        actor_id=actor,
                        reason=reason,
                        metadata={
                            "terminal_closure": True,
                            "terminal_closure_reason": reason,
                            "terminal_closure_run_id": run_id,
                        },
                    ),
                )
                if released_task.lease is not None:
                    self.store.persist_runtime_lease(
                        engagement_id,
                        released_task.task_id,
                        released_task.lease,
                    )
                emit_control_plane_event(
                    self.store,
                    engagement_id,
                    event_type="agent_runtime.task_released",
                    actor=actor,
                    run_id=run_id,
                    mission_id=task.mission_id,
                    conversation_id=task.conversation_id,
                    graph_run_id=task.graph_run_id,
                    payload={
                        "task_id": task.task_id,
                        "status": released_task.status,
                        "lease": (
                            released_task.lease.model_dump(mode="json")
                            if released_task.lease is not None
                            else None
                        ),
                        "reason": reason,
                        "metadata": {
                            "terminal_closure": True,
                            "terminal_closure_reason": reason,
                            "terminal_closure_run_id": run_id,
                        },
                    },
                )
            if task_is_open or has_active_lease:
                closed.append(task.task_id)
        return tuple(closed)

    def assert_accepts_new_tasks(self, engagement_id: str, host_run_id: str) -> HostRunRecord:
        """F66 invariant I-B; see :func:`assert_host_run_accepts_new_tasks`."""

        return assert_host_run_accepts_new_tasks(self.store, engagement_id, host_run_id)

    def publish_chain_artifact(
        self,
        engagement_id: str,
        chain_id: str,
        *,
        source_asset_id: str,
        artifact: dict[str, Any],
        actor: str,
    ) -> HostRunRecord:
        """Publish a cross-step artifact (credential/session/proxy/webshell ref)
        into the source run and every later step of the same attack chain."""

        runs = tuple(
            run
            for run in self.store.list_host_runs(engagement_id)
            if run.handoff.chain_id == chain_id
        )
        if not runs:
            raise ContractViolation(f"attack chain {chain_id} has no host runs")
        source = next(
            (run for run in runs if run.handoff.target.asset_id == source_asset_id),
            None,
        )
        if source is None:
            raise ContractViolation(f"chain {chain_id} has no run for asset {source_asset_id}")
        source_step = int(source.handoff.chain_step or 1)
        updated_source: HostRunRecord | None = None
        for run in runs:
            step = int(run.handoff.chain_step or 1)
            if step < source_step:
                continue
            artifacts = list(run.handoff.chain_artifacts)
            key = (str(artifact.get("kind") or ""), str(artifact.get("value_ref") or ""))
            if any(
                (str(item.get("kind") or ""), str(item.get("value_ref") or "")) == key
                for item in artifacts
            ):
                continue
            updated_handoff = run.handoff.model_copy(
                update={
                    "chain_artifacts": (*artifacts, artifact),
                }
            )
            updated_run = self.store.update_host_run(
                run.model_copy(update={"handoff": updated_handoff, "updated_at": utc_now()}),
                actor=actor,
                event_type="host_run.chain_artifact_published",
                payload={
                    "chain_id": chain_id,
                    "artifact_kind": artifact.get("kind"),
                    "value_ref": artifact.get("value_ref"),
                    "step": step,
                },
            )
            if run.run_id == source.run_id:
                updated_source = updated_run
        if updated_source is None:
            raise ContractViolation(f"chain {chain_id} could not publish artifact")
        return updated_source

    def advance_chain(
        self,
        engagement_id: str,
        chain_id: str,
        *,
        actor: str = "chain_orchestrator",
    ) -> HostRunRecord | None:
        """Start the earliest prepared step whose previous steps are terminal."""

        runs = tuple(
            run
            for run in self.store.list_host_runs(engagement_id)
            if run.handoff.chain_id == chain_id
        )
        if not runs:
            return None
        for candidate in sorted(runs, key=lambda run: int(run.handoff.chain_step or 1)):
            if candidate.status is not HostRunStatus.PREPARED or candidate.execution_requested:
                continue
            step = int(candidate.handoff.chain_step or 1)
            prior = tuple(run for run in runs if int(run.handoff.chain_step or 1) < step)
            if prior and not all(_is_terminal(run.status) for run in prior):
                continue
            return self.start_host_run(engagement_id, candidate.run_id, actor=actor)
        return None

    def _chain_advance_after_completion(self, engagement_id: str, record: HostRunRecord) -> None:
        if not record.handoff.chain_id:
            return
        try:
            self.advance_chain(engagement_id, record.handoff.chain_id, actor="chain_orchestrator")
        except Exception:  # noqa: BLE001 - orchestration is best-effort.
            pass

    @property
    def runtime_root(self) -> Path:
        if isinstance(self.executor, GraphHostRunExecutor):
            return self.executor.runtime_root
        return Path(__file__).resolve().parents[3] / "runtime" / "host-runs"

    def context_envelope_path(self, run_id: str) -> Path:
        return self.runtime_root / safe_host_run_id(run_id) / "agent-context-envelope.json"

    def _graph_checkpoint_ids(self, engagement_id: str, run_id: str) -> tuple[str, ...]:
        checkpoint_ids: list[str] = []
        for event in self.store.list_events(engagement_id):
            if event.run_id not in {None, "", run_id}:
                continue
            checkpoint_ids.extend(_checkpoint_ids_from_value(event.payload))
        return tuple(dict.fromkeys(checkpoint_ids))

    def _session_checkpoint_ids(self, record: HostRunRecord) -> tuple[str, ...]:
        run_dir = _host_run_dir(record)
        if run_dir is None:
            return ()
        try:
            session = SessionStore.open_existing(run_dir, record.run_id)
            if not session.has_session_data():
                return ()
            ids: list[str] = []
            for checkpoint_path in session.list_checkpoints():
                checkpoint = session.load_checkpoint(checkpoint_path)
                checkpoint_id = str((checkpoint or {}).get("checkpoint_id") or checkpoint_path.stem)
                if checkpoint_id:
                    ids.append(checkpoint_id)
            latest = session.load_latest_checkpoint()
            latest_id = str((latest or {}).get("checkpoint_id") or "")
            if latest_id:
                ids.append(latest_id)
            return tuple(dict.fromkeys(ids))
        except Exception:  # noqa: BLE001 - checkpoint recovery is best-effort; empty fallback is safe.
            return ()


def _checkpoint_ids_from_value(value: Any, *, depth: int = 0) -> list[str]:
    if depth > 5:
        return []
    if isinstance(value, dict):
        result: list[str] = []
        for key, item in value.items():
            if key in {"checkpoint_id", "materialized_checkpoint_id", "resume_from_checkpoint_id"} and isinstance(item, str):
                if _is_durable_checkpoint_id(item):
                    result.append(item)
            elif key in {"checkpoint_ids", "checkpoint_refs", "materialized_checkpoint_ids"} and isinstance(item, (list, tuple)):
                for child in item:
                    if isinstance(child, str) and _is_durable_checkpoint_id(child):
                        result.append(child)
                    elif isinstance(child, dict):
                        result.extend(_checkpoint_ids_from_value(child, depth=depth + 1))
            elif isinstance(item, (dict, list, tuple)):
                result.extend(_checkpoint_ids_from_value(item, depth=depth + 1))
        return result
    if isinstance(value, (list, tuple)):
        result: list[str] = []
        for item in value:
            if isinstance(item, dict):
                result.extend(_checkpoint_ids_from_value(item, depth=depth + 1))
        return result
    return []


def _is_durable_checkpoint_id(value: str) -> bool:
    """Reject display-truncated checkpoint strings from event summaries."""

    text = str(value or "").strip()
    return bool(text) and "..." not in text and not any(character.isspace() for character in text)


def _is_terminal(status: HostRunStatus) -> bool:
    return status in {
        HostRunStatus.SUCCEEDED,
        HostRunStatus.BUDGET_EXHAUSTED,
        HostRunStatus.FAILED,
        HostRunStatus.CANCELLED,
    }


def assert_host_run_accepts_new_tasks(
    store: ControlPlaneStore,
    engagement_id: str,
    host_run_id: str,
) -> HostRunRecord | None:
    """F66 invariant I-B: a terminal Host run accepts no new work.

    r21 (2026-09-16) reached terminal state at 14:46 and kept minting
    ``retry.report_writer.*`` tasks until 02:33 the next day -- 178 of them,
    154 still ``ready``.  Every write path that can bind work to a run (the
    task API, the retry/watchdog dispatch) asks this first; the only legal way
    back is an explicit "reopen the run" action.

    An id that names no run of this engagement is *not* this rule's business
    (whether such a task should exist at all is a separate question), so the
    guard returns ``None`` instead of inventing a rejection.
    """

    record = next(
        (run for run in store.list_host_runs(engagement_id) if run.run_id == host_run_id),
        None,
    )
    if record is None:
        return None
    if _is_terminal(record.status):
        raise ContractViolation(
            f"host run {host_run_id} is already terminal ({record.status.value}): "
            "no new task may be created for it; reopen the run first"
        )
    return record


def _host_run_dir(record: HostRunRecord) -> Path | None:
    uri = str(record.log_artifact_uri or "").strip()
    if not uri or uri.startswith("netsec://"):
        return None
    path = Path(uri)
    return path.parent if path.is_file() else path


def safe_host_run_id(run_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", run_id).strip("-") or "host-run"
