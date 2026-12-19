"""Run-scoped event store proxy for child AgentInstances.

Child Agents execute their own bounded model loop, but all durable actions,
observations, evidence, lifecycle changes and mutations are written into the
parent Run's event stream. Child lifecycle events use dedicated AgentInstance
event types so they never change the parent Run's terminal state.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from netsec_runtime_v3_contracts import (
    RunCheckpoint,
    RunEvent,
    RunEventType,
    RunLease,
    RunStatus,
    TaskSpec,
)

from agent.runtime.event_store import EventStoreError, IdempotencyConflict


def _canonical(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


_CHILD_LIFECYCLE_EVENTS = {
    RunEventType.RUN_CREATED: None,
    RunEventType.RUN_STARTED: RunEventType.AGENT_INSTANCE_STARTED,
    RunEventType.RUN_PAUSED: RunEventType.AGENT_INSTANCE_PAUSED,
    RunEventType.RUN_FINISHED: RunEventType.AGENT_INSTANCE_COMPLETED,
    RunEventType.RUN_CANCELLED: RunEventType.AGENT_INSTANCE_CANCELLED,
    RunEventType.RUN_RESUMED: None,
    RunEventType.REPORT_STARTED: None,
    RunEventType.REPORT_COMPLETED: None,
}


class AgentInstanceEventStore:
    """Expose an isolated virtual Run view while writing to the parent Run."""

    def __init__(
        self,
        *,
        parent_store: Any,
        parent_run_id: str,
        agent_instance_id: str,
        parent_agent_instance_id: str = "",
        lease: RunLease | None = None,
    ) -> None:
        self.parent_store = parent_store
        self.parent_run_id = parent_run_id
        self.agent_instance_id = agent_instance_id
        self.parent_agent_instance_id = parent_agent_instance_id
        self.lease = lease
        self._virtual_run_id = agent_instance_id
        self._task: TaskSpec | None = None
        self._events: list[RunEvent] = []
        self._idempotency: dict[str, tuple[str, RunEvent]] = {}
        self._checkpoint: RunCheckpoint | None = None
        self._status = RunStatus.PLANNED
        self._terminal_reason = ""
        self._ended = False

    def create_run(self, run_id: str, task: TaskSpec) -> None:
        if run_id != self._virtual_run_id:
            raise ValueError(
                "AgentInstanceEventStore run_id must match agent_instance_id: "
                f"{run_id} != {self._virtual_run_id}"
            )
        if self._task is not None and self._task != task:
            raise EventStoreError(
                f"agent instance {run_id} already has a different TaskSpec"
            )
        self._task = task
        self._status = RunStatus.PLANNED
        self._terminal_reason = ""

    def append_event(
        self,
        run_id: str,
        event_type: RunEventType,
        payload: Mapping[str, Any],
        *,
        actor: str = "platform",
        correlation_id: str = "",
        idempotency_key: str = "",
        action_id: str = "",
        observation_id: str = "",
        evidence_id: str = "",
        checkpoint: RunCheckpoint | None = None,
        lease: RunLease | None = None,
    ) -> RunEvent:
        del correlation_id, lease
        if run_id != self._virtual_run_id:
            raise ValueError(
                "AgentInstanceEventStore append must target the child instance: "
                f"{run_id} != {self._virtual_run_id}"
            )
        if self._task is None:
            raise EventStoreError(
                f"agent instance {run_id} must be created before appending events"
            )
        if self._ended and event_type not in {
            RunEventType.RUN_FINISHED,
            RunEventType.RUN_CANCELLED,
        }:
            raise EventStoreError(
                f"child agent instance {run_id} is already terminal: {self._terminal_reason}"
            )
        source_payload = dict(payload)
        source_canonical = _canonical(source_payload)
        source_sha = _sha256(source_canonical)
        existing = self._idempotency.get(idempotency_key) if idempotency_key else None
        if existing is not None:
            existing_sha, existing_event = existing
            if existing_sha != source_sha:
                raise IdempotencyConflict(
                    f"idempotency key conflict for child instance {idempotency_key}"
                )
            return existing_event

        local_sequence = len(self._events) + 1
        forward_type = _CHILD_LIFECYCLE_EVENTS.get(event_type, event_type)
        parent_event: RunEvent | None = None
        if forward_type is not None:
            forward_payload = {
                **source_payload,
                "agent_instance_id": self.agent_instance_id,
                "parent_agent_instance_id": self.parent_agent_instance_id,
                "child_event_type": event_type.value,
            }
            if forward_type is RunEventType.AGENT_INSTANCE_STARTED and self._task.agent_profile is not None:
                profile = self._task.agent_profile
                forward_payload.update(
                    {
                        "task_id": self._task.task_id,
                        "preset_id": profile.preset_id,
                        "role": profile.role,
                        "objective": self._task.objective,
                        "task_type": self._task.task_type,
                        "max_steps": int(
                            self._task.metadata.get("max_steps") or 0
                        ),
                        "reasoning_effort": str(
                            self._task.metadata.get("reasoning_effort") or ""
                        ),
                        "target_context": (
                            profile.target_context.value
                            if profile.target_context is not None
                            else ""
                        ),
                        "continuity_mode": (
                            profile.continuity_mode.value
                            if profile.continuity_mode is not None
                            else ""
                        ),
                        "effective_profile_hash": profile.profile_hash,
                    }
                )
            parent_key = (
                f"agent-instance:{self.agent_instance_id}:{idempotency_key}"
                if idempotency_key
                else (
                    f"agent-instance:{self.agent_instance_id}:seq:{local_sequence}:"
                    f"{event_type.value}"
                )
            )
            parent_event = self.parent_store.append_event(
                self.parent_run_id,
                forward_type,
                forward_payload,
                actor=actor,
                correlation_id=self.agent_instance_id,
                idempotency_key=parent_key,
                action_id=action_id,
                observation_id=observation_id,
                evidence_id=evidence_id,
                lease=self.lease,
            )

        occurred_at = parent_event.occurred_at if parent_event is not None else _utc_now()
        event_id = _sha256(
            f"{self._virtual_run_id}|{local_sequence}|{event_type.value}|{source_sha}"
        )[:32]
        event = RunEvent(
            event_id=event_id,
            run_id=self._virtual_run_id,
            sequence=local_sequence,
            event_type=event_type,
            occurred_at=occurred_at,
            actor=actor,
            correlation_id=self.agent_instance_id,
            idempotency_key=idempotency_key,
            action_id=action_id,
            observation_id=observation_id,
            evidence_id=evidence_id,
            payload=source_payload,
            payload_sha256=source_sha,
            prev_event_sha256=self._events[-1].payload_sha256 if self._events else "",
        )
        self._events.append(event)
        if idempotency_key:
            self._idempotency[idempotency_key] = (source_sha, event)
        if checkpoint is not None:
            self._checkpoint = checkpoint.model_copy(
                update={
                    "run_id": self._virtual_run_id,
                    "event_sequence": local_sequence,
                }
            )
        self._apply_local_status(event_type, source_payload)
        return event

    def _apply_local_status(
        self,
        event_type: RunEventType,
        payload: Mapping[str, Any],
    ) -> None:
        if event_type is RunEventType.RUN_STARTED:
            self._status = RunStatus.RUNNING
        elif event_type is RunEventType.RUN_RESUMED:
            self._status = RunStatus.RUNNING
        elif event_type is RunEventType.RUN_PAUSED:
            self._status = RunStatus.PAUSED
            self._terminal_reason = str(payload.get("reason") or "")
        elif event_type in {RunEventType.RUN_FINISHED, RunEventType.RUN_CANCELLED}:
            self._ended = True
            raw_status = str(payload.get("status") or "")
            if raw_status:
                try:
                    self._status = RunStatus(raw_status)
                except ValueError:
                    self._status = (
                        RunStatus.CANCELLED
                        if event_type is RunEventType.RUN_CANCELLED
                        else RunStatus.FAILED
                    )
            else:
                self._status = (
                    RunStatus.CANCELLED
                    if event_type is RunEventType.RUN_CANCELLED
                    else RunStatus.FAILED
                )
            self._terminal_reason = str(payload.get("reason") or "")

    def events(self, run_id: str, *, after: int = 0) -> tuple[RunEvent, ...]:
        if run_id != self._virtual_run_id:
            raise EventStoreError(f"unknown child instance run: {run_id}")
        return tuple(item for item in self._events if item.sequence > after)

    def load_checkpoint(self, run_id: str) -> RunCheckpoint | None:
        if run_id != self._virtual_run_id:
            raise EventStoreError(f"unknown child instance run: {run_id}")
        return self._checkpoint

    def save_checkpoint(
        self,
        checkpoint: RunCheckpoint,
        *,
        expected_sequence: int | None = None,
    ) -> None:
        if checkpoint.run_id != self._virtual_run_id:
            raise EventStoreError(
                f"checkpoint run_id does not match child instance: {checkpoint.run_id}"
            )
        if checkpoint.event_sequence > len(self._events):
            raise EventStoreError(
                "child checkpoint cannot reference an uncommitted event sequence"
            )
        if (
            expected_sequence is not None
            and self._checkpoint is not None
            and self._checkpoint.event_sequence != expected_sequence
        ):
            raise EventStoreError("child checkpoint compare-and-swap failed")
        self._checkpoint = checkpoint

    def set_run_status(self, run_id: str, status: RunStatus, terminal_reason: str = "") -> None:
        if run_id != self._virtual_run_id:
            raise EventStoreError(f"unknown child instance run: {run_id}")
        self._status = status
        self._terminal_reason = terminal_reason

    def run_row(self, run_id: str) -> dict[str, object]:
        if run_id != self._virtual_run_id:
            raise EventStoreError(f"unknown child instance run: {run_id}")
        return {
            "run_id": self._virtual_run_id,
            "run_kind": "agent_instance",
            "parent_run_id": self.parent_run_id,
            "parent_agent_instance_id": self.parent_agent_instance_id,
            "status": self._status.value,
            "terminal_reason": self._terminal_reason,
        }

    def projection_snapshot(self, run_id: str) -> dict[str, object]:
        if run_id != self._virtual_run_id:
            raise EventStoreError(f"unknown child instance run: {run_id}")
        return {
            "task": self._task,
            "run_row": self.run_row(run_id),
            "events": tuple(self._events),
        }

    def task(self, run_id: str) -> TaskSpec:
        if run_id != self._virtual_run_id:
            raise EventStoreError(f"unknown child instance run: {run_id}")
        if self._task is None:
            raise EventStoreError(f"child instance task is not created: {run_id}")
        return self._task

    def list_runs(self, *, limit: int = 100) -> tuple[Mapping[str, object], ...]:
        del limit
        return (self.run_row(self._virtual_run_id),)

    def acquire_lease(self, run_id: str, owner_id: str, *, ttl_seconds: int = 300) -> RunLease:
        del run_id, owner_id, ttl_seconds
        raise RuntimeError("child AgentInstances inherit the parent Run lease")

    def release_lease(self, lease: RunLease) -> None:
        del lease
        # Child instances never own a separate Run lease; releasing one is a no-op.
        return None
