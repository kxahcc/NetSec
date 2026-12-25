"""Small typed helpers shared by the Runtime V3 Kernel lifecycle."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import (
    AgentAction,
    AgentStep,
    EvaluatorFeedback,
    Observation,
    RunEvent,
    RunStatus,
    TerminationReason,
)


@dataclass(frozen=True)
class KernelResult:
    run_id: str
    status: RunStatus
    reason: TerminationReason
    step: int
    observations: tuple[Observation, ...]
    answer: str = ""
    steps: tuple[AgentStep, ...] = ()


@dataclass(frozen=True)
class CloseSnapshot:
    source_revision: int
    source_event_ids: tuple[str, ...]
    source_sha256: str


@dataclass(frozen=True)
class RunRestore:
    observations: tuple[Observation, ...] = ()
    latest_evaluator: EvaluatorFeedback | None = None
    pending_action: Mapping[str, Any] | None = None
    start_step: int = 0
    terminal: KernelResult | None = None


class NullCheckpoint:
    def load(self, run_id: str):  # noqa: ANN001
        return None

    def save(self, run_id: str, payload) -> None:  # noqa: ANN001
        return None


class CancellationOnlyModel:
    """Model placeholder for operator cancellation of a persisted run."""

    def decide(self, context, capabilities):  # noqa: ANN001, ANN201
        del context, capabilities
        raise RuntimeError("cancellation must not invoke the model")


class CancellationOnlyTools:
    """Tool placeholder for operator cancellation of a persisted run."""

    def capabilities_for_task(self, task):  # noqa: ANN001, ANN201
        del task
        return ()

    def cleanup_runtime(self) -> None:
        return None


def canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def action_id(run_id: str, step: int, action: AgentAction) -> str:
    digest = hashlib.sha256(
        canonical_json(
            {
                "run_id": run_id,
                "step": step,
                "action": action.model_dump(mode="json"),
            }
        ).encode("utf-8")
    ).hexdigest()
    return f"action-{digest[:24]}"


def event_belongs_to_instance(
    event: RunEvent,
    agent_instance_id: str,
) -> bool:
    owner = str(event.payload.get("agent_instance_id") or "")
    if not agent_instance_id:
        return not owner
    return not owner or owner == agent_instance_id


__all__ = [
    "CancellationOnlyModel",
    "CancellationOnlyTools",
    "CloseSnapshot",
    "KernelResult",
    "NullCheckpoint",
    "RunRestore",
    "action_id",
    "canonical_json",
    "event_belongs_to_instance",
]
