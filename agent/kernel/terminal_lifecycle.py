"""Terminal-boundary cleanup port for platform-owned disposable resources."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import (
    RunStatus,
    TaskSpec,
    TerminationReason,
)


TerminalCleanup = Callable[
    [TaskSpec, str, RunStatus],
    Mapping[str, Any] | None,
]


@dataclass(frozen=True)
class TerminalCleanupOutcome:
    status: RunStatus
    reason: TerminationReason
    proof: dict[str, Any] | None = None


def terminal_cleanup_generation(proof: Mapping[str, Any]) -> int:
    """Read the audited disposable-target generation from either proof shape."""

    raw: Any = proof.get("generation")
    if raw is None:
        nested = proof.get("target_lifecycle")
        if isinstance(nested, Mapping):
            raw = nested.get("generation")
    try:
        value = int(raw) if raw is not None else 1
    except (TypeError, ValueError):
        return 1
    return max(1, value)


def target_disposed_event_key(
    run_id: str,
    proof: Mapping[str, Any],
) -> str:
    """Key disposal idempotently by target generation and verification semantics."""

    generation = terminal_cleanup_generation(proof)
    semantic = {
        key: value
        for key, value in proof.items()
        if key not in {"at", "summary"}
    }
    encoded = json.dumps(
        semantic,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()[:16]
    return f"target-disposed:{run_id}:{generation}:{digest}"


def execute_terminal_cleanup(
    cleanup: TerminalCleanup | None,
    *,
    task: TaskSpec,
    run_id: str,
    status: RunStatus,
    reason: TerminationReason,
) -> TerminalCleanupOutcome:
    if cleanup is None or status is RunStatus.PAUSED:
        return TerminalCleanupOutcome(status=status, reason=reason)
    try:
        raw = cleanup(task, run_id, status)
    except Exception as exc:  # noqa: BLE001 - cleanup failure must stay auditable
        raw = {
            "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
            "run_id": run_id,
            "cleanup_verified": False,
            "errors": [f"{type(exc).__name__}: {exc}"],
        }
    if raw is None:
        return TerminalCleanupOutcome(status=status, reason=reason)
    proof = dict(raw)
    if (
        status is RunStatus.SUCCEEDED
        and proof.get("cleanup_verified") is not True
    ):
        status = RunStatus.PARTIAL
        reason = TerminationReason.CLEANUP_UNVERIFIED
    return TerminalCleanupOutcome(status=status, reason=reason, proof=proof)
