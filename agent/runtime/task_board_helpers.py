from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import RunStatus, TaskBudget, TaskIntentStatus

from agent.verification.persisted_redaction import redact_persisted_value


TERMINAL_RUN_STATUSES = frozenset(
    {
        RunStatus.SUCCEEDED.value,
        RunStatus.PARTIAL.value,
        RunStatus.FAILED.value,
        RunStatus.CANCELLED.value,
    }
)
TERMINAL_INTENT_STATUSES = frozenset(
    {
        TaskIntentStatus.YIELDED,
        TaskIntentStatus.NEGATIVE,
        TaskIntentStatus.FAILED,
        TaskIntentStatus.CANCELLED,
    }
)


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _redacted_text(value: str) -> str:
    redacted = redact_persisted_value(value)
    return str(redacted)


def _redacted_mapping(value: Mapping[str, object]) -> dict[str, Any]:
    redacted = redact_persisted_value(dict(value))
    if not isinstance(redacted, Mapping):
        return {}
    return dict(redacted)


def _budget_zero(budget: TaskBudget) -> bool:
    return not any(
        (
            budget.cost_usd,
            budget.total_tokens,
            budget.uncached_tokens,
            budget.tool_calls,
        )
    )


def _budget_add(left: TaskBudget, right: TaskBudget) -> TaskBudget:
    return TaskBudget(
        cost_usd=left.cost_usd + right.cost_usd,
        total_tokens=left.total_tokens + right.total_tokens,
        uncached_tokens=left.uncached_tokens + right.uncached_tokens,
        tool_calls=left.tool_calls + right.tool_calls,
        wall_seconds=left.wall_seconds + right.wall_seconds,
    )


__all__ = [
    "TERMINAL_RUN_STATUSES",
    "TERMINAL_INTENT_STATUSES",
    "_canonical_json",
    "_sha256",
    "_redacted_text",
    "_redacted_mapping",
    "_budget_zero",
    "_budget_add",
]
