from __future__ import annotations

from typing import Any, Mapping, Sequence

from netsec_runtime_v3_contracts import ActionKind


ACTION_PROTOCOLS: Mapping[ActionKind, dict[str, Any]] = {
    ActionKind.TOOL: {
        "kind": "tool",
        "reason": "why this capability advances the objective",
        "tool_id": "capability.id",
        "arguments": {},
    },
    ActionKind.OBSERVATION: {
        "kind": "observation",
        "observation": "exact supported claim",
        "evidence_refs": ["evidence-id"],
    },
    ActionKind.SUBMIT_SOLUTION: {
        "kind": "submit_solution",
        "reason": "why the official proof is ready",
        "solution": "official submission body required by the objective",
    },
    ActionKind.FINISH: {
        "kind": "finish",
        "finish_reason": "why the objective is complete",
    },
    ActionKind.ASK: {
        "kind": "ask",
        "question": "missing operator input",
    },
}


def model_action_protocols(
    allowed_actions: Sequence[ActionKind],
) -> tuple[dict[str, Any], ...]:
    missing = [kind.value for kind in allowed_actions if kind not in ACTION_PROTOCOLS]
    if missing:
        raise ValueError(
            "allowed action has no model protocol: " + ",".join(missing)
        )
    return tuple(dict(ACTION_PROTOCOLS[kind]) for kind in allowed_actions)


def validate_action_registry() -> None:
    missing = [kind.value for kind in ActionKind if kind not in ACTION_PROTOCOLS]
    if missing:
        raise ValueError(
            "ActionKind is missing a protocol definition: " + ",".join(missing)
        )
