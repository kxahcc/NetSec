from __future__ import annotations

from typing import Any, Mapping, Sequence

from netsec_runtime_v3_contracts import ActionKind, CapabilityDescriptor


ACTION_PROTOCOLS: Mapping[ActionKind, dict[str, Any]] = {
    ActionKind.TOOL: {
        "kind": "tool",
        "tool": "real tool or capability name",
        "arguments": {},
    },
    ActionKind.OBSERVATION: {
        "kind": "observation",
        "observation": "natural-language fact supported by the observations",
    },
    ActionKind.REFLECT: {
        "kind": "reflect",
        "reflection": (
            "natural-language reflection on hypotheses, contradictions and the "
            "next useful direction"
        ),
    },
    ActionKind.DELEGATE: {
        "kind": "delegate",
        "role": "specialist role allowed by the agent profile",
        "objective": "bounded outcome requested from the specialist",
        "context": "optional relevant context the specialist should receive",
    },
    ActionKind.SUBMIT_SOLUTION: {
        "kind": "submit_solution",
        "solution": "official submission body required by the objective",
    },
    ActionKind.FINISH: {
        "kind": "finish",
        "message": "natural-language explanation of the terminal state",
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


def model_visible_capabilities(
    capabilities: Sequence[CapabilityDescriptor],
) -> tuple[CapabilityDescriptor, ...]:
    """Return only capabilities that may be named in the model contract."""

    return tuple(
        item
        for item in capabilities
        if item.metadata.get("model_hidden") is not True
    )
