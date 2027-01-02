"""Kernel-owned native control tool schemas and visibility filters."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from netsec_runtime_v3_contracts import ActionKind, CapabilityDescriptor

from agent.providers.llm.reasoning import REASONING_EFFORT_LEVELS


_CONTROL_TOOL_SPECS: dict[ActionKind, dict[str, Any]] = {
    ActionKind.OBSERVATION: {
        "name": "record_observation",
        "description": (
            "Record a factual semantic observation supported by prior tool "
            "results or evidence. A distinct confirmed security issue stated "
            "here is submitted for independent Judge review as a finding "
            "candidate. Do not use for speculation."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "observation": {
                    "type": "string",
                    "description": "Concise factual observation.",
                }
            },
            "required": ["observation"],
            "additionalProperties": False,
        },
    },
    ActionKind.REFLECT: {
        "name": "reflect",
        "description": (
            "Record a concise reflection on hypotheses, contradictions and "
            "the next useful direction. When proof-graph mode is enabled, may "
            "also submit a bounded AND/OR proof_plan; it is a proposal and "
            "cannot mark itself verified."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "reflection": {
                    "type": "string",
                    "description": "Concise reflection.",
                },
                "proof_plan": {
                    "type": "object",
                    "description": (
                        "Optional bounded AND/OR proof obligation tree. Only "
                        "platform evidence can satisfy a node."
                    ),
                    "properties": {
                        "revision": {"type": "integer", "minimum": 1, "maximum": 10000},
                        "nodes": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 32,
                            "items": {
                                "type": "object",
                                "properties": {
                                    "label": {"type": "string"},
                                    "parent": {"type": "string"},
                                    "target": {"type": "string"},
                                    "operator": {"type": "string", "enum": ["and", "or"]},
                                    "verification_signal": {
                                        "type": "string",
                                        "pattern": (
                                            "^(?:|accepted_finding|"
                                            "official_complete|cleanup_verified|"
                                            "evidence:[A-Za-z0-9]"
                                            "[A-Za-z0-9_.:-]{0,119})$"
                                        ),
                                        "description": (
                                            "Leaf obligations only. Use "
                                            "accepted_finding, official_complete, "
                                            "cleanup_verified, or "
                                            "evidence:<signal_name>; omit it on "
                                            "AND/OR internal nodes. Free-form prose "
                                            "is rejected."
                                        ),
                                    },
                                    "priority": {"type": "integer", "minimum": 0, "maximum": 100},
                                    "focus": {"type": "boolean"},
                                },
                                "required": ["label"],
                                "additionalProperties": False,
                            },
                        },
                    },
                    "required": ["nodes"],
                    "additionalProperties": False,
                }
            },
            "required": ["reflection"],
            "additionalProperties": False,
        },
    },
    ActionKind.DELEGATE: {
        "name": "delegate",
        "description": "Delegate a bounded subtask to an allowed specialist role.",
        "parameters": {
            "type": "object",
            "properties": {
                "role": {"type": "string", "description": "Allowed specialist role."},
                "objective": {
                    "type": "string",
                    "description": "Concrete outcome requested from the specialist.",
                },
                "context": {
                    "type": "string",
                    "description": "Relevant context the specialist should receive.",
                },
                "preset": {
                    "type": "string",
                    "description": "Optional allowed execution preset for the specialist.",
                },
                "reasoning_effort": {
                    "type": "string",
                    "enum": list(REASONING_EFFORT_LEVELS),
                    "description": "Optional reasoning effort within platform limits.",
                },
                "model_route_id": {
                    "type": "string",
                    "description": (
                        "Optional allowed model route id from "
                        "context.available_model_routes; omit to inherit."
                    ),
                },
                "max_steps": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 256,
                    "description": "Optional requested step cap, bounded by platform policy.",
                },
                "max_tokens": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 2000000,
                    "description": "Optional child token cap within parent remainder.",
                },
                "max_cost_usd": {
                    "type": "number",
                    "minimum": 0,
                    "description": "Optional child cost cap within parent remainder.",
                },
                "tasks": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 8,
                    "description": (
                        "Optional batch of independent specialist requests. "
                        "Each item has the same fields as a single delegate call "
                        "except nested tasks."
                    ),
                    "items": {
                        "type": "object",
                        "properties": {
                            "role": {"type": "string"},
                            "objective": {"type": "string"},
                            "context": {"type": "string"},
                            "preset": {"type": "string"},
                            "reasoning_effort": {
                                "type": "string",
                                "enum": list(REASONING_EFFORT_LEVELS),
                            },
                            "model_route_id": {"type": "string"},
                            "max_steps": {"type": "integer", "minimum": 1, "maximum": 256},
                            "max_tokens": {"type": "integer", "minimum": 1, "maximum": 2000000},
                            "max_cost_usd": {"type": "number", "minimum": 0},
                        },
                        "required": ["role", "objective"],
                        "additionalProperties": False,
                    },
                },
            },
            "anyOf": [
                {"required": ["role", "objective"]},
                {"required": ["tasks"]},
            ],
            "additionalProperties": False,
        },
    },
    ActionKind.SUBMIT_SOLUTION: {
        "name": "submit_solution",
        "description": "Submit the official flag, solution or proof through the evaluator.",
        "parameters": {
            "type": "object",
            "properties": {
                "solution": {
                    "type": "string",
                    "description": "Official submission payload.",
                }
            },
            "required": ["solution"],
            "additionalProperties": False,
        },
    },
    ActionKind.ASK: {
        "name": "ask",
        "description": "Pause and ask the operator for required missing input.",
        "parameters": {
            "type": "object",
            "properties": {
                "question": {
                    "type": "string",
                    "description": "Question for the operator.",
                }
            },
            "required": ["question"],
            "additionalProperties": False,
        },
    },
    ActionKind.FINISH: {
        "name": "finish",
        "description": (
            "Finish the run with a concise explanation of the achieved result "
            "and any remaining limitation."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "message": {
                    "type": "string",
                    "description": "Natural-language terminal explanation.",
                }
            },
            "required": ["message"],
            "additionalProperties": False,
        },
    },
}


def validate_action_registry() -> None:
    missing = [
        kind.value
        for kind in ActionKind
        if kind != ActionKind.TOOL and kind not in _CONTROL_TOOL_SPECS
    ]
    if missing:
        raise ValueError(
            "ActionKind is missing a native control tool: " + ",".join(missing)
        )


def model_visible_capabilities(
    capabilities: Sequence[CapabilityDescriptor],
) -> tuple[CapabilityDescriptor, ...]:
    return tuple(
        item
        for item in capabilities
        if item.metadata.get("model_hidden") is not True
    )


__all__ = [
    "model_visible_capabilities",
    "validate_action_registry",
]
