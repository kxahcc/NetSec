from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_runtime_v3_contracts import (  # noqa: E402
    AgentInstanceSpec,
    AgentProfileSpec,
    ExecutionPresetSpec,
    PromptDescriptionRecord,
    SkillManifest,
)


def test_agent_profile_and_skill_contracts_have_no_fixed_workflow_fields() -> None:
    forbidden = {
        "workflow",
        "workflows",
        "steps",
        "tool_sequence",
        "tool_order",
        "next_tools",
        "required_tools",
        "fixed_tools",
        "solve_steps",
    }

    assert not (set(AgentProfileSpec.model_fields) & forbidden)
    assert not (set(ExecutionPresetSpec.model_fields) & forbidden)
    assert not (set(PromptDescriptionRecord.model_fields) & forbidden)
    assert not (set(AgentInstanceSpec.model_fields) & forbidden)
    assert not (set(SkillManifest.model_fields) & forbidden)


@pytest.mark.parametrize("key", ["workflow", "steps", "tool_sequence", "next_tools"])
def test_profile_metadata_cannot_hide_a_fixed_workflow(key: str) -> None:
    with pytest.raises(ValueError, match="fixed workflow"):
        AgentProfileSpec(
            profile_id="guard-profile",
            role="security_agent",
            metadata={"nested": {key: ["tool-a", "tool-b"]}},
        )


def test_skill_metadata_cannot_hide_a_fixed_workflow() -> None:
    with pytest.raises(ValueError, match="fixed workflow"):
        SkillManifest(
            skill_id="guard-skill",
            summary="Guard fixture.",
            metadata={"required_tools": ["curl", "nmap"]},
        )


def test_preset_metadata_cannot_hide_a_fixed_workflow() -> None:
    with pytest.raises(ValueError, match="fixed workflow"):
        ExecutionPresetSpec(
            preset_id="guard-preset",
            metadata={"nested": {"tool_sequence": ["curl", "nmap"]}},
        )
