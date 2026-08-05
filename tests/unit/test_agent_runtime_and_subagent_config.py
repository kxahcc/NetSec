from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.agent_runtime_config import (  # noqa: E402
    AgentRuntimeConfigUpdate,
    LocalAgentRuntimeConfigStore,
)
from netsec_control_plane.subagent_profile_config import (  # noqa: E402
    LocalSubagentProfileConfigStore,
    SubagentProfileOverride,
    SubagentProfileUpdate,
    effective_subagent_profiles,
    merge_profile_override,
)
from netsec_control_plane.subagent_profiles import (  # noqa: E402
    SubagentProfile,
)


def test_agent_runtime_config_defaults_and_persistence(tmp_path: Path) -> None:
    store = LocalAgentRuntimeConfigStore(tmp_path / "agent-runtime.json")

    document = store.get_document()
    assert document.max_parallel_tasks_per_engagement == 4
    assert document.max_tasks_per_engagement == 4
    assert document.enable_knowledge_default is True

    result = store.update(
        AgentRuntimeConfigUpdate(
            max_parallel_tasks_per_engagement=2,
            max_tasks_per_engagement=8,
            enable_knowledge_default=False,
            actor_id="test",
        )
    )
    assert result.saved.max_parallel_tasks_per_engagement == 2
    assert result.saved.max_tasks_per_engagement == 8
    assert result.saved.enable_knowledge_default is False
    assert "max_parallel_tasks_per_engagement" in result.changed_fields
    assert "enable_knowledge_default" in result.changed_fields

    limits = store.effective_limits(
        fallback_max_tasks=4,
        fallback_max_parallel=4,
        fallback_max_turns=16,
        fallback_max_total_turns=120,
    )
    assert limits == (8, 2, 16, 120)

    reloaded = LocalAgentRuntimeConfigStore(tmp_path / "agent-runtime.json").get_document()
    assert reloaded.max_parallel_tasks_per_engagement == 2
    assert reloaded.enable_knowledge_default is False


def test_subagent_profile_override_merge_and_effective_list(tmp_path: Path) -> None:
    default = SubagentProfile(
        profile_id="subdomain_recon",
        name="Subdomain Recon Specialist",
        description="d",
        agent_role="web_asset_intelligence",
        worker_kind="passive_recon",
        required_tools=("subfinder", "amass_passive"),
        max_tool_calls=8,
        objective_template="default objective",
        phases=("subagent", "asset_discovery"),
    )
    store = LocalSubagentProfileConfigStore(tmp_path / "subagent-profiles.json")

    assert merge_profile_override(default, None).enabled is True
    assert merge_profile_override(default, None).overridden == ()

    store.update(
        "subdomain_recon",
        SubagentProfileUpdate(
            enabled=False,
            max_tool_calls=3,
            required_tools=("subfinder",),
            actor_id="test",
        ),
    )
    effective = effective_subagent_profiles((default,), store)
    assert len(effective) == 1
    assert effective[0].enabled is False
    assert effective[0].max_tool_calls == 3
    assert effective[0].required_tools == ("subfinder",)
    assert set(effective[0].overridden) == {"enabled", "max_tool_calls", "required_tools"}

    store.reset("subdomain_recon")
    effective_after_reset = effective_subagent_profiles((default,), store)
    assert effective_after_reset[0].enabled is True
    assert effective_after_reset[0].max_tool_calls == 8
    assert effective_after_reset[0].overridden == ()


def test_subagent_profile_override_persists_across_instances(tmp_path: Path) -> None:
    default = SubagentProfile(
        profile_id="xss_validator",
        name="XSS Channel Validator",
        description="d",
        agent_role="web_asset_intelligence",
        worker_kind="safe_validation",
        required_tools=("browser_verify",),
        max_tool_calls=8,
        objective_template="default",
        phases=("subagent", "validation"),
    )
    path = tmp_path / "subagent-profiles.json"
    LocalSubagentProfileConfigStore(path).update(
        "xss_validator",
        SubagentProfileUpdate(enabled=False, actor_id="test"),
    )

    override = LocalSubagentProfileConfigStore(path).override_for("xss_validator")
    assert override is not None
    assert override.enabled is False

    merged = merge_profile_override(default, override)
    assert merged.enabled is False
    assert merged.profile_id == "xss_validator"


def test_unknown_override_fields_are_ignored_safely(tmp_path: Path) -> None:
    store = LocalSubagentProfileConfigStore(tmp_path / "subagent-profiles.json")
    empty = store.override_for("missing")
    assert empty is None
    assert store.reset("missing") is None
    assert store.get_document().profiles == {}


def test_effective_subagent_profile_keeps_defaults_for_unoverridden_fields(tmp_path: Path) -> None:
    default = SubagentProfile(
        profile_id="knowledge_deep_dive",
        name="Knowledge Deep-Dive Specialist",
        description="d",
        skills=("knowledge",),
        agent_role="knowledge",
        worker_kind="knowledge_retriever",
        required_tools=("knowledge_search",),
        max_tool_calls=6,
        objective_template="default objective",
        phases=("subagent", "knowledge"),
    )
    store = LocalSubagentProfileConfigStore(tmp_path / "subagent-profiles.json")
    store.update(
        "knowledge_deep_dive",
        SubagentProfileUpdate(objective_template="custom objective", actor_id="test"),
    )
    effective = effective_subagent_profiles((default,), store)[0]
    assert effective.objective_template == "custom objective"
    assert effective.required_tools == ("knowledge_search",)
    assert effective.skills == ("knowledge",)
    assert effective.max_tool_calls == 6
