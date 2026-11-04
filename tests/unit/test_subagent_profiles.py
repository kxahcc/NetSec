from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.subagent_profiles import (  # noqa: E402
    SubagentProfileRegistry,
    apply_profile_to_spawn,
)
from netsec_control_plane.route_engagements_hosts import _category_fanout_profile  # noqa: E402


def test_profile_registry_loads_bundled_profiles() -> None:
    registry = SubagentProfileRegistry.from_yaml("configs/subagent-profiles.yaml")
    profile_ids = {profile.profile_id for profile in registry.list()}
    assert {
        "subdomain_recon",
        "web_surface_prober",
        "sql_injection_validator",
        "xss_validator",
        "evidence_reviewer",
        "knowledge_deep_dive",
        "file_upload_validator",
        "path_traversal_validator",
        "csrf_validator",
    } <= profile_ids


def test_profiles_reference_approved_skills() -> None:
    from netsec_skill_service import SkillRegistry

    profile_registry = SubagentProfileRegistry.from_yaml("configs/subagent-profiles.yaml")
    skill_names = {skill.name for skill in SkillRegistry().list_skills()}

    missing = {
        skill_name
        for profile in profile_registry.list()
        for skill_name in profile.skills
        if skill_name not in skill_names
    }
    assert not missing, f"subagent profiles reference missing skills: {sorted(missing)}"


def test_profiles_reference_registered_or_bootstrap_tools() -> None:
    from agent.core.tool_registry import ToolRegistry
    from agent.integrations.mcp import BOOTSTRAP_TOOL_IDS

    profile_registry = SubagentProfileRegistry.from_yaml("configs/subagent-profiles.yaml")
    tool_ids = {tool.id for tool in ToolRegistry.from_file("configs/tool-registry.yaml").list(include_hidden=True)}
    allowed = tool_ids | BOOTSTRAP_TOOL_IDS

    missing = {
        tool_id
        for profile in profile_registry.list()
        for tool_id in profile.required_tools
        if tool_id not in allowed
    }
    assert not missing, f"subagent profiles reference missing tools: {sorted(missing)}"


def test_category_fanout_selects_dedicated_validators() -> None:
    assert _category_fanout_profile("sqli") == "sql_injection_validator"
    assert _category_fanout_profile("xss") == "xss_validator"
    assert _category_fanout_profile("command_injection") == "command_injection_validator"
    assert _category_fanout_profile("file_upload") == "file_upload_validator"
    assert _category_fanout_profile("path_traversal") == "path_traversal_validator"
    assert _category_fanout_profile("csrf") == "csrf_validator"
    assert _category_fanout_profile("novel-protocol-state-confusion") == "web_validation_generalist"


def test_apply_profile_to_spawn_overrides_role_worker_and_objective() -> None:
    registry = SubagentProfileRegistry.from_yaml("configs/subagent-profiles.yaml")
    profile = registry.get("sql_injection_validator")
    assert profile is not None

    merged = apply_profile_to_spawn(
        profile,
        requested_name="",
        requested_task="Check /search?id= on target.example",
        requested_skills=("sql_injection",),
        requested_agent_role="subagent",
        requested_worker_kind="subagent",
    )

    assert merged["name"] == "SQLi Channel Validator"
    assert merged["agent_role"] == "web_asset_intelligence"
    assert merged["worker_kind"] == "safe_validation"
    assert set(merged["skills"]) >= {"wstg-inpv-05", "wstg-injection", "sql_injection"}
    assert "Agent task:" in merged["task"]
    assert merged["metadata"]["subagent_profile"] == "sql_injection_validator"
    assert merged["metadata"]["profile_max_tool_calls"] == 16


def test_apply_profile_keeps_model_skills_and_task() -> None:
    registry = SubagentProfileRegistry.from_yaml("configs/subagent-profiles.yaml")
    profile = registry.get("subdomain_recon")
    assert profile is not None

    merged = apply_profile_to_spawn(
        profile,
        requested_name="Custom Recon",
        requested_task="Enumerate api.example",
        requested_skills=("subdomain_enumeration", "dns"),
        requested_agent_role="web_asset_intelligence",
        requested_worker_kind="passive_recon",
    )

    assert merged["name"] == "Custom Recon"
    assert merged["skills"] == ("subdomain_enumeration", "dns")
    assert "Enumerate api.example" in merged["task"]
