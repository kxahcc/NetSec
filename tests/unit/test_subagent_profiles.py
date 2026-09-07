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
    } <= profile_ids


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
    assert merged["skills"] == ("sql_injection",)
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
