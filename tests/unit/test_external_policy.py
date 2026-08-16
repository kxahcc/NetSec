from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

import pytest


def test_tool_policy_loader_reads_repo_config_and_missing_file_fails_fast(tmp_path, monkeypatch) -> None:
    from netsec_control_plane.external_policy import load_tool_policy

    policy = load_tool_policy()
    assert policy["schema_version"] == "netsec.tool_policy/1"
    assert "direct_tool_preferred" in policy
    assert "agent_spawn" in policy["direct_tool_preferred"]
    assert "node_blocked_tool_prefixes" in policy
    assert policy["node_blocked_tool_prefixes"]["host_context_bootstrap"]
    assert policy["host_common_tool_order"][0] == "curl_http_probe"
    assert "tool_hints" in policy and "subfinder" in policy["tool_hints"]

    monkeypatch.setenv("NETSEC_TOOL_POLICY_PATH", str(tmp_path / "missing.yaml"))
    with pytest.raises(FileNotFoundError):
        load_tool_policy()


def test_model_hints_skill_rules_stage_gates_load(tmp_path, monkeypatch) -> None:
    from netsec_control_plane.external_policy import (
        load_model_hints,
        load_skill_family_rules,
        load_stage_gate_requirements,
    )

    hints = load_model_hints()
    assert hints["schema_version"] == "netsec.model_hints/1"
    assert hints["node_model_hints"]["host_evidence_judge"] == "strong"
    assert hints["node_model_hints"]["web_asset_discovery"] == "fast"

    rules = load_skill_family_rules()
    assert rules["schema_version"] == "netsec.skill_family_rules/1"
    assert any(r["keyword"] == "sqli" and r["skill_ref"] == "wstg-inpv-05" for r in rules["rules"])

    gates = load_stage_gate_requirements()
    assert gates["schema_version"] == "netsec.stage_gates/1"
    assert gates["requirements"]["asset_discovery"]

    monkeypatch.setenv("NETSEC_MODEL_HINTS_PATH", str(tmp_path / "missing.yaml"))
    with pytest.raises(FileNotFoundError):
        load_model_hints()
