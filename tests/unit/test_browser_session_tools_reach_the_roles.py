"""The role that must acquire a session can see the session tools (F81).

r22 (2026-09-17): the platform's own repair line said "Repair or register
missing native Tool Runtime capabilities: ... browser_session_observe ...", the
existence/access guidance told the model to handle the auth wall ("credential
leak search, test_identity_read, bounded hydra, browser challenge handling"),
and the runtime never once called ``browser_session_create`` -- because only
``browser_session_observe`` was on the required list for the Host role and
Stage 1 had none of them.  A capability the guidance names must be in the
model's hands, in the role that needs it.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.tool_capabilities import build_agent_tool_catalog  # noqa: E402
from netsec_control_plane.app_helpers import _build_agent_safety_policy  # noqa: E402
from netsec_v2_contracts import ScopePolicySnapshot  # noqa: E402

SESSION_TOOLS = {
    "browser_session_create",
    "browser_session_observe",
    "browser_session_list",
    "browser_session_mark_solved",
    # F80: the login action is how a session is *acquired*; without it the
    # family can only reuse or observe sessions that already exist.
    "web_login_form",
}


def _callable_ids(agent_role: str, phase: str) -> set[str]:
    catalog = build_agent_tool_catalog(
        agent_role=agent_role,  # type: ignore[arg-type]
        current_phase=phase,
        tools_path="configs/shared/tool-registry.yaml",
    )
    return {
        tool.tool_id
        for tool in (*catalog.callable_tools, *catalog.gated_tools)
    }


def test_stage_one_can_create_a_session_for_the_crawler() -> None:
    callable_ids = _callable_ids("web_asset_intelligence", "web_enumeration")

    missing = SESSION_TOOLS - callable_ids
    assert not missing, f"Stage 1 cannot see {sorted(missing)}"


def test_the_host_role_can_create_and_reuse_sessions() -> None:
    callable_ids = _callable_ids("host_pentest", "validation")

    missing = SESSION_TOOLS - callable_ids
    assert not missing, f"Host cannot see {sorted(missing)}"


CREDENTIAL_TOOLS = {"credential_candidate_query", "test_identity_read"}


def test_both_roles_can_reach_the_approved_credential_sources() -> None:
    """§10 decisions 1 and 4: the generic candidate set and the engagement's
    registered identities must be in hand where the auth wall is handled."""

    for agent_role, phase in (
        ("web_asset_intelligence", "web_enumeration"),
        ("host_pentest", "validation"),
    ):
        callable_ids = _callable_ids(agent_role, phase)
        missing = CREDENTIAL_TOOLS - callable_ids
        assert not missing, f"{agent_role} cannot see {sorted(missing)}"


def test_the_stage_one_policy_allows_the_groups_it_now_needs() -> None:
    """The effective gate is the safety policy's group allow-list, not the
    required-id set: the catalog API passes those groups in, so a missing group
    removes the tool no matter what the catalog would otherwise include."""

    policy = _build_agent_safety_policy(
        agent_role="web_asset_intelligence",
        flow_state=None,
        host_run=None,
        scope_snapshot=ScopePolicySnapshot(
            snapshot_id="scope-policy-test",
            engagement_id="eng-policy",
            allowed_roots=("http://target.test/",),
        ),
    )

    for group in ("safe_validation", "test_identity", "credential_planning"):
        assert group in policy.allowed_tool_groups, group
    # Brute force stays out of the ASM lane.
    assert "credential_attack" in policy.blocked_tool_groups
