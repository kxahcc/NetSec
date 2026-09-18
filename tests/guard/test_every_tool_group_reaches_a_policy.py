"""A tool's group must be nameable by *some* strategy (C.66c), and the gap is counted.

Visibility is decided by one lookup: ``_tool_group_for_registry_tool`` maps
``(tool_id, category)`` to a group, and each role's safety policy names the groups it
allows and blocks.  When no rule matches, the fallback is the tool's raw ``category``.
A category no policy names is therefore not "blocked" -- the tool is **dropped from
every role's catalog without anything saying so**, while the worker prompts still tell
the model to call it.

That is how all 139 skills and the run-history reader were unreachable at the same time
as being *required* (measured 2026-09-19: ``skill_memory`` and ``execution_history`` were
the raw categories and no policy list contains either).  Three tools were repaired by
hand before this guard existed; what it adds is the general rule the review asked for.

Measured on the native registry the same day: **52 of the 154 LLM-visible tools** map to
a group no strategy names.  That number is a decision, not a typo -- mapping
``zap_active_scan`` into a group Stage 1 already allows, for instance, changes what Stage
1 is permitted to run, and 18 of these 52 are the very tools C.67 counts as
"required but hidden".  So this file does what C.67's own guard does: it keeps the gap
**counted instead of silent** -- the set may shrink, it must not grow.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane import tool_capabilities as capabilities  # noqa: E402
from netsec_control_plane.app_helpers import _build_agent_safety_policy  # noqa: E402
from netsec_v2_contracts import RiskMode, ScopePolicySnapshot  # noqa: E402

TOOLS_PATH = ROOT / "configs" / "tool-registry.yaml"

#: group -> the LLM-visible tools that map to it, measured 2026-09-19.  The key is the raw
#: category the classifier fell through to; no policy's allow or block list contains it.
#: A new entry means a capability silently left the Agent's reach (fail the build); a
#: removed entry means it became reachable again (record it in the same commit).
_PINNED: dict[str, tuple[str, ...]] = {
    "agent_coordination": (
        "agent_finish",
        "agent_send_message",
        "agent_spawn",
        "agent_stop",
        "agent_view_graph",
        "agent_wait",
    ),
    "analysis": ("burp_findings", "burp_scan_status", "burp_status"),
    "api_testing": ("api_contract_import", "api_contract_list", "api_contract_plan"),
    "attack_chain_orchestration": (
        "attack_chain_advance",
        "attack_chain_rollback",
        "attack_chain_view",
    ),
    "cloud_assets": ("cloudlist_assets",),
    "database_client": ("impacket_mssqlclient",),
    "discovery": ("naabu_top_ports",),
    "dns_enumeration": (
        "alterx_generate",
        "dnsrecon_enum",
        "dnsx_probe",
        "shuffledns_bruteforce",
    ),
    "governance": (
        "action_classify",
        "action_mark_executed",
        "action_register",
        "action_rollback",
    ),
    "network_expansion": ("mapcidr_expand",),
    "offline_analysis": ("hashcat_offline_audit", "john_offline_audit"),
    "payload_generation": ("payload_generate",),
    "proxy_tunnel": ("tcp_send_raw",),
    "secret_scanning": ("secret_scan_run",),
    "service_audit": ("ssh_audit_scan",),
    "target_discovery": ("arp_scan_discovery", "fping_sweep"),
    "tls_analysis": ("tlsx_probe",),
    "token_analysis": ("jwt_tool_analyze",),
    "tool_registry": (
        "tool_inventory_query",
        "tool_registration_enable",
        "tool_registration_propose",
    ),
    "vulnerability_intelligence": ("cve_lookup",),
    "windows_enumeration": (
        "enum4linux_ng",
        "netexec_protocol_enum",
        "smbclient_enum",
        "smbmap_share_enum",
    ),
    "windows_remote_exec": ("impacket_psexec",),
    "wordlist_generation": ("cewl_wordlist",),
    "zap_analysis": (
        "zap_active_scan",
        "zap_findings",
        "zap_scan_status",
        "zap_spider",
        "zap_status",
    ),
}


def _scope(risk_mode: RiskMode) -> ScopePolicySnapshot:
    return ScopePolicySnapshot(
        snapshot_id="scope-guard-tool-group",
        engagement_id="eng-guard-tool-group",
        allowed_roots=("http://lab.test",),
        risk_mode=risk_mode,
    )


def _known_groups() -> set[str]:
    """Every group any strategy can name, read from the product rather than restated."""

    policies = (
        _build_agent_safety_policy(
            agent_role="web_asset_intelligence",
            flow_state=None,
            host_run=None,
            scope_snapshot=_scope(RiskMode.SAFE_MODE),
        ),
        _build_agent_safety_policy(
            agent_role="host_pentest",
            flow_state=None,
            host_run=None,
            scope_snapshot=_scope(RiskMode.OPEN_MODE),
        ),
        _build_agent_safety_policy(
            agent_role="host_pentest",
            flow_state=None,
            host_run=None,
            scope_snapshot=_scope(RiskMode.SAFE_MODE),
        ),
        _build_agent_safety_policy(
            agent_role="host_pentest",
            flow_state=None,
            host_run=None,
            scope_snapshot=_scope(RiskMode.MANUAL_REVIEW),
        ),
    )
    known: set[str] = set()
    for policy in policies:
        known |= set(policy.allowed_tool_groups)
        known |= set(policy.blocked_tool_groups)
    return known


def _orphans(tools: list[tuple[str, str]], known: set[str]) -> dict[str, tuple[str, ...]]:
    """``group -> (tool ids)`` for every tool whose group no strategy can name."""

    found: dict[str, list[str]] = {}
    for tool_id, category in tools:
        group = capabilities._tool_group_for_registry_tool(tool_id, category)
        if group not in known:
            found.setdefault(group, []).append(tool_id)
    return {group: tuple(sorted(ids)) for group, ids in sorted(found.items())}


def _visible_tools() -> list[tuple[str, str]]:
    """The model-facing half of the registry; a tool it may never see is not a loss."""

    registry = capabilities._load_registry(str(TOOLS_PATH), [])
    return [
        (tool.id, str(tool.category or ""))
        for tool in registry.list(include_hidden=True)
        if getattr(tool, "visible_to_llm", False)
    ]


def test_no_visible_tool_moves_into_a_group_no_strategy_names() -> None:
    measured = _orphans(_visible_tools(), _known_groups())

    assert measured.keys() == _PINNED.keys(), (
        "the groups with no strategy behind them changed.\n"
        f"  newly orphaned: {sorted(set(measured) - set(_PINNED))}\n"
        f"  no longer orphaned: {sorted(set(_PINNED) - set(measured))}\n"
        "A new group is a capability that silently left the Agent's reach; a removed one "
        "is progress -- update this list in the same commit (C.67, C.66c)."
    )
    for group, tools in measured.items():
        assert tools == _PINNED[group], (
            f"{group}: the tools behind this orphaned group changed.\n"
            f"  newly orphaned: {sorted(set(tools) - set(_PINNED[group]))}\n"
            f"  no longer orphaned: {sorted(set(_PINNED[group]) - set(tools))}"
        )


def test_the_check_notices_a_group_no_strategy_names() -> None:
    """Non-vacuity: the rule has to catch a group nobody names, not just pass."""

    known = _known_groups()
    assert "a_group_no_strategy_names" not in known
    assert _orphans([("synthetic_tool", "a_group_no_strategy_names")], known) == {
        "a_group_no_strategy_names": ("synthetic_tool",)
    }
