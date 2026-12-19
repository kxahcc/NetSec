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
a group no strategy names.  That number was a decision, not a typo -- mapping
``zap_active_scan`` into a group Stage 1 already allows, for instance, changes what Stage
1 is permitted to run, and 18 of these 52 are the very tools C.67 counts as
"required but hidden".  So this file did what C.67's own guard does: it kept the gap
**counted instead of silent**.

The count is now zero, and the padding is gone with it.  On 2026-09-21 the risk-mode
envelopes were made honest instead of pinned: a mode that names no group list means *no
group filter* (``open_mode`` and ``manual_review`` both do), so a group can no longer fall
through the cracks of a hand-written list -- the list itself was the defect, and
``test_risk_mode_envelopes_are_ordered.py`` is the guard that keeps it from coming back.
This file keeps the remaining half: a visible tool whose group is reachable in *no* mode.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane import tool_capabilities as capabilities  # noqa: E402
from netsec_control_plane.app_helpers import _build_agent_safety_policy  # noqa: E402
from netsec_v2_contracts import RiskMode, ScopePolicySnapshot  # noqa: E402

TOOLS_PATH = ROOT / "configs" / "shared" / "tool-registry.yaml"

#: group -> the LLM-visible tools that map to it, where no mode can reach it.  Empty since
#: the modes stopped naming hand-written lists: the 26 groups that used to sit here (52
#: tools, ``zap_analysis`` and ``dns_enumeration`` among them) are inside every mode's
#: envelope now.  A non-empty entry means a group went back to being unreachable, and the
#: build must fail with the group and its tools named (C.67, C.66c, C.199 follow-up).
_PINNED: dict[str, tuple[str, ...]] = {}


def _scope(risk_mode: RiskMode) -> ScopePolicySnapshot:
    return ScopePolicySnapshot(
        snapshot_id="scope-guard-tool-group",
        engagement_id="eng-guard-tool-group",
        allowed_roots=("http://lab.test",),
        risk_mode=risk_mode,
    )


def _known_groups(universe: set[str]) -> set[str]:
    """Every group some strategy can reach, read from the product rather than restated.

    A policy that names no allow list reaches every group (``_allowed_by_groups`` treats an
    empty allow list as "no filter"), so the universe itself joins the reachable set.  Read
    the other way -- union of the lists as written -- an unrestricted mode would contribute
    nothing and every one of its groups would look orphaned.
    """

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
        allowed = set(policy.allowed_tool_groups)
        known |= allowed if allowed else set(universe)
        known |= set(policy.blocked_tool_groups)
    return known


def _orphans(tools: list[tuple[str, str]], known: set[str]) -> dict[str, tuple[str, ...]]:
    """``group -> (tool ids)`` for every tool whose group no strategy can reach."""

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
    tools = _visible_tools()
    universe = {capabilities._tool_group_for_registry_tool(tool_id, category) for tool_id, category in tools}
    measured = _orphans(tools, _known_groups(universe))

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

    known = _known_groups({"safe_validation"})
    assert "a_group_no_strategy_names" not in known
    assert _orphans([("synthetic_tool", "a_group_no_strategy_names")], known) == {
        "a_group_no_strategy_names": ("synthetic_tool",)
    }
