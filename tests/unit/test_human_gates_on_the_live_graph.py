"""The operator gates have to fire on the graph that is running (C47, 2026-09-18).

Measured while deleting the methodology graph: every gate in ``interrupts_for_node`` was
keyed on a *deleted* node name (``target_selection``, ``host_pentest``), so on the
obligation graph **no gate could fire at all** -- four tests that expected an
``interrupted`` run got a ``blocked`` one instead.  A gate that cannot fire is worse than
a missing feature: it reads like a safety net that is present.

Which role carries which gate is a design decision, not an implementation detail
(objective item 1 wants a human override on the selection layer; item 4 wants a
high-risk action gate on the proof of an obligation), so it is written down once:

* ``enumerate`` -- scope confirmation and asset approval: nothing becomes work before the
  operator has said the run is authorized, so the gate sits where a unit first becomes
  something the run would probe;
* ``decide`` -- the selection layer: the operator may override the chosen targets;
* ``prove``  -- the disposal lane: a high-risk action needs approval;
* ``verify`` / ``close`` -- no gate.

Skill publication is **not** a graph node: distillation happens after ``close``, and its
approval is already the rule that only approved Skills are readable.  That one gate
belongs to the shell; this file pins that it does not fire inside the graph, so nobody
re-adds it by accident.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for candidate in (ROOT / "packages" / "contracts", ROOT / "services" / "agent-framework"):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from netsec_agent_framework.graph_semantics import interrupts_for_node  # noqa: E402
from netsec_agent_framework.graph_spec import canonical_graph_spec  # noqa: E402
from netsec_agent_framework.obligation_graph_spec import OBLIGATION_GRAPH_NODES  # noqa: E402
from netsec_agent_framework.state import NetSecAgentGlobalState  # noqa: E402


def _state(**metadata: object) -> NetSecAgentGlobalState:
    return NetSecAgentGlobalState(engagement_id="eng-gate-1", metadata=dict(metadata))


def _gate_ids(node_id: str, state: NetSecAgentGlobalState) -> tuple[str, ...]:
    return tuple(item.interrupt_id for item in interrupts_for_node(node_id, state))


def _authorized(**metadata: object) -> NetSecAgentGlobalState:
    return NetSecAgentGlobalState(
        engagement_id="eng-gate-1",
        scope_snapshot_id="scope-1",
        approved_asset_ids=("asset_url_1",),
        metadata=dict(metadata),
    )


def test_an_unconfirmed_scope_interrupts_before_anything_is_enumerated() -> None:
    """Scope is what makes a probe authorized, so the gate precedes the work."""

    assert _gate_ids("enumerate", _state()) == ("confirm_scope",)


def test_candidate_assets_that_are_not_approved_interrupt_at_enumerate() -> None:
    state = NetSecAgentGlobalState(
        engagement_id="eng-gate-1",
        scope_snapshot_id="scope-1",
        candidate_asset_ids=("asset_url_1",),
    )

    assert _gate_ids("enumerate", state) == ("approve_assets",)


def test_a_confirmed_scope_with_approved_assets_does_not_interrupt() -> None:
    assert _gate_ids("enumerate", _authorized()) == ()


def test_the_selection_gate_fires_on_decide() -> None:
    """A run with candidate targets and no operator choice waits for that choice."""

    assert _gate_ids("decide", _authorized(stage2_ready_asset_ids=["asset_url_1"])) == (
        "select_stage2_targets",
    )


def test_the_selection_gate_stops_firing_once_the_operator_has_chosen() -> None:
    chosen = _authorized(stage2_ready_asset_ids=["asset_url_1"]).model_copy(
        update={"selected_target_ids": ("asset_url_1",)}
    )

    assert _gate_ids("decide", chosen) == ()


def test_the_selection_gate_does_not_fire_without_anything_to_select() -> None:
    assert _gate_ids("decide", _authorized()) == ()


def test_the_high_risk_gate_fires_on_prove() -> None:
    assert _gate_ids("prove", _authorized(requires_high_risk_gate=True)) == (
        "approve_high_risk_host_action",
    )
    assert _gate_ids("prove", _authorized()) == ()


def test_no_gate_fires_on_the_roles_that_carry_none() -> None:
    """A gate on a node that does not need one would stop work for nothing."""

    state = NetSecAgentGlobalState(
        engagement_id="eng-gate-1",
        candidate_asset_ids=("asset_url_1",),
        metadata={"stage2_ready_asset_ids": ["asset_url_1"], "requires_high_risk_gate": True},
    )
    for node_id in ("verify", "close"):
        assert _gate_ids(node_id, state) == (), node_id


def test_a_deleted_node_name_carries_no_gate() -> None:
    """One vocabulary: the gate fires on the live node, not on the old spelling of it.

    The declarations in ``default_human_interrupts`` still name the nodes the methodology
    graph had (collapsing those names is the deletion wave's job); what must not happen is
    a *second* place that fires gates, keyed on a node no graph has.
    """

    state = NetSecAgentGlobalState(
        engagement_id="eng-gate-1",
        scope_snapshot_id="",
        candidate_asset_ids=("asset_url_1",),
        metadata={"stage2_ready_asset_ids": ["asset_url_1"], "requires_high_risk_gate": True},
    )
    for legacy in ("target_selection", "host_pentest", "scope_confirmation", "asset_review", "skill_distiller"):
        assert _gate_ids(legacy, state) == (), legacy


def test_every_declared_gate_is_owned_by_a_role_or_the_shell() -> None:
    """A declared gate that is neither in-graph nor shell-owned is a gate nobody runs."""

    from netsec_agent_framework.graph_semantics import (
        ROLE_CARRYING_GATE,
        SHELL_OWNED_GATES,
    )
    from netsec_agent_framework.state import default_human_interrupts

    declared = {item.interrupt_id for item in default_human_interrupts()}
    assert declared == set(ROLE_CARRYING_GATE) | SHELL_OWNED_GATES, (
        "every declared gate has exactly one owner"
    )
    carried = set(ROLE_CARRYING_GATE.values())
    assert carried <= set(OBLIGATION_GRAPH_NODES), (
        f"a gate is carried by a node the graph does not have: {sorted(carried)}"
    )
    # And the graph the product runs declares them, so the console can render them.
    declared_in_spec = {item["interrupt_id"] for item in canonical_graph_spec().human_interrupts}
    assert declared <= declared_in_spec
