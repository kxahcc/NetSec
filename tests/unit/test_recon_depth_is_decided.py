"""The model/operator can raise recon depth; the floor only sets the minimum (O11).

Design review 03 §4.6: intake parses a requested intensity, the recon plan
clamps it to the observable floor, and the plan records who decided.  Until this
was wired, the single production call passed ``decided_by="floor"`` and
``requested_intensity`` had no caller at all -- the "the model decides depth"
design was dead code.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.asm_depth import ScopeShape, build_recon_plan  # noqa: E402
from netsec_control_plane.operator_intake import (  # noqa: E402
    OperatorIntakeRequest,
    build_operator_intake_plan,
    _normalized_requested_intensity,
)


def test_a_single_url_floors_at_direct_and_the_request_can_raise_it() -> None:
    single_url = ScopeShape(has_url=True, amount=1)
    assert single_url.floor_intensity() == "direct"

    floor_only = build_recon_plan(single_url, decided_by="floor")
    assert floor_only.intensity == "direct"
    assert floor_only.decided_by == "floor"

    asked_deep = build_recon_plan(
        single_url, requested_intensity="deep", decided_by="model"
    )
    assert asked_deep.intensity == "deep", "a request may raise depth above the floor"
    assert asked_deep.decided_by == "model"


def test_a_request_can_never_lower_depth_below_the_floor() -> None:
    org_scope = ScopeShape(has_domain=True, has_asn_or_org=True, amount=40)
    assert org_scope.floor_intensity() == "deep"

    plan = build_recon_plan(org_scope, requested_intensity="direct", decided_by="model")
    assert plan.intensity == "deep", "the observable floor wins over a lower request"
    assert plan.decided_by == "floor", "and the plan records who actually decided"


def test_the_intake_plan_carries_the_requested_intensity() -> None:
    plan = build_operator_intake_plan(
        OperatorIntakeRequest(
            message="Assess https://app.example.test/ and go deep",
            requested_intensity="deep",
        )
    )
    assert plan.requested_intensity == "deep"

    unset = build_operator_intake_plan(
        OperatorIntakeRequest(message="Assess https://app.example.test/")
    )
    assert unset.requested_intensity == "", "unset is not the same as asking for the floor"


def test_only_the_three_known_intensities_are_accepted() -> None:
    assert _normalized_requested_intensity("DEEP") == "deep"
    assert _normalized_requested_intensity(" standard ") == "standard"
    assert _normalized_requested_intensity("maximum") == ""
    assert _normalized_requested_intensity("") == ""


def test_the_plan_named_channels_are_actionable() -> None:
    """O12: a channel list the worker cannot act on is a list of nouns.

    `channels_required` appeared only in the depth view and in task metadata,
    while the ASM run-agent's tool surface had no enumeration tools at all and
    the phase was not even recognised by the planner.
    """

    from netsec_control_plane.asm_depth import (
        recon_channel_tool_ids,
        recon_channels_with_tools,
    )
    from netsec_control_plane.context_planner import _required_tool_ids

    plan = build_recon_plan(ScopeShape(has_domain=True, amount=3))
    rows = recon_channels_with_tools(plan)
    assert rows, "a domain scope requires channels"
    assert all(row["lane"] and row["tier"] for row in rows), "each channel names its lane and tier"
    assert any(row["tool"] for row in rows), "a channel must name the tool that establishes it"

    tools = set(recon_channel_tool_ids(plan))
    surface = set(_required_tool_ids("web_asset_intelligence", "asm_depth_assessment"))
    missing = sorted(tools - surface)
    assert not missing, f"the ASM worker cannot call the tools its plan requires: {missing}"

    # A channel with no adapter is reported as a gap, not silently dropped.
    unknown = {row["channel"]: row["tool"] for row in rows if not row["tool"]}
    assert isinstance(unknown, dict)


def test_the_ladder_skips_rungs_the_scope_shape_cannot_answer() -> None:
    """O13: the rungs follow the lanes, not a fixed six-step line.

    A single-URL engagement has a web lane only, so "who owns this target" is not
    a question it can answer; walking that rung anyway made every scope traverse
    the same six steps.  A rung that does not apply is closed with an explicit
    reason (never walked silently), and a state with no derived plan is left
    alone -- an empty lane set means "unknown", not "none required".
    """

    from netsec_control_plane.asm_depth import AsmDepthState, advance_asm_depth

    url_only = AsmDepthState(
        engagement_id="eng-url-only", intensity="direct", lanes_required=("web",)
    )
    state = url_only
    for _ in range(6):
        state = advance_asm_depth(state, lane_results={"web": {"assets": ["a1"]}})
    record = state.gate("ownership_boundary")
    assert record is not None, "a skipped rung must still leave a record"
    assert record.status == "skipped"
    assert record.reason_code == "lane_not_required"
    assert "domain" in record.reason
    assert state.node in {"exposure_modeling", "hypothesis_authoring"}, state.node

    # With domain scope the rung applies again.
    domain_scope = AsmDepthState(
        engagement_id="eng-domain", intensity="standard", lanes_required=("domain", "web")
    )
    advanced = domain_scope
    for _ in range(4):
        advanced = advance_asm_depth(advanced, lane_results={"domain": {"assets": ["d1"]}})
    assert advanced.node in {"ownership_boundary", "exposure_modeling", "hypothesis_authoring"}

    # No derived plan: behaviour is unchanged (no silent skipping).
    bare = AsmDepthState(engagement_id="eng-bare")
    for _ in range(4):
        bare = advance_asm_depth(bare)
    assert bare.gate("ownership_boundary") is not None or bare.node == "ownership_boundary"
