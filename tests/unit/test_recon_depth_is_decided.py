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
sys.path.insert(0, str(ROOT / "services" / "api"))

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
