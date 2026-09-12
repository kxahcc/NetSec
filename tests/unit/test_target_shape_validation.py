"""P3: the authorization must name canonical, usable targets.

The recorded acceptance run was authorized with
``allowed_roots = ['192.168.78.1', '192.168.78.1/32', '78.1']`` while the real
entry point was ``http://192.168.78.1:9100/login.php``; Stage 1 then produced 4
assets.  These tests pin the intake/creation checks that reject that shape and
keep the operator's URL as the scope root.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.engagements import (  # noqa: E402
    EngagementCreateRequest,
    create_scope_policy_snapshot,
    target_shape_problems,
    target_shape_warnings,
)
from netsec_control_plane.operator_intake import (  # noqa: E402
    OperatorIntakeRequest,
    OperatorIntakeTarget,
    _allowed_roots_from_targets,
    _split_allowed_roots,
    build_operator_intake_plan,
)


def test_bare_ip_only_target_warns_with_an_actionable_hint() -> None:
    # Direct-host testing of an exact IP is a supported flow, so it is a hint
    # the operator reads, not a hard rejection.
    assert target_shape_problems(root_domains=("192.168.78.1",)) == ()
    hints = target_shape_warnings(root_domains=("192.168.78.1",))
    assert hints
    joined = " ".join(hints)
    assert "裸 IP" in joined
    assert "9100" in joined or "端口" in joined
    # With an explicit URL/CIDR alongside it there is nothing to warn about.
    assert target_shape_warnings(
        root_domains=("192.168.78.1",),
        root_urls=("http://192.168.78.1:9100/login.php",),
    ) == ()


def test_truncated_ip_root_is_rejected() -> None:
    problems = target_shape_problems(root_domains=("78.1",))
    assert problems
    joined = " ".join(problems)
    assert "78.1" in joined
    assert "截断" in joined or "规范" in joined


def test_canonical_targets_are_accepted() -> None:
    project = EngagementCreateRequest(
        engagement_id="eng-shape-ok",
        root_urls=("http://192.168.78.1:9100/login.php",),
        root_domains=("example.test",),
        cidrs=("192.168.78.0/24",),
        asns=("AS15169",),
    )
    assert target_shape_problems(
        root_domains=project.root_domains,
        root_urls=project.root_urls,
        cidrs=project.cidrs,
        asns=project.asns,
    ) == ()
    snapshot = create_scope_policy_snapshot(project)
    assert "http://192.168.78.1:9100/login.php" in snapshot.allowed_roots
    assert "example.test" in snapshot.allowed_roots
    assert "192.168.78.0/24" in snapshot.allowed_roots


def test_truncated_root_can_not_be_created_but_bare_ip_still_can() -> None:
    with pytest.raises(ValueError) as error:
        create_scope_policy_snapshot(
            EngagementCreateRequest(
                engagement_id="eng-shape-bad",
                root_domains=("192.168.78.1", "78.1"),
                cidrs=("192.168.78.1/32",),
            )
        )
    message = str(error.value)
    assert "78.1" in message

    # The supported direct-host flow (exact IP) must keep working.
    snapshot = create_scope_policy_snapshot(
        EngagementCreateRequest(engagement_id="eng-shape-ip", root_domains=("10.10.10.5",))
    )
    assert "10.10.10.5" in snapshot.allowed_roots


def test_url_target_keeps_its_origin_as_the_scope_root() -> None:
    target = OperatorIntakeTarget(
        target_type="url",
        value="http://192.168.78.1:9100/login.php",
        host="192.168.78.1",
        port=9100,
        scheme="http",
        path="/login.php",
    )
    roots = _allowed_roots_from_targets((target,))
    root_domains, root_urls, cidrs, asns = _split_allowed_roots(roots)
    assert root_urls == ("http://192.168.78.1:9100/",)
    assert "192.168.78.1" not in root_domains
    assert (cidrs, asns) == ((), ())


def test_intake_plan_warns_about_a_bare_ip_only_request() -> None:
    plan = build_operator_intake_plan(
        OperatorIntakeRequest(
            message="测一下 192.168.78.1",
            explicit_targets=("192.168.78.1",),
        )
    )
    assert not [blocker for blocker in plan.blockers if "192.168.78.1" in blocker]
    assert any("裸 IP" in warning for warning in plan.warnings)
