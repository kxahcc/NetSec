"""Two places where a word used to be the answer, and what the answer is now.

Both are the same failure in different clothes: the platform read a word -- in a page, in
an objective, in a response body -- and filed the result as a conclusion the model then
worked from.  Neither is about the target's evidence; both are about who decides.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.app import _skill_distiller_success_level  # noqa: E402
from netsec_control_plane.route_engagements_web_traffic import (  # noqa: E402
    replay_failure_category,
)


def test_the_success_level_comes_from_the_reference_not_the_wording() -> None:
    """A description that merely says "session" is not a command-primitive proof."""

    task = SimpleNamespace(
        metadata={"input_evidence_refs": ["obligation:web:endpoint:http://lab/x::::sqli"]},
        title="Session handling review",
        objective="Assess how the session layer and its access control behave",
    )

    assert _skill_distiller_success_level(task) == "l3_candidate"


def test_a_reference_states_the_level_it_reached() -> None:
    levels = {
        "l5_impact": "l5_impact",
        "l4_control": "l4_control",
        "command_primitive": "command_primitive",
        "l3_candidate": "l3_candidate",
        "stage1_candidate": "stage1_candidate",
    }
    for ref, expected in levels.items():
        task = SimpleNamespace(
            metadata={"input_evidence_refs": [f"{ref}:abc123"]},
            title="anything",
            objective="",
        )
        assert _skill_distiller_success_level(task) == expected, ref


def test_a_declared_level_still_wins() -> None:
    task = SimpleNamespace(
        metadata={"success_level": "l5_impact", "input_evidence_refs": ["l3_candidate:abc"]},
        title="anything",
        objective="",
    )

    assert _skill_distiller_success_level(task) == "l5_impact"


def test_a_page_that_mentions_a_challenge_is_not_a_waf_block() -> None:
    """The reply's status is a fact; "the WAF did it" is the reader's conclusion."""

    assert replay_failure_category(403) == "http_403"
    assert replay_failure_category(200) == ""
    assert replay_failure_category(None) == ""


def test_the_waf_inference_is_gone_from_the_source() -> None:
    """The word match lived in the route; if it comes back, this fails."""

    source = (ROOT / "services" / "control_plane" / "netsec_control_plane" / "route_engagements_web_traffic.py").read_text(
        encoding="utf-8"
    )

    assert "waf_blocked" not in source
