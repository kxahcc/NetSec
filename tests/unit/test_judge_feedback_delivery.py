"""F11+F31: a judge rejection must reach the next turn, bound to its channel.

The feedback helper aggregated rejections *by level*
(``l4_control_needs_evidence``) and stored the result in an event/projection key
that no prompt ever read.  So the proof-loop agent was told nothing: not which
channel was refused, not what the judge asked for, and not by whom.  These tests
pin the binding half; delivery is exercised through the live ``stage_guidance``
contract rather than a second app-side guidance helper.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

# --- binding: a decision says which channel it is about ----------------------


def test_the_host_feedback_binds_each_decision_to_its_channel() -> None:
    from netsec_control_plane.app_helpers import _host_stage_evidence_judge_feedback

    feedback = _host_stage_evidence_judge_feedback(
        (
            {
                "channel_id": "ch-1",
                "class": "sqli",
                "status": "needs_evidence",
                "evidence": "ev_1",
                "missing": ["boolean pair not reproduced", "no time delta"],
                "level": "l4_control",
                "information_source": "observation",
                "reason": "the pair came back identical",
            },
        )
    )
    row = feedback["decisions"][0]
    assert row["channel_id"] == "ch-1"
    assert row["class"] == "sqli"
    assert "boolean pair not reproduced" in row["missing"]
    # The level-level blocker stays: graph routing is keyed on it, and turning it
    # into a channel-keyed name would silently break the router.
    assert feedback["blockers"] == ["host_l4_control_needs_evidence"]


def test_the_runner_feedback_binds_too() -> None:
    from netsec_control_plane.runner_helpers import _evidence_judge_feedback

    feedback = _evidence_judge_feedback(
        (
            {
                "channel": "ch-9",
                "category": "command_injection",
                "status": "needs_evidence",
                "evidence_ref": "ev_9",
                "missing": "no canary readback",
                "level": "command_primitive",
                "information_source": "observation",
                "reason": "uploaded marker was not fetched",
            },
        )
    )
    row = feedback["decisions"][0]
    assert row["channel_id"] == "ch-9"
    assert row["class"] == "command_injection"
    assert "canary" in row["missing"]
