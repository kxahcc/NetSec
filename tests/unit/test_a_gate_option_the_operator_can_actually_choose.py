"""Every decision a gate declares must be a decision the run can act on.

The target-selection gate declares three options -- ``prepare_host_runs``,
``return_to_web_assessment``, ``pause`` (``state.py``) -- while the interrupt layer spoke a
different vocabulary, ``approve`` / ``reject`` / ``cancel``, with no mapping between them.
So an operator could only ever choose the first option: choosing "go back to the survey"
had nothing to send and nothing to route on, which is a button that does nothing.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_agent_framework.runtime import _resolve_gate_decision  # noqa: E402
from netsec_agent_framework.state import default_human_interrupts  # noqa: E402


def _selection_gate() -> tuple:
    return tuple(
        item for item in default_human_interrupts() if item.interrupt_id == "select_stage2_targets"
    )


def test_the_declared_options_are_the_decisions_this_layer_understands() -> None:
    """The declaration and the mapping must name the same set."""

    gate = _selection_gate()[0]
    for option in gate.decision_options:
        resolved = _resolve_gate_decision(
            {"decision": option}, interrupts=(gate,), node_id="decide"
        )
        assert resolved["approve"] or resolved["park"] or resolved["metadata"].get(
            "gate_decision"
        ), f"option {option!r} resolves to nothing"


def test_preparing_is_approval_and_going_back_is_not() -> None:
    gate = _selection_gate()[0]

    prepare = _resolve_gate_decision(
        {"decision": "prepare_host_runs"}, interrupts=(gate,), node_id="decide"
    )
    back = _resolve_gate_decision(
        {"decision": "return_to_web_assessment", "reason": "coverage is thin"},
        interrupts=(gate,),
        node_id="decide",
    )

    assert prepare["approve"] is True and prepare["park"] is False
    assert back["approve"] is False and back["park"] is False
    assert back["metadata"]["gate_decision"] == "return_to_web_assessment"
    assert back["metadata"]["gate_ids"] == ["select_stage2_targets"]
    assert back["next_action"] == "coverage is thin"


def test_pausing_parks_the_node_and_says_so() -> None:
    gate = _selection_gate()[0]

    paused = _resolve_gate_decision(
        {"decision": "pause"}, interrupts=(gate,), node_id="decide"
    )

    assert paused["park"] is True
    assert paused["blockers"] == ("operator_pause:decide",)
    assert paused["metadata"]["gate_decision"] == "pause"


def test_an_unanswered_gate_still_approves() -> None:
    """The auto-approval path sends ``approve``; an absent decision must behave the same."""

    assert _resolve_gate_decision(None)["approve"] is True
    assert _resolve_gate_decision({"decision": "approve"})["approve"] is True
