"""Open mode may only auto-approve the target-selection gate when there is something to
prepare.

The gate declares three decisions -- ``prepare_host_runs``, ``return_to_web_assessment``,
``pause`` (``state.py``) -- and the autonomous path can only take the first.  It used to
take it unconditionally, so a gate raised while nothing was ready was approved into an
empty selection, and the record then read as "these targets were chosen".  The display
path already refuses to present the gate over an empty eligible set; the autonomous path
now refuses to approve it, records why, and leaves it parked.

This is a source guard because the behaviour lives in a loop over checkpoints that is
expensive to build as a fixture -- and because the shape being protected ("read the one
eligibility rule, and do not resume when it names nothing") is exactly what a later edit
would quietly drop.
"""

from __future__ import annotations

import inspect
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))


def _conditional_on_a_ready_reading(source: str) -> bool:
    """The gate's auto-approval reads the one rule and stops when it names nothing."""

    block = re.search(
        r'if "select_stage2_targets" in interrupt_ids:(?P<body>.*?)\n        resume_request = ',
        source,
        re.S,
    )
    if block is None:
        return False
    body = block.group("body")
    return (
        "_stage2_eligible_selection(" in body
        and "_record_host_lane_gap(" in body
        and "break" in body
    )


def test_the_auto_approval_is_conditional() -> None:
    from netsec_control_plane import agent_framework_bridge as bridge

    source = inspect.getsource(bridge._auto_resume_open_mode_gates)
    assert _conditional_on_a_ready_reading(source), (
        "the autonomous path must read _stage2_eligible_selection before approving the "
        "target-selection gate, record the gap when it names nothing, and stop instead of "
        "resuming into an empty selection"
    )


def test_the_lane_entry_and_the_approval_share_one_gap_record() -> None:
    from netsec_control_plane import agent_framework_bridge as bridge

    entry = inspect.getsource(bridge._ensure_host_lane_run)
    approval = inspect.getsource(bridge._auto_resume_open_mode_gates)
    assert "_record_host_lane_gap(" in entry
    assert "_record_host_lane_gap(" in approval


def test_the_scan_is_not_vacuous() -> None:
    planted = (
        '        if "select_stage2_targets" in interrupt_ids:\n'
        "            ready, selection_source = _stage2_eligible_selection(a, b, c)\n"
        "            if not ready:\n"
        "                _record_host_lane_gap(token='x')\n"
        "                break\n"
        "        resume_request = request.model_copy(\n"
    )
    assert _conditional_on_a_ready_reading(planted) is True
    assert _conditional_on_a_ready_reading("        resume_request = request.model_copy(\n") is False
