"""``verify`` concludes the batch ``decide`` selected, not one obligation per pass.

The role concluded exactly one obligation per graph pass whatever the batch size, so the
number of passes equalled the number of obligations.  Measured on the fifth acceptance
run: ``enumerate`` executed 89 times, the run took 74 graph passes (70 of them ending
blocked at ``decide``), and ``decide`` was called with its default batch limit of 3.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_agent_framework.state import NetSecAgentGlobalState  # noqa: E402
from netsec_control_plane import agent_framework_bridge as bridge  # noqa: E402


class _Record:
    def __init__(self, obligation_id: str, *, terminal: bool) -> None:
        self.obligation_id = obligation_id
        self.terminal = terminal


class _Ledger:
    def __init__(self, records: dict) -> None:
        self.records = records

    def open_records(self) -> tuple:
        return tuple(record for record in self.records.values() if not record.terminal)


class _Store:
    def list_events(self, engagement_id: str) -> list:
        return []


def _state(selected: list[str]) -> NetSecAgentGlobalState:
    return NetSecAgentGlobalState(
        engagement_id="eng-1", metadata={"obligation_batch": {"selected": selected}}
    )


def test_every_open_member_of_the_batch_is_verified(monkeypatch) -> None:
    asked: list[str] = []

    def _one(*, obligation_id: str = "", **_: object) -> dict:
        asked.append(obligation_id)
        return {"obligation_id": obligation_id, "recorded": 1, "reason": "verdict_recorded"}

    monkeypatch.setattr(bridge, "_verify_one_obligation", _one)
    ledger = _Ledger(
        {
            "ob-1": _Record("ob-1", terminal=False),
            "ob-2": _Record("ob-2", terminal=False),
            "ob-3": _Record("ob-3", terminal=True),
        }
    )

    reading = bridge._verify_batch_obligations(
        store=_Store(),
        engagement_id="eng-1",
        ledger=ledger,
        global_state=_state(["ob-1", "ob-2", "ob-3"]),
        verdict_hook=None,
        actor="test",
    )

    assert asked == ["ob-1", "ob-2"], "the terminal member must not be verified again"
    assert reading["recorded"] == 2
    assert len(reading["batch"]) == 2, "each obligation keeps its own reading"


def test_a_state_without_a_batch_still_verifies_one(monkeypatch) -> None:
    """The role keeps working for a state that arrived without a recorded batch."""

    asked: list[str] = []

    def _one(*, obligation_id: str = "", **_: object) -> dict:
        asked.append(obligation_id)
        return {"obligation_id": obligation_id, "recorded": 1, "reason": "verdict_recorded"}

    monkeypatch.setattr(bridge, "_verify_one_obligation", _one)
    ledger = _Ledger({"ob-1": _Record("ob-1", terminal=False)})

    bridge._verify_batch_obligations(
        store=_Store(),
        engagement_id="eng-1",
        ledger=ledger,
        global_state=NetSecAgentGlobalState(engagement_id="eng-1"),
        verdict_hook=None,
        actor="test",
    )

    assert asked == [""], "no batch means the single-obligation form picks for itself"
