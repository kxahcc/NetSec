"""S2: the completion gate reads verdicts and what is missing, not class depths.

The completion path used to decide "may this run finish?" from a class -> depth
table: every channel had to reach the depth its class demanded, with a profile
default of ``l4_control`` for anything unlisted.  On real targets that made
"we do not know this class" the strictest requirement there is, and it measured
*depth bookkeeping* instead of *evidence*.

These cases pin the replacement: a channel is closed when the judgement ledger
holds an accepted, bound finding for it; otherwise it is a blocker that names
what is missing.  A hostile depth table must not change any of it.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.workspace_state import Channel, WorkspaceState  # noqa: E402
from netsec_control_plane.workspace_state_engine import check_completion  # noqa: E402


class _Record:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _Ledger:
    def __init__(self, records):
        self.records = records

    def record_for_claim(self, claim_id):
        return self.records.get(str(claim_id or "").strip())


def _state(*channels) -> WorkspaceState:
    state = WorkspaceState(engagement_id="eng-1")
    for channel in channels:
        state.channels[channel.channel_id] = channel
    return state


def _channel(channel_id: str = "work_order:wo-1", **kw) -> Channel:
    payload = {
        "channel_id": channel_id,
        "category": "sqli",
        "target": "http://h/item?id=1",
        "status": "candidate",
    }
    payload.update(kw)
    return Channel(**payload)


def test_a_channel_with_an_accepted_bound_finding_is_closed() -> None:
    ledger = _Ledger(
        {
            "work_order:wo-1": _Record(
                claim_id="work_order:wo-1",
                accepted=True,
                accepted_finding=True,
                status="accepted",
                missing=(),
            )
        }
    )
    ready, blockers = check_completion(_state(_channel()), {}, ledger=ledger)
    assert ready is True and blockers == ()


def test_a_missing_verdict_is_named_and_carries_without_a_depth_demand() -> None:
    ready, blockers = check_completion(_state(_channel()), {}, ledger=_Ledger({}))

    assert ready is False
    blocker = blockers[0]
    assert blocker["reason"] == "no_verdict"
    assert blocker["missing"] == ["verdict"]
    assert "required_depth" not in blocker, "the gate must not demand a depth"


def test_what_is_missing_travels_from_the_verdict_to_the_blocker() -> None:
    ledger = _Ledger(
        {
            "work_order:wo-1": _Record(
                claim_id="work_order:wo-1",
                # A needs_evidence verdict is not "accepted": the real record's
                # ``accepted`` is ``status == "accepted"``, so the fixture keeps
                # that relation instead of inventing a state that cannot exist.
                accepted=False,
                accepted_finding=False,
                status="needs_evidence",
                missing=("insufficient_evidence_shape",),
            )
        }
    )
    ready, blockers = check_completion(_state(_channel()), {}, ledger=ledger)

    assert ready is False
    blocker = blockers[0]
    assert blocker["missing"] == ["insufficient_evidence_shape"]
    assert blocker["reason"] == "ledger_needs_evidence"
    assert "required_depth" not in blocker


def test_a_hostile_depth_table_cannot_change_the_verdict() -> None:
    """The class->depth table is gone from this path; definitions must not matter."""

    ledger = _Ledger(
        {
            "work_order:wo-1": _Record(
                claim_id="work_order:wo-1",
                accepted=True,
                accepted_finding=True,
                status="accepted",
                missing=(),
            )
        }
    )
    hostile = {
        "coverage_depths": {"standard": {"default": "l5_impact", "sqli": "l5_impact"}},
        "default_coverage_depth": "standard",
    }
    assert check_completion(_state(_channel()), hostile, ledger=ledger) == check_completion(
        _state(_channel()), {}, ledger=ledger
    )

    needs_evidence = _Ledger(
        {
            "work_order:wo-1": _Record(
                claim_id="work_order:wo-1",
                accepted=False,
                accepted_finding=False,
                status="inconclusive",
                missing=("counterexample",),
            )
        }
    )
    assert check_completion(_state(_channel()), hostile, ledger=needs_evidence) == (
        check_completion(_state(_channel()), {}, ledger=needs_evidence)
    )
