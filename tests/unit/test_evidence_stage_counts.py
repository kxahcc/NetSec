"""Guard for the stage split of evidence counts.

The counts that looked contradictory across pages were partly Stage 1 (web
asset) evidence and Stage 2 (host pentest) evidence being published as one
engagement-level total, next to a host-run total and a workspace-fact count.
Those are different measurements, so the split has to be explicit.
"""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app_helpers import _evidence_stage_count  # noqa: E402


class _Stage(StrEnum):
    WEB_ASSET = "web_asset"
    HOST_PENTEST = "host_pentest"


def _ref(stage) -> object:
    return type("R", (), {"stage": stage})()


def test_counts_split_by_stage() -> None:
    refs = [
        _ref("web_asset"),
        _ref(_Stage.WEB_ASSET),
        _ref("host_pentest"),
        _ref(_Stage.HOST_PENTEST),
        _ref(""),
    ]

    assert _evidence_stage_count(refs, "web_asset") == 2
    assert _evidence_stage_count(refs, "host_pentest") == 2


def test_an_unknown_or_missing_stage_counts_nothing() -> None:
    refs = [_ref(""), object()]

    assert _evidence_stage_count(refs, "") == 0
    assert _evidence_stage_count(refs, "web_asset") == 0


def _event(judgements) -> object:
    return type("E", (), {"payload": {"evidence_judgements": judgements}})()


def test_lifecycle_counts_separate_the_stages() -> None:
    """observed / judged / accepted are stages of one pipeline, not competing
    totals -- publishing only the first is what made the numbers look
    contradictory across pages."""

    from netsec_control_plane.app_helpers import _evidence_lifecycle_counts

    refs = (_ref("web_asset"), _ref("host_pentest"))
    events = (
        _event(
            [
                {
                    "ref": "ev_1",
                    "level": "l5",
                    "status": "accepted",
                    "information_source": "observation",
                },
                {
                    "ref": "ev_2",
                    "level": "l5",
                    "status": "needs_evidence",
                    "information_source": "observation",
                },
            ]
        ),
    )

    # ``accepted`` counts every accepted reference; ``accepted_leveled`` is the
    # strict subset that also carried a Host proof level.  Both are published so
    # a run whose judge omits levels cannot look like an empty evidence chain
    # (r10: 19 accepted judgements, 0 level-bearing).
    assert _evidence_lifecycle_counts(events, refs) == {
        "observed": 2,
        "judged": 2,
        "accepted": 1,
        "accepted_leveled": 1,
    }


def test_without_judgements_nothing_is_accepted() -> None:
    from netsec_control_plane.app_helpers import _evidence_lifecycle_counts

    assert _evidence_lifecycle_counts((), (_ref("web_asset"),)) == {
        "observed": 1,
        "judged": 0,
        "accepted": 0,
        "accepted_leveled": 0,
    }
