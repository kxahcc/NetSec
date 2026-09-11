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

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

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
