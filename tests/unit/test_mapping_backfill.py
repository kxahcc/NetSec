"""Disposition finds surface, and the mapping ledger takes it back (C46).

Mapping is not a one-time act.  A run that starts from a named unit still discovers things
while it disposes, and those discoveries belong in the mapping ledger -- they are what the
next selection ranks.  The reading separates intake (before the first selection) from
backfill (after it) and says how much of the backfill the model rated, so "mapping froze
after the ladder" is measurable.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane", ROOT):
    sys.path.insert(0, str(_path))

from netsec_control_plane.mapping_backfill import summarize_mapping_backfill  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _ingest(*asset_ids: str) -> _Event:
    return _Event("assets.ingested", {"asset_ids": list(asset_ids)})


def _select(*asset_ids: str) -> _Event:
    return _Event("targets.selected", {"asset_ids": list(asset_ids), "reason": "picked"})


def test_intake_and_backfill_are_counted_apart() -> None:
    readout = summarize_mapping_backfill(
        (
            _ingest("asset_a", "asset_b"),
            _select("asset_a"),
            _ingest("asset_new"),
        )
    )
    assert readout["asset_intake_before_selection_count"] == 2
    assert readout["backfilled_asset_count"] == 1
    assert readout["backfilled_asset_ids"] == ("asset_new",)


def test_a_backfilled_unit_the_model_rated_becomes_a_new_target() -> None:
    readout = summarize_mapping_backfill(
        (_select("asset_a"), _ingest("asset_new")),
        rated_units={"asset_new": "high", "asset_other": "low"},
    )
    assert readout["backfilled_rated_count"] == 1
    assert readout["backfill_new_targets"] == ("asset_new",)
    assert "backfilled=1" in readout["backfill_readable"]


def test_without_a_selection_everything_is_still_intake() -> None:
    readout = summarize_mapping_backfill((_ingest("asset_a"), _ingest("asset_b")))
    assert readout["mapping_selection_index"] == -1
    assert readout["backfilled_asset_count"] == 0
    assert readout["asset_intake_before_selection_count"] == 2
