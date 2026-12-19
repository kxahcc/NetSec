"""Every selection says which lane each target goes to, and which reading chose it.

There are two callers: the graph's target-selection gate, and the hand-off builder
(``_build_stage2_handoffs``), which selects when an operator-approved batch has nothing
recorded yet.  The second one recorded ``targets.selected`` with no ``routes``, so an
operator-approved batch could carry no statement of where each target was handed or why it
was in the batch -- the same slot the autonomous path had been leaving empty.
"""

from __future__ import annotations

import inspect
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_control_plane import stage2_selection  # noqa: E402
from netsec_v2_contracts import AssetType  # noqa: E402


class _Asset:
    def __init__(self, asset_id: str, asset_type: AssetType) -> None:
        self.asset_id = asset_id
        self.asset_type = asset_type


class _Store:
    def __init__(self, assets: dict) -> None:
        self._assets = assets

    def get_asset(self, engagement_id: str, asset_id: str) -> _Asset:
        return self._assets[asset_id]


def test_the_row_shape_carries_the_lane_and_the_reading() -> None:
    store = _Store(
        {
            "a-url": _Asset("a-url", AssetType.URL),
            "a-ip": _Asset("a-ip", AssetType.IP),
            "a-asn": _Asset("a-asn", AssetType.ASN),
        }
    )

    rows = stage2_selection.selection_routes(
        store,
        "eng-1",
        ("a-url", "a-ip", "a-asn", "a-missing"),
        source="operator_approved_handoff",
    )

    assert [(row["asset_id"], row["lane"]) for row in rows] == [
        ("a-url", "web"),
        ("a-ip", "host"),
        ("a-asn", "host"),
    ]
    assert {row["reason"] for row in rows} == {"selected by operator_approved_handoff"}


def test_the_handoff_builder_uses_the_shared_builder() -> None:
    """Source guard: the operator path must record the same rows the gate does."""

    from netsec_control_plane import app_helpers

    source = inspect.getsource(app_helpers._build_stage2_handoffs)
    assert "selection_routes(" in source, (
        "the hand-off builder selects when nothing is recorded; that selection must carry "
        "the same lane/reason rows as the gate's"
    )
    assert "routes=" in source, "the rows must be handed to select_targets, not computed and dropped"


def test_the_scan_is_not_vacuous() -> None:
    """The source assertion above must be able to fail."""

    sample = "selection = store.select_targets(\n    engagement_id,\n)\n"
    assert "selection_routes(" not in sample
    sample_with = "selection = store.select_targets(\n    routes=selection_routes(store, e, ids),\n)\n"
    assert "selection_routes(" in sample_with
