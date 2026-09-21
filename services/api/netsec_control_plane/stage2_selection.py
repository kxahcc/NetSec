"""Who may enter the disposal lanes, and along which lane each target goes.

One place, because the answer is read by more than one caller: the graph's target-selection
gate (which selects a batch and opens the lane) and the hand-off builder (which prepares the
runs for an operator-approved batch and has to select when nothing is recorded yet).  Both
used to answer for themselves, and the second one recorded `targets.selected` with no
`routes`, so an operator-approved batch could carry no statement of which lane each target
was handed to or why it was in the batch.

The lane is the asset's own type: `web` owns request/response and browser-executed proof on
an endpoint, `host` owns port, service, authentication and command-primitive proof.  A type
that is neither is left out of the route list rather than guessed -- the batch still names it.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from netsec_v2_contracts import AssetType

#: Which disposal lane proves a target, from the asset's own type.
DISPOSAL_LANE_BY_ASSET_TYPE: dict[AssetType, str] = {
    AssetType.ROOT_DOMAIN: "web",
    AssetType.SUBDOMAIN: "web",
    AssetType.URL: "web",
    AssetType.SERVICE: "host",
    AssetType.IP: "host",
    AssetType.CIDR: "host",
    AssetType.ASN: "host",
}


def lane_for_asset_type(asset_type: Any) -> str:
    """The lane that proves this kind of target, or ``""`` when no lane owns it."""

    return DISPOSAL_LANE_BY_ASSET_TYPE.get(asset_type, "")


def selection_routes(
    store: Any,
    engagement_id: str,
    asset_ids: Sequence[str],
    *,
    source: str,
) -> tuple[dict[str, str], ...]:
    """One ``{asset_id, lane, reason}`` row per target, in the selection's own vocabulary.

    ``source`` is the reading that chose the batch (the gate's persisted eligible set, the
    run's ready set); it is what makes "this target was chosen" a statement a reader can
    check rather than a claim.
    """

    rows: list[dict[str, str]] = []
    for asset_id in asset_ids:
        try:
            asset = store.get_asset(engagement_id, asset_id)
        except Exception:  # noqa: BLE001 - an unreadable asset keeps its row out, not the batch
            continue
        lane = lane_for_asset_type(getattr(asset, "asset_type", None))
        if not lane:
            continue
        rows.append(
            {
                "asset_id": str(asset_id),
                "lane": lane,
                "reason": f"selected by {source}",
            }
        )
    return tuple(rows)
