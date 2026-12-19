"""Disposition finds new surface, and the mapping ledger takes it back (C46).

Mapping is not a one-time act: a run that starts from a named unit still discovers things
while it disposes -- a new path, a second service, a host behind the one that was named.
Those discoveries belong in the mapping ledger (they are what the next selection ranks and
what the report's asset section describes), and the design's rule is that mapping never
"finishes and freezes".

This reading says what came back and whether it was rated: assets ingested **after** the
first target selection are backfill, and a backfilled unit that the model rated appears in
the ranked target set without anyone re-running mapping.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

SELECTION_EVENT_TYPE = "targets.selected"
INGEST_EVENT_TYPE = "assets.ingested"


def _event_type(event: Any) -> str:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or "")
    return str(getattr(event, "event_type", "") or "")


def _payload(event: Any) -> Mapping[str, Any]:
    payload = event.get("payload") if isinstance(event, Mapping) else getattr(event, "payload", None)
    if isinstance(payload, Mapping) and isinstance(payload.get("payload"), Mapping):
        return payload["payload"]
    return payload if isinstance(payload, Mapping) else {}


def summarize_mapping_backfill(
    events: Iterable[Any],
    *,
    rated_units: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """What arrived after the selection, and how much of it became a ranked target."""

    recorded = tuple(events)
    first_selection_index: int | None = None
    for index, event in enumerate(recorded):
        if _event_type(event) == SELECTION_EVENT_TYPE:
            first_selection_index = index
            break

    ingested_before = 0
    backfilled_ids: list[str] = []
    for index, event in enumerate(recorded):
        if _event_type(event) != INGEST_EVENT_TYPE:
            continue
        body = _payload(event)
        ids = [str(item) for item in (body.get("asset_ids") or ()) if str(item).strip()]
        if first_selection_index is None or index < first_selection_index:
            ingested_before += len(ids)
            continue
        backfilled_ids.extend(ids)

    deduped = list(dict.fromkeys(backfilled_ids))
    ratings = {str(unit): str(level).lower() for unit, level in (rated_units or {}).items()}
    rated_backfill = [asset_id for asset_id in deduped if asset_id in ratings]
    return {
        # No selection yet: everything so far is intake, not backfill.
        "mapping_selection_index": first_selection_index if first_selection_index is not None else -1,
        "asset_intake_before_selection_count": ingested_before,
        "backfilled_asset_count": len(deduped),
        "backfilled_asset_ids": tuple(deduped[:12]),
        "backfilled_rated_count": len(rated_backfill),
        "backfill_new_targets": tuple(rated_backfill[:12]),
        "backfill_readable": (
            f"intake_before_selection={ingested_before} backfilled={len(deduped)} "
            f"rated={len(rated_backfill)}"
        ),
    }
