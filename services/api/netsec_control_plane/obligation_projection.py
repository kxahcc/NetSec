"""The obligation ledger as a read-only projection (C26/C52).

The console is a projection of the ledger, not a second place where run state lives.  This
renders the ledger the same way every other reader does -- one source, the recorded events
-- so the page, the report and the daemon cannot disagree about what is terminal.

Two properties the frontend depends on:

* **stable order**: open obligations first (the model's own leads before the derived ones),
  then by id, so a refresh does not reshuffle the table;
* **named absence**: every open row carries its ``missing`` list, and rows the ledger could
  not classify carry the reason the ledger already recorded -- the page never has to invent
  "unknown".
"""

from __future__ import annotations

from datetime import datetime, timezone
from collections.abc import Mapping
from typing import Any

PROJECTION_SCHEMA_VERSION = "netsec.obligation_projection/1"


def _order_key(record: Any) -> tuple[int, int, str]:
    # Open first, hypotheses first among them, then id: the same ordering the supervisor
    # decides with, so the table reads in the order the run works.
    terminal_rank = 1 if getattr(record, "terminal", False) else 0
    origin_rank = 0 if str(getattr(record, "origin", "")) == "hypothesis" else 1
    return (terminal_rank, origin_rank, str(getattr(record, "obligation_id", "")))


def obligation_projection(
    ledger: Any,
    *,
    engagement_id: str,
    event_count: int = 0,
    generated_at: str = "",
    recon: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Render one ledger as the console's obligation view."""

    records = list((getattr(ledger, "records", {}) or {}).values())
    records.sort(key=_order_key)
    rows: list[dict[str, Any]] = []
    gaps: list[dict[str, str]] = []
    for record in records:
        payload = dict(record.to_payload()) if hasattr(record, "to_payload") else {}
        row = {
            **payload,
            "terminal": bool(getattr(record, "terminal", False)),
            "evidence_ref_count": len(getattr(record, "evidence_refs", ()) or ()),
        }
        rows.append(row)
        if not row["terminal"] and row.get("missing"):
            gaps.append({"obligation_id": row["obligation_id"], "missing": ", ".join(row["missing"])})
    summary = ledger.summarize() if hasattr(ledger, "summarize") else {}
    return {
        "schema_version": PROJECTION_SCHEMA_VERSION,
        "engagement_id": str(engagement_id or ""),
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "event_count": int(event_count or 0),
        "summary": dict(summary),
        "obligations": rows,
        "gaps": gaps,
        # C41: the mapping layer is its own deliverable -- asset inventory, profile,
        # risk grading and the ranked target set the selection layer consumes.  It rides
        # with the ledger projection because it is derived from the same events.
        "recon": dict(recon or {}),
    }
