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


def host_target_obligation_projection(
    session_projection: Any,
    *,
    engagement_id: str,
    event_count: int = 0,
    generated_at: str = "",
) -> dict[str, Any]:
    """Render the Host target session workboard in the console's row shape.

    A Host mission is one target-level Agent session.  Its obligations live in
    the typed target state, not in the Stage-1 ``endpoint_exists`` ledger.  The
    console asked for Host-scoped obligations but received the Recon board,
    which made a failed Host run read "open=0, terminal=100%" while five Host
    obligations were still open.
    """

    terminal_statuses = {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
    }
    rows: list[dict[str, Any]] = []
    gaps: list[dict[str, str]] = []
    status_counts: dict[str, int] = {}
    class_counts: dict[str, int] = {}
    origin_counts: dict[str, int] = {}
    accepted_conclusions = 0
    accepted_facts = 0
    session_status = str(
        getattr(session_projection, "status", "") or ""
    ).strip().lower()
    for item in getattr(session_projection, "obligations", ()) or ():
        status = str(getattr(item, "status", "") or "pending").strip().lower()
        terminal = status in terminal_statuses and status != "needs_evidence"
        if not terminal and session_status in {
            "failed",
            "cancelled",
            "budget_exhausted",
        }:
            # Open work is not "testing" after the one runner for this target
            # has stopped. Keep it open for recovery/audit, but make the console
            # read the interruption instead of showing a live-looking status.
            status = "interrupted"
        claim_class = str(getattr(item, "claim_class", "") or "")
        claim_kind = str(getattr(item, "claim_kind", "") or "")
        evidence_refs = list(getattr(item, "evidence_refs", ()) or ())
        missing = list(getattr(item, "missing", ()) or ())
        row = {
            "obligation_id": str(getattr(item, "claim_id", "") or ""),
            "domain": "host",
            "unit_kind": "target" if claim_class == "target_review" else "hypothesis",
            "unit_id": str(getattr(item, "target", "") or ""),
            "method": "",
            "location": "",
            "name": "",
            "class": claim_class,
            "status": status,
            "terminal": terminal,
            "evidence_refs": evidence_refs,
            "evidence_ref_count": len(evidence_refs),
            "missing": missing,
            "reason": str(getattr(item, "reason", "") or "")
            or (
                f"host_session_{session_status}"
                if status == "interrupted"
                else ""
            ),
            "origin": "hypothesis",
            "created_from": str(getattr(item, "claim_id", "") or ""),
            "hypothesis_id": (
                ""
                if claim_class == "target_review"
                else str(getattr(item, "claim_id", "") or "")
            ),
            "decided_by": "evidence_judge" if terminal else "host_agent",
            "risk_level": "",
        }
        rows.append(row)
        status_counts[status] = status_counts.get(status, 0) + 1
        class_counts[claim_class] = class_counts.get(claim_class, 0) + 1
        origin_counts["hypothesis"] = origin_counts.get("hypothesis", 0) + 1
        if status == "accepted":
            if claim_kind == "coverage" or claim_class == "target_review":
                accepted_facts += 1
            else:
                accepted_conclusions += 1
        if not terminal and missing:
            gaps.append(
                {
                    "obligation_id": row["obligation_id"],
                    "missing": ", ".join(str(value) for value in missing),
                }
            )
    rows.sort(
        key=lambda row: (
            bool(row["terminal"]),
            row["class"],
            row["obligation_id"],
        )
    )
    total = len(rows)
    terminal_count = sum(1 for row in rows if row["terminal"])
    summary = {
        "schema_version": "netsec.obligations/1",
        "obligation_total": total,
        "open_obligation_count": total - terminal_count,
        "obligation_terminal_rate": (
            round(terminal_count / total, 4) if total else 1.0
        ),
        "terminal_by_status": status_counts,
        "by_domain": {"host": total},
        "by_class": class_counts,
        "by_origin": origin_counts,
        "gap_count": len(gaps),
        "accepted_surface_fact_count": accepted_facts,
        "accepted_class_conclusion_count": accepted_conclusions,
        "accepted_surface_fact_by_class": {},
        "accepted_class_conclusion_by_class": {},
    }
    return {
        "schema_version": PROJECTION_SCHEMA_VERSION,
        "engagement_id": str(engagement_id or ""),
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "event_count": int(event_count or 0),
        "summary": summary,
        "obligations": rows,
        "gaps": gaps,
        "recon": {},
        "host_target_session": {
            "host_run_id": str(getattr(session_projection, "host_run_id", "") or ""),
            "target": str(getattr(session_projection, "target", "") or ""),
            "status": str(getattr(session_projection, "status", "") or ""),
            "phase": str(getattr(session_projection, "phase", "") or ""),
            "registered_obligation_count": int(
                getattr(session_projection, "registered_obligation_count", 0) or 0
            ),
            "open_obligation_count": int(
                getattr(session_projection, "open_obligation_count", 0) or 0
            ),
        },
    }
