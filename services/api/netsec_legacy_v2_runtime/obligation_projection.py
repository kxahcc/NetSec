from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

PROJECTION_SCHEMA_VERSION = "netsec.obligation_projection/1"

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
