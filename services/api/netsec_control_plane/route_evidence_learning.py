from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .evidence_learning import (
    EVIDENCE_LEARNED_PATH,
    _read_evidence_learned,
    _write_evidence_learned,
    evidence_learned_rows,
)


from .app_helpers import *  # noqa: F403,F405
from .app_models import *  # noqa: F403,F405


def register_evidence_learning_routes(
    app: Any,
    *,
    _require_admin: Any,
    active_store: Any,
) -> None:
    @app.post("/engagements/{engagement_id}/evidence-learning:distill")
    def distill_engagement_evidence_learning(
        engagement_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        force: bool = Query(False),
    ) -> dict[str, Any]:
        """Manually distill confirmed findings into learned candidates for all
        terminal host runs (also runs automatically before report generation)."""
        total = 0
        details: list[dict[str, Any]] = []
        for host_run in active_store.list_host_runs(engagement_id):
            status = str(getattr(host_run, "status", "") or "").lower()
            if status not in {"succeeded", "completed", "failed", "interrupted"}:
                continue
            added, event = _distill_evidence_learned_pass(
                store=active_store,
                engagement_id=engagement_id,
                host_run=host_run,
                events=tuple(active_store.list_events(engagement_id)),
                actor_id=actor_id,
                force=force,
            )
            total += added
            details.append({"run_id": host_run.run_id, "added_entries": added, "event_id": event.event_id if event else None})
        return {"engagement_id": engagement_id, "added_entries_total": total, "runs": details}
    @app.get("/evidence-learning")
    def list_evidence_learning() -> dict[str, Any]:
        entries = list(_read_evidence_learned())
        return {
            "entries": entries,
            "count": len(entries),
            "path": str(EVIDENCE_LEARNED_PATH),
            "kind": "evidence_pattern",
            "cve_lookup_eligible": False,
            "reusable_in": ["host_agent_guidance", "evidence_pattern_lookup"],
        }
    @app.get("/evidence-learning:lookup")
    def lookup_evidence_learning(
        component: str = Query(default="", max_length=200),
        version: str = Query(default="", max_length=200),
    ) -> dict[str, Any]:
        rows = list(evidence_learned_rows(component, version))
        return {
            "kind": "evidence_pattern",
            "component": component.strip(),
            "version": version.strip(),
            "entries": rows,
            "count": len(rows),
            "cve_lookup_eligible": False,
        }
    @app.post("/evidence-learning/{entry_id}:approve")
    def approve_evidence_learning(entry_id: str) -> dict[str, Any]:
        _require_admin()
        entries = _read_evidence_learned()
        target = next((e for e in entries if e.get("entry_id") == entry_id), None)
        if target is None:
            raise ContractViolation(f"unknown evidence-learning entry {entry_id}")
        target["status"] = "approved"
        target["reviewed_at"] = datetime.now(timezone.utc).isoformat()
        target["reviewed_by"] = "operator"
        _write_evidence_learned(entries)
        return {"entry_id": entry_id, "status": "approved", "store": "runtime/state/evidence-learned.json"}
    @app.post("/evidence-learning/{entry_id}:reject")
    def reject_evidence_learning(entry_id: str) -> dict[str, Any]:
        _require_admin()
        entries = _read_evidence_learned()
        if not any(e.get("entry_id") == entry_id for e in entries):
            raise ContractViolation(f"unknown evidence-learning entry {entry_id}")
        entries = [e for e in entries if e.get("entry_id") != entry_id]
        _write_evidence_learned(entries)
        return {"entry_id": entry_id, "status": "rejected"}
