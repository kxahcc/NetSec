from __future__ import annotations
from __future__ import annotations
from typing import Any
from .playbooks import summarize_playbook_runs
# NOTE: no names from the wildcard imports are used by this module.




def register_playbooks_routes(
    app: Any,
    *,
    active_playbook_registry: Any,
    active_store: Any,
) -> None:
    @app.get("/playbooks")
    def list_playbooks() -> dict[str, Any]:
        return {"playbooks": [playbook.__dict__ for playbook in active_playbook_registry.list()]}
    @app.get("/playbooks/{playbook_id}/runs")
    def playbook_runs(playbook_id: str) -> dict[str, Any]:
        events = tuple(
            event
            for engagement in active_store.list_engagements()
            for event in active_store.list_events(engagement.engagement_id)
        )
        summary = summarize_playbook_runs(events)
        return {
            "playbook_id": playbook_id,
            "summary": next(
                (row for row in summary["runs"] if row["playbook_id"] == playbook_id),
                {
                    "playbook_id": playbook_id,
                    "name": playbook_id,
                    "version": "",
                    "run_count": 0,
                    "completed": 0,
                    "failed": 0,
                    "success_rate": 0.0,
                },
            ),
        }
