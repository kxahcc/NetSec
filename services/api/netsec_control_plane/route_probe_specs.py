from __future__ import annotations

from typing import Any
from .probe_spec_registry import (
    approve_candidate,
    list_candidates as list_probe_spec_candidates,
    reject_candidate,
)


from .app_helpers import *  # noqa: F403,F405
from .app_models import *  # noqa: F403,F405


def register_probe_specs_routes(
    app: Any,
    *,
    _require_admin: Any,
) -> None:
    @app.get("/probe-specs:candidates")
    def list_probe_spec_candidates_endpoint() -> dict[str, Any]:
        entries = list_probe_spec_candidates()
        return {"entries": entries, "count": len(entries)}
    @app.post("/probe-specs:candidates/{candidate_id}:approve")
    def approve_probe_spec_candidate(candidate_id: str) -> dict[str, Any]:
        _require_admin()
        target = approve_candidate(candidate_id)
        return {"candidate_id": candidate_id, "status": "approved", "spec": target["class"], "store": "configs/probe-specs.yaml"}
    @app.post("/probe-specs:candidates/{candidate_id}:reject")
    def reject_probe_spec_candidate(candidate_id: str) -> dict[str, Any]:
        _require_admin()
        return reject_candidate(candidate_id)
