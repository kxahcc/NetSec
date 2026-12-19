from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import os
from pathlib import Path
from typing import Any

from netsec_v2_contracts import (
    ContractViolation,
)

from .regression_suite import (
    evaluate_regression_case,
    load_regression_suite,
    summarize_regression_runs,
)

# The regression manifest names concrete lab targets, so it is a validation
# fixture rather than a product definition and lives under tests/fixtures.
# Operators running their own lab point NETSEC_REGRESSION_SUITE at their file.
DEFAULT_REGRESSION_SUITE = "tests/fixtures/regression-suite.yaml"


def regression_suite_path() -> Path:
    override = str(os.environ.get("NETSEC_REGRESSION_SUITE") or "").strip()
    return Path(override) if override else Path.cwd() / DEFAULT_REGRESSION_SUITE

# NOTE: no names from the wildcard imports are used by this module.




def register_regression_routes(
    app: Any,
    *,
    _audit_governance: Any,
    _require_admin: Any,
    active_store: Any,
) -> None:
    @app.get("/regression")
    def list_regression_cases() -> dict[str, Any]:
        cases = load_regression_suite(regression_suite_path())
        return {"cases": [case.__dict__ for case in cases]}
    @app.post("/regression:run")
    def run_regression(request: dict[str, Any]) -> dict[str, Any]:
        _require_admin()
        cases = load_regression_suite(regression_suite_path())
        case = next(
            (item for item in cases if item.case_id == str(request.get("case_id") or "")),
            None,
        )
        if case is None:
            raise ContractViolation("unknown regression case id")
        engagement_id = str(request.get("engagement_id") or "").strip() or "system"
        payload = {
            "case_id": case.case_id,
            "name": case.name,
            "target": case.target,
            "dry_run": bool(request.get("dry_run", True)),
            "cost_budget_usd": case.cost_budget_usd,
            "time_budget_seconds": case.time_budget_seconds,
        }
        if engagement_id == "system":
            _audit_governance(
                "regression.run_started",
                payload,
                actor=str(request.get("actor_id") or "operator"),
            )
            event_id = ""
            evaluation = None
        else:
            active_store.get_engagement(engagement_id)
            event = emit_control_plane_event(active_store,
                engagement_id,
                event_type="regression.run_started",
                actor=str(request.get("actor_id") or "operator"),
                payload=payload,
            )
            event_id = event.event_id
            evaluation = evaluate_regression_case(
                active_store.list_events(engagement_id),
                case,
            )
            if evaluation["passed"]:
                emit_control_plane_event(active_store,
                    engagement_id,
                    event_type="regression.case_completed",
                    actor=str(request.get("actor_id") or "operator"),
                    payload={
                        "case_id": case.case_id,
                        "cost_usd": evaluation["cost_usd"],
                        "duration_ms": evaluation["duration_ms"],
                        "total_tokens": evaluation["total_tokens"],
                    },
                )
            else:
                emit_control_plane_event(active_store,
                    engagement_id,
                    event_type="regression.case_failed",
                    actor=str(request.get("actor_id") or "operator"),
                    payload={
                        "case_id": case.case_id,
                        "missing": evaluation["missing"],
                        "cost_usd": evaluation["cost_usd"],
                        "total_tokens": evaluation["total_tokens"],
                    },
                )
        return {
            "case": case.__dict__,
            "event_id": event_id,
            "dry_run": bool(request.get("dry_run", True)),
            "evaluation": evaluation,
            "note": "Real target execution happens on the Kali lab runner; this endpoint records the regression run and its budgets.",
        }
    @app.get("/regression/runs")
    def regression_runs() -> dict[str, Any]:
        events = tuple(
            event
            for engagement in active_store.list_engagements()
            for event in active_store.list_events(engagement.engagement_id)
            if event.event_type in {"regression.run_started", "regression.case_completed", "regression.case_failed"}
        )
        return summarize_regression_runs(events)
