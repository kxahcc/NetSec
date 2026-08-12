from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import yaml
from pathlib import Path


@dataclass(frozen=True)
class RegressionCase:
    case_id: str
    name: str
    target_type: str
    target: str
    expected_findings: tuple[str, ...]
    evidence_standard: str
    cost_budget_usd: float = 10.0
    time_budget_seconds: int = 3600
    enabled: bool = True


def load_regression_suite(path: str | Path) -> tuple[RegressionCase, ...]:
    """Load the lab regression manifest (G56)."""

    config = Path(path)
    if not config.exists():
        return ()
    try:
        raw = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return ()
    cases = raw.get("cases") if isinstance(raw, dict) else None
    if not isinstance(cases, list):
        return ()
    return tuple(
        RegressionCase(
            case_id=str(row.get("case_id") or ""),
            name=str(row.get("name") or ""),
            target_type=str(row.get("target_type") or ""),
            target=str(row.get("target") or ""),
            expected_findings=tuple(str(item) for item in (row.get("expected_findings") or ())),
            evidence_standard=str(row.get("evidence_standard") or "L3 target-bound evidence"),
            cost_budget_usd=float(row.get("cost_budget_usd") or 10.0),
            time_budget_seconds=int(row.get("time_budget_seconds") or 3600),
            enabled=bool(row.get("enabled", True)),
        )
        for row in cases
        if isinstance(row, dict) and row.get("case_id")
    )


def summarize_regression_runs(events: tuple[Any, ...]) -> dict[str, Any]:
    runs: dict[str, dict[str, Any]] = {}
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "regression.run_started":
            case_id = str(payload.get("case_id") or "")
            runs.setdefault(
                case_id,
                {"case_id": case_id, "started": 0, "completed": 0, "failed": 0, "total_cost_usd": 0.0},
            )["started"] += 1
        elif event.event_type == "regression.case_completed":
            case_id = str(payload.get("case_id") or "")
            row = runs.setdefault(
                case_id,
                {"case_id": case_id, "started": 0, "completed": 0, "failed": 0, "total_cost_usd": 0.0},
            )
            row["completed"] += 1
            row["total_cost_usd"] = round(
                float(row["total_cost_usd"]) + float(payload.get("cost_usd") or 0.0),
                4,
            )
        elif event.event_type == "regression.case_failed":
            case_id = str(payload.get("case_id") or "")
            runs.setdefault(
                case_id,
                {"case_id": case_id, "started": 0, "completed": 0, "failed": 0, "total_cost_usd": 0.0},
            )["failed"] += 1
    for row in runs.values():
        attempts = max(1, row["completed"] + row["failed"])
        row["success_rate"] = round(row["completed"] / attempts, 3)
    return {"case_count": len(runs), "runs": sorted(runs.values(), key=lambda item: item["case_id"])}
