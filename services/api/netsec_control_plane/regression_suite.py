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
    token_budget_tokens: int = 0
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
            token_budget_tokens=int(row.get("token_budget_tokens") or 0),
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
                {"case_id": case_id, "started": 0, "completed": 0, "failed": 0, "total_cost_usd": 0.0, "total_tokens": 0},
            )["started"] += 1
        elif event.event_type == "regression.case_completed":
            case_id = str(payload.get("case_id") or "")
            row = runs.setdefault(
                case_id,
                {"case_id": case_id, "started": 0, "completed": 0, "failed": 0, "total_cost_usd": 0.0, "total_tokens": 0},
            )
            row["completed"] += 1
            row["total_cost_usd"] = round(
                float(row["total_cost_usd"]) + float(payload.get("cost_usd") or 0.0),
                4,
            )
            row["total_tokens"] = int(row["total_tokens"]) + int(payload.get("total_tokens") or 0)
        elif event.event_type == "regression.case_failed":
            case_id = str(payload.get("case_id") or "")
            runs.setdefault(
                case_id,
                {"case_id": case_id, "started": 0, "completed": 0, "failed": 0, "total_cost_usd": 0.0, "total_tokens": 0},
            )["failed"] += 1
    for row in runs.values():
        attempts = max(1, row["completed"] + row["failed"])
        row["success_rate"] = round(row["completed"] / attempts, 3)
    return {"case_count": len(runs), "runs": sorted(runs.values(), key=lambda item: item["case_id"])}


def evaluate_regression_case(events: tuple[Any, ...], case: RegressionCase) -> dict[str, Any]:
    """Evaluate a regression case against durable events (G56).

    Pass means every expected finding category appears in evidence-bearing
    events and the recorded LLM cost/time stay inside the case budget.
    """

    found: set[str] = set()
    total_cost_usd = 0.0
    total_tokens = 0
    duration_ms = 0
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        event_type = str(event.event_type or "")
        if event_type == "agent_runtime.model_call_completed":
            usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
            prompt = max(0, int(usage.get("prompt_tokens") or 0))
            completion = max(0, int(usage.get("completion_tokens") or 0))
            total_tokens += prompt + completion
            from .costing import estimate_llm_cost

            total_cost_usd += estimate_llm_cost(
                str(payload.get("provider") or ""),
                str(payload.get("model") or ""),
                prompt,
                completion,
                cached_tokens=max(0, int(usage.get("cached_prompt_tokens") or usage.get("prompt_cache_hit_tokens") or 0)),
                timestamp=getattr(event, "created_at", None),
            )
        if event_type == "agent_runtime.tool_call_completed":
            duration_ms += max(0, int(payload.get("duration_ms") or 0))
        text = " ".join(
            str(value)
            for value in (
                payload.get("summary"),
                payload.get("tool_id"),
                payload.get("finding_category"),
                payload.get("category"),
                *tuple(payload.get("finding_categories") or ()),
            )
            if value
        ).lower()
        for expected in case.expected_findings:
            normalized = str(expected).lower()
            if normalized in text or normalized.replace("_", " ") in text:
                found.add(normalized)
    missing = tuple(
        expected
        for expected in case.expected_findings
        if str(expected).lower() not in found
    )
    within_token_budget = case.token_budget_tokens <= 0 or total_tokens <= case.token_budget_tokens
    passed = (
        not missing
        and total_cost_usd <= case.cost_budget_usd
        and within_token_budget
    )
    return {
        "case_id": case.case_id,
        "passed": passed,
        "found": sorted(found),
        "missing": list(missing),
        "cost_usd": round(total_cost_usd, 4),
        "cost_budget_usd": case.cost_budget_usd,
        "total_tokens": total_tokens,
        "token_budget_tokens": case.token_budget_tokens,
        "duration_ms": duration_ms,
        "time_budget_seconds": case.time_budget_seconds,
        "within_budget": (
            total_cost_usd <= case.cost_budget_usd
            and within_token_budget
            and duration_ms <= case.time_budget_seconds * 1000
        ),
    }
