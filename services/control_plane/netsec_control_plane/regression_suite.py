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


def _event_body(event: Any) -> dict[str, Any]:
    """The event's own payload.

    Durable rows store the *envelope* (``event_type`` / ``payload`` / ids) and the
    reader has to unwrap one level.  Reading ``event.payload["usage"]`` directly
    made every cost and token count 0 on real runs -- so the case budgets never
    bit (measured 2026-09-17: r11's evaluation said ``cost_usd=0.0 tokens=0``
    while the run spent $0.3888 / 3.56M tokens).  Both shapes are accepted so the
    in-memory tests and the durable rows agree.
    """

    payload = getattr(event, "payload", None)
    if not isinstance(payload, dict):
        return {}
    inner = payload.get("payload")
    return inner if isinstance(inner, dict) else payload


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
        payload = _event_body(event)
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

    Pass means every expected class appears in the **judgement ledger** as an
    accepted *finding* with target-bound evidence, and the recorded LLM
    cost/tokens stay inside the case budget (AS-6/F45).

    The first version decided this by substring-matching the expected class
    against event text (``summary`` / ``tool_id`` / ``category``), so a case
    passed when any summary happened to contain the word -- the same "text is not
    a verdict" defect as F41/F44, one layer up: the *evaluation* was matching
    words instead of reading the record.  Text may still be reported, but only as
    a diagnostic (``text_mentions``), never as the pass condition.
    """

    mentions: set[str] = set()
    total_cost_usd = 0.0
    total_tokens = 0
    duration_ms = 0
    for event in events:
        payload = _event_body(event)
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
                mentions.add(normalized)

    # The pass condition reads the record, not the prose: an accepted finding
    # claim, of the expected class, carrying at least one target-bound evidence
    # reference.  ``evidence_refs`` without a target is exactly what F36/F38 were
    # about, so it does not count here either.
    from .judgement_ledger import ledger_from_events, summarize as summarize_ledger

    ledger = ledger_from_events(tuple(events))
    ledger_summary = summarize_ledger(ledger)
    accepted: set[str] = set()
    accepted_without_target: set[str] = set()
    for record in ledger.records.values():
        if record.record_type != "judgement" or record.claim_kind != "finding":
            continue
        if record.status != "accepted":
            continue
        claim_class = str(record.claim_class or "").strip().lower()
        if not claim_class:
            continue
        if str(record.target or "").strip() and tuple(record.evidence_refs or ()):
            accepted.add(claim_class)
        else:
            accepted_without_target.add(claim_class)
    found = {
        str(expected).lower()
        for expected in case.expected_findings
        if str(expected).lower() in accepted
        or str(expected).lower().replace("_", " ") in accepted
    }
    missing = tuple(
        expected
        for expected in case.expected_findings
        if str(expected).lower() not in found
    )
    within_token_budget = case.token_budget_tokens <= 0 or total_tokens <= case.token_budget_tokens
    passed = (
        not missing
        and ledger_summary["accepted_finding_claim_count"] > 0
        and total_cost_usd <= case.cost_budget_usd
        and within_token_budget
    )
    return {
        "case_id": case.case_id,
        "passed": passed,
        "found": sorted(found),
        "missing": list(missing),
        # Diagnostics, not verdicts: what the prose said, and what the ledger
        # accepted but could not bind to a target (both are the reasons a case
        # fails, made visible).
        "text_mentions": sorted(mentions),
        "accepted_without_target": sorted(accepted_without_target),
        "ledger_accepted_finding_claim_count": ledger_summary["accepted_finding_claim_count"],
        "verdict_source": "judgement_ledger",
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
