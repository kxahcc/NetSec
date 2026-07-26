from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .models import SkillABComparison, SkillPerformanceSummary, SkillRunOutcome


class SkillLearningStore:
    """Append-only cross-run Skill outcome store.

    The store records observed outcomes rather than model opinions. Aggregates
    are rebuilt from immutable signals so a reviewer can audit or recompute
    success/cost metrics after scoring policy changes.
    """

    def __init__(self, root: str | Path = "runtime/skill-learning") -> None:
        self.root = Path(root)

    def record(self, outcome: SkillRunOutcome) -> Path:
        path = self.root / _safe_part(outcome.skill_name) / _safe_part(outcome.skill_version or "unversioned") / f"{_safe_part(outcome.signal_id)}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text(
                json.dumps(
                    {"schema_version": "v2.skill_run_outcome/1", "outcome": outcome.model_dump(mode="json")},
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        return path

    def list_outcomes(self, skill_name: str | None = None, skill_version: str | None = None) -> tuple[SkillRunOutcome, ...]:
        root = self.root
        if skill_name:
            root = root / _safe_part(skill_name)
        if skill_version:
            root = root / _safe_part(skill_version)
        outcomes: list[SkillRunOutcome] = []
        if not root.exists():
            return ()
        for path in root.glob("**/*.json"):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                outcomes.append(SkillRunOutcome.model_validate(payload.get("outcome", payload)))
            except (OSError, ValueError, json.JSONDecodeError):
                continue
        return tuple(sorted(outcomes, key=lambda item: (item.created_at, item.signal_id)))

    def summarize(self, skill_name: str, skill_version: str | None = None) -> SkillPerformanceSummary:
        outcomes = self.list_outcomes(skill_name, skill_version)
        run_count = len(outcomes)
        success_count = sum(item.status == "succeeded" for item in outcomes)
        failure_count = sum(item.status in {"failed", "cancelled"} for item in outcomes)
        blocked_count = sum(item.status in {"blocked", "deferred"} for item in outcomes)
        evidence_count = sum(item.evidence_accepted for item in outcomes)
        return SkillPerformanceSummary(
            skill_name=skill_name,
            skill_version=skill_version or "",
            run_count=run_count,
            success_count=success_count,
            failure_count=failure_count,
            blocked_count=blocked_count,
            evidence_acceptance_count=evidence_count,
            success_rate=success_count / run_count if run_count else 0.0,
            evidence_acceptance_rate=evidence_count / run_count if run_count else 0.0,
            average_tool_calls=_average(item.tool_call_count for item in outcomes),
            average_total_tokens=_average(item.total_tokens for item in outcomes),
            average_latency_ms=_average(item.latency_ms for item in outcomes),
            failure_categories=dict(sorted(Counter(item.failure_category for item in outcomes if item.failure_category).items())),
            environment_counts=dict(sorted(Counter(item.environment_fingerprint for item in outcomes if item.environment_fingerprint).items())),
            latest_signal_at=outcomes[-1].created_at if outcomes else None,
        )

    def compare(self, skill_name: str, left_version: str, right_version: str) -> SkillABComparison:
        left = self.summarize(skill_name, left_version)
        right = self.summarize(skill_name, right_version)
        sample_count = min(left.run_count, right.run_count)
        confidence = "high" if sample_count >= 20 else "medium" if sample_count >= 10 else "low" if sample_count >= 3 else "insufficient"
        left_score = _performance_score(left)
        right_score = _performance_score(right)
        recommended = left_version if left_score > right_score else right_version if right_score > left_score else ""
        return SkillABComparison(
            skill_name=skill_name,
            left=left,
            right=right,
            recommended_version=recommended,
            confidence=confidence,
            rationale=(
                f"success_rate_delta={right.success_rate - left.success_rate:.4f}",
                f"evidence_acceptance_delta={right.evidence_acceptance_rate - left.evidence_acceptance_rate:.4f}",
                f"average_tool_calls_delta={right.average_tool_calls - left.average_tool_calls:.2f}",
                f"sample_floor={sample_count}",
            ),
        )


def _performance_score(summary: SkillPerformanceSummary) -> float:
    return summary.success_rate * 0.6 + summary.evidence_acceptance_rate * 0.35 - min(summary.average_tool_calls / 1000.0, 0.05)


def _average(values) -> float:
    rows = tuple(float(value) for value in values)
    return sum(rows) / len(rows) if rows else 0.0


def _safe_part(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in value.lower())
    return cleaned.strip(".-_")[:128] or "unknown"
