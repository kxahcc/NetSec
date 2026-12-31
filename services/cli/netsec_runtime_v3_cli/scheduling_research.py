"""Policy-agnostic scheduling data plane and deterministic offline replay."""

from __future__ import annotations

import math
import os
import random
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, model_validator


SCHEDULING_SLICE_SCHEMA_VERSION = "netsec.runtime_v3_scheduling_slice/1"
SCHEDULING_COMPARISON_SCHEMA_VERSION = (
    "netsec.runtime_v3_scheduling_policy_comparison/1"
)


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SchedulingSlice(_Frozen):
    """One bounded, secret-free observation from a task or execution slice."""

    schema_version: Literal[
        "netsec.runtime_v3_scheduling_slice/1"
    ] = SCHEDULING_SLICE_SCHEMA_VERSION
    record_kind: Literal["slice", "task_summary"] = "slice"
    entry_id: str = Field(min_length=1, max_length=160)
    policy_id: str = Field(default="", max_length=120)
    slice_index: int = Field(default=0, ge=0)
    attempts: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    tokens: int = Field(default=0, ge=0)
    uncached_tokens: int = Field(default=0, ge=0)
    verified_gain: float = Field(default=0.0, allow_inf_nan=False)
    official_progress: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    evidence_delta: int = Field(default=0, ge=0)
    repeated_action_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    failed_tool_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    rejected_action_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    target_generation: int = Field(default=0, ge=0)
    terminal_reason: str = Field(default="", max_length=120)
    recovered: bool = False
    official_solved: bool | None = None
    official_score_delta: float | None = None
    solvable: bool | None = None
    predicted_success: float | None = Field(default=None, ge=0.0, le=1.0)
    label_source: str = Field(default="missing", max_length=80)

    @model_validator(mode="after")
    def validate_label(self) -> SchedulingSlice:
        if self.official_solved is not None and not self.label_source:
            raise ValueError("official labels require a label_source")
        return self


@dataclass(frozen=True)
class SchedulingCandidate:
    entry_id: str
    slices_seen: int
    productive_slices: int
    attempts: int
    cost_usd: float
    next_slice_cost_usd: float
    verified_gain: float
    official_progress: float
    repeated_action_rate: float = 0.0
    failed_tool_rate: float = 0.0
    target_generation: int = 0
    terminal_reason: str = ""


class SchedulingPolicy(Protocol):
    policy_id: str

    def order(
        self,
        candidates: Sequence[SchedulingCandidate],
        *,
        remaining_budget_usd: float | None,
        rng: random.Random | None = None,
    ) -> tuple[str, ...]: ...


def _base_order(candidates: Sequence[SchedulingCandidate]) -> tuple[str, ...]:
    return tuple(item.entry_id for item in candidates)


class FixedBudgetPolicy:
    policy_id = "fixed_budget"

    def order(
        self,
        candidates: Sequence[SchedulingCandidate],
        *,
        remaining_budget_usd: float | None,
        rng: random.Random | None = None,
    ) -> tuple[str, ...]:
        del remaining_budget_usd, rng
        return _base_order(candidates)


class FairRoundRobinPolicy:
    policy_id = "fair_round_robin"

    def order(
        self,
        candidates: Sequence[SchedulingCandidate],
        *,
        remaining_budget_usd: float | None,
        rng: random.Random | None = None,
    ) -> tuple[str, ...]:
        del remaining_budget_usd, rng
        return tuple(
            item.entry_id
            for item in sorted(
                candidates,
                key=lambda item: (item.slices_seen, item.attempts, item.entry_id),
            )
        )


class VerifiedProgressPolicy:
    policy_id = "verified_progress"

    def order(
        self,
        candidates: Sequence[SchedulingCandidate],
        *,
        remaining_budget_usd: float | None,
        rng: random.Random | None = None,
    ) -> tuple[str, ...]:
        del remaining_budget_usd, rng
        total = sum(item.slices_seen + 1 for item in candidates)
        exploration = math.sqrt(max(1.0, math.log(total + 1.0)))

        def score(item: SchedulingCandidate) -> float:
            value = item.official_progress * 4.0 + max(0.0, item.verified_gain)
            normalized = value / max(item.next_slice_cost_usd, 1e-6)
            uncertainty = exploration / math.sqrt(item.slices_seen + 1.0)
            penalties = 0.25 * (
                item.repeated_action_rate + item.failed_tool_rate
            )
            return normalized + 0.5 * uncertainty - penalties

        return tuple(
            item.entry_id
            for item in sorted(
                candidates,
                key=lambda item: (-score(item), item.entry_id),
            )
        )


class UCBPolicy:
    policy_id = "ucb"

    def order(
        self,
        candidates: Sequence[SchedulingCandidate],
        *,
        remaining_budget_usd: float | None,
        rng: random.Random | None = None,
    ) -> tuple[str, ...]:
        del remaining_budget_usd, rng
        total = max(1, sum(item.slices_seen for item in candidates))
        exploration = math.sqrt(2.0 * math.log(total + 1.0))

        def score(item: SchedulingCandidate) -> float:
            observations = max(1, item.slices_seen)
            mean = (item.productive_slices + 1.0) / (observations + 2.0)
            bonus = exploration / math.sqrt(observations + 1.0)
            cost_penalty = min(
                1.0,
                item.next_slice_cost_usd / max(1e-6, max(
                    candidate.next_slice_cost_usd for candidate in candidates
                )),
            )
            return mean + bonus - 0.25 * cost_penalty

        return tuple(
            item.entry_id
            for item in sorted(
                candidates,
                key=lambda item: (-score(item), item.entry_id),
            )
        )


class ThompsonPolicy:
    policy_id = "thompson"

    def order(
        self,
        candidates: Sequence[SchedulingCandidate],
        *,
        remaining_budget_usd: float | None,
        rng: random.Random | None = None,
    ) -> tuple[str, ...]:
        del remaining_budget_usd
        generator = rng or random.Random(0)
        scores: dict[str, float] = {}
        for item in candidates:
            alpha = 1.0 + max(0, item.productive_slices)
            beta = 1.0 + max(0, item.slices_seen - item.productive_slices)
            scores[item.entry_id] = generator.betavariate(alpha, beta)
        return tuple(
            item.entry_id
            for item in sorted(
                candidates,
                key=lambda item: (-scores[item.entry_id], item.entry_id),
            )
        )


class SuccessiveHalvingPolicy:
    policy_id = "successive_halving"

    def order(
        self,
        candidates: Sequence[SchedulingCandidate],
        *,
        remaining_budget_usd: float | None,
        rng: random.Random | None = None,
    ) -> tuple[str, ...]:
        del remaining_budget_usd, rng

        def score(item: SchedulingCandidate) -> float:
            value = max(0.0, item.verified_gain) + item.official_progress
            return value / max(item.next_slice_cost_usd, 1e-6) - 0.05 * item.slices_seen

        return tuple(
            item.entry_id
            for item in sorted(
                candidates,
                key=lambda item: (-score(item), item.entry_id),
            )
        )


def default_scheduling_policies() -> tuple[SchedulingPolicy, ...]:
    return (
        FixedBudgetPolicy(),
        FairRoundRobinPolicy(),
        VerifiedProgressPolicy(),
        UCBPolicy(),
        ThompsonPolicy(),
        SuccessiveHalvingPolicy(),
    )


def _group_slices(
    slices: Sequence[SchedulingSlice],
) -> dict[str, list[SchedulingSlice]]:
    grouped: dict[str, list[SchedulingSlice]] = defaultdict(list)
    for item in slices:
        grouped[item.entry_id].append(item)
    return {
        entry_id: sorted(items, key=lambda item: item.slice_index)
        for entry_id, items in grouped.items()
    }


def _candidate_for(
    entry_id: str,
    completed: Sequence[SchedulingSlice],
    next_slice: SchedulingSlice,
) -> SchedulingCandidate:
    return SchedulingCandidate(
        entry_id=entry_id,
        slices_seen=len(completed),
        productive_slices=sum(item.verified_gain >= 1.0 for item in completed),
        attempts=sum(item.attempts for item in completed),
        cost_usd=round(sum(item.cost_usd for item in completed), 6),
        next_slice_cost_usd=float(next_slice.cost_usd),
        verified_gain=round(sum(item.verified_gain for item in completed), 6),
        official_progress=max(
            (float(item.official_progress) for item in completed),
            default=0.0,
        ),
        repeated_action_rate=max(
            (float(item.repeated_action_rate) for item in completed),
            default=0.0,
        ),
        failed_tool_rate=max(
            (float(item.failed_tool_rate) for item in completed),
            default=0.0,
        ),
        target_generation=max(
            (int(item.target_generation) for item in completed),
            default=0,
        ),
        terminal_reason=completed[-1].terminal_reason if completed else "",
    )


def replay_policy(
    slices: Sequence[SchedulingSlice],
    policy: SchedulingPolicy,
    *,
    total_budget_usd: float | None = None,
    rng: random.Random | None = None,
) -> dict[str, Any]:
    """Deterministically replay a policy over recorded slice outcomes."""

    grouped = _group_slices(slices)
    cursors = {entry_id: 0 for entry_id in grouped}
    completed: dict[str, list[SchedulingSlice]] = {
        entry_id: [] for entry_id in grouped
    }
    remaining = (
        max(0.0, float(total_budget_usd))
        if total_budget_usd is not None
        else None
    )
    selected: list[SchedulingSlice] = []
    while True:
        candidates: list[SchedulingCandidate] = []
        for entry_id in sorted(grouped):
            cursor = cursors[entry_id]
            if cursor >= len(grouped[entry_id]):
                continue
            next_slice = grouped[entry_id][cursor]
            if remaining is not None and next_slice.cost_usd > remaining + 1e-9:
                continue
            candidates.append(
                _candidate_for(entry_id, completed[entry_id], next_slice)
            )
        if not candidates:
            break
        ordered = policy.order(
            candidates,
            remaining_budget_usd=remaining,
            rng=rng,
        )
        selected_entry = next(
            (entry_id for entry_id in ordered if entry_id in cursors),
            "",
        )
        if not selected_entry:
            break
        cursor = cursors[selected_entry]
        chosen = grouped[selected_entry][cursor]
        selected.append(chosen)
        completed[selected_entry].append(chosen)
        cursors[selected_entry] = cursor + 1
        if remaining is not None:
            remaining = max(0.0, remaining - chosen.cost_usd)

    cost = round(sum(item.cost_usd for item in selected), 6)
    score_values = [
        float(item.official_score_delta)
        for item in selected
        if item.official_score_delta is not None
    ]
    final_labels: dict[str, SchedulingSlice] = {}
    for entry_id, items in completed.items():
        labelled = [
            item for item in items if item.official_solved is not None
        ]
        if labelled:
            final_labels[entry_id] = labelled[-1]
    official_score = round(sum(score_values), 6) if score_values else None
    official_solved_count = (
        sum(item.official_solved is True for item in final_labels.values())
        if final_labels
        else None
    )
    solvable_rows: list[SchedulingSlice] = []
    for entry_id, items in completed.items():
        labelled = [item for item in items if item.solvable is not None]
        if labelled:
            solvable_rows.append(labelled[-1])
    wrong_abandonment_count = (
        sum(
            item.solvable is True
            and item.official_solved is not True
            and item.terminal_reason
            in {"budget_exhausted", "provider_failed", "deadline_exceeded"}
            for item in solvable_rows
        )
        if solvable_rows
        else None
    )
    starved_tasks = 0
    for entry_id, items in grouped.items():
        cursor = cursors[entry_id]
        if cursor >= len(items):
            continue
        next_cost = float(items[cursor].cost_usd)
        if remaining is None or remaining + 1e-9 < next_cost:
            starved_tasks += 1
    return {
        "policy_id": policy.policy_id,
        "slices_executed": len(selected),
        "tasks_started": sum(bool(items) for items in completed.values()),
        "tasks_finished": sum(
            cursors[entry_id] >= len(grouped[entry_id])
            for entry_id in grouped
        ),
        "cost_usd": cost,
        "official_score_total": official_score,
        "official_label_coverage": (
            round(len(final_labels) / max(1, len(completed)), 6)
            if completed
            else 0.0
        ),
        "official_solved_count": official_solved_count,
        "wrong_abandonment_count": wrong_abandonment_count,
        "wrong_abandonment_rate": (
            round(wrong_abandonment_count / len(solvable_rows), 6)
            if wrong_abandonment_count is not None and solvable_rows
            else None
        ),
        "budget_starvation_count": starved_tasks,
        "cost_per_official_score": (
            round(cost / official_score, 6)
            if official_score is not None and official_score > 0
            else None
        ),
    }


def calibration_metrics(
    slices: Sequence[SchedulingSlice],
    *,
    bins: int = 10,
) -> dict[str, Any]:
    """Compute Brier score and ECE only where official labels are present."""

    grouped = _group_slices(slices)
    pairs: list[tuple[float, bool]] = []
    labelled_tasks = 0
    for items in grouped.values():
        labelled = [
            item
            for item in items
            if item.official_solved is not None
        ]
        if labelled:
            labelled_tasks += 1
        final = labelled[-1] if labelled else None
        if (
            final is not None
            and final.predicted_success is not None
            and final.official_solved is not None
        ):
            pairs.append(
                (float(final.predicted_success), bool(final.official_solved))
            )
    if not pairs:
        return {
            "sample_count": 0,
            "label_coverage": round(labelled_tasks / max(1, len(grouped)), 6),
            "brier_score": None,
            "ece": None,
        }
    brier = sum((probability - float(actual)) ** 2 for probability, actual in pairs) / len(pairs)
    bin_count = max(1, int(bins))
    buckets: list[list[tuple[float, bool]]] = [[] for _ in range(bin_count)]
    for probability, actual in pairs:
        index = min(bin_count - 1, int(probability * bin_count))
        buckets[index].append((probability, actual))
    ece = 0.0
    for bucket in buckets:
        if not bucket:
            continue
        average_probability = sum(item[0] for item in bucket) / len(bucket)
        average_actual = sum(float(item[1]) for item in bucket) / len(bucket)
        ece += (len(bucket) / len(pairs)) * abs(average_probability - average_actual)
    return {
        "sample_count": len(pairs),
        "label_coverage": round(labelled_tasks / max(1, len(grouped)), 6),
        "brier_score": round(brier, 6),
        "ece": round(ece, 6),
    }


def compare_policies(
    slices: Sequence[SchedulingSlice],
    *,
    total_budget_usd: float | None = None,
    policies: Sequence[SchedulingPolicy] | None = None,
    baseline_policy_id: str = "fixed_budget",
    seed: int = 0,
) -> dict[str, Any]:
    selected_policies = tuple(policies or default_scheduling_policies())
    results: list[dict[str, Any]] = []
    for index, policy in enumerate(selected_policies):
        results.append(
            replay_policy(
                slices,
                policy,
                total_budget_usd=total_budget_usd,
                rng=random.Random(seed + index),
            )
        )
    baseline = next(
        (
            item
            for item in results
            if item["policy_id"] == baseline_policy_id
        ),
        None,
    )
    baseline_score = baseline.get("official_score_total") if baseline else None
    for item in results:
        current_score = item.get("official_score_total")
        delta = (
            round(float(current_score) - float(baseline_score), 6)
            if isinstance(current_score, (int, float))
            and isinstance(baseline_score, (int, float))
            else None
        )
        item["score_delta_vs_baseline"] = delta
        item["regret_vs_baseline"] = (
            round(max(0.0, float(baseline_score) - float(current_score)), 6)
            if isinstance(current_score, (int, float))
            and isinstance(baseline_score, (int, float))
            else None
        )
    return {
        "schema_version": SCHEDULING_COMPARISON_SCHEMA_VERSION,
        "baseline_policy_id": baseline_policy_id,
        "total_budget_usd": total_budget_usd,
        "calibration": calibration_metrics(slices),
        "policies": results,
    }


def write_slices_jsonl(
    path: str | Path,
    slices: Sequence[SchedulingSlice],
) -> Path:
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    temporary.write_text(
        "".join(item.model_dump_json() + "\n" for item in slices),
        encoding="utf-8",
    )
    temporary.replace(target)
    return target


def read_slices_jsonl(path: str | Path) -> tuple[SchedulingSlice, ...]:
    source = Path(path).expanduser().resolve()
    return tuple(
        SchedulingSlice.model_validate_json(line)
        for line in source.read_text(encoding="utf-8").splitlines()
        if line.strip()
    )


def slice_from_mapping(value: Mapping[str, Any]) -> SchedulingSlice:
    return SchedulingSlice.model_validate(dict(value))


__all__ = [
    "FairRoundRobinPolicy",
    "FixedBudgetPolicy",
    "SCHEDULING_COMPARISON_SCHEMA_VERSION",
    "SCHEDULING_SLICE_SCHEMA_VERSION",
    "SchedulingCandidate",
    "SchedulingPolicy",
    "SchedulingSlice",
    "SuccessiveHalvingPolicy",
    "ThompsonPolicy",
    "UCBPolicy",
    "VerifiedProgressPolicy",
    "calibration_metrics",
    "compare_policies",
    "default_scheduling_policies",
    "read_slices_jsonl",
    "replay_policy",
    "slice_from_mapping",
    "write_slices_jsonl",
]
