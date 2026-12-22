"""Token-aware measurements for bounded context compaction checkpoints."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from netsec_runtime_v3_contracts import RunContextCompaction

from agent.providers.llm.token_count import estimate_token_count


def approx_tokens(
    value: Any,
    *,
    provider: str = "",
    model: str = "",
) -> int:
    return max(1, estimate_token_count(value, provider=provider, model=model))


@dataclass(frozen=True)
class CompactionTargetMeasurement:
    retained_estimated_tokens: int
    target_met: bool | None
    overrun_reason: str


def measure_compaction_target(
    *,
    entry_token_counts: Sequence[int],
    retained_from: int,
    summary: Any,
    target_tokens: int,
    provider: str = "",
    model: str = "",
) -> CompactionTargetMeasurement:
    retained = sum(entry_token_counts[retained_from:]) + approx_tokens(
        {"checkpoint": summary},
        provider=provider,
        model=model,
    )
    target_met = retained <= target_tokens if target_tokens else None
    return CompactionTargetMeasurement(
        retained_estimated_tokens=retained,
        target_met=target_met,
        overrun_reason="unsplittable_minimum_tail" if target_met is False else "",
    )


def build_measured_compaction(
    *,
    run_id: str,
    generation: int,
    through_entry_count: int,
    through_turn: int,
    trigger_reason: str,
    trigger_prompt_tokens: int,
    retained_entry_count: int,
    watermark_tokens: int,
    target_tokens: int,
    entry_token_counts: Sequence[int],
    summary: Mapping[str, Any],
    provider: str,
    model: str,
    compacted_at: datetime,
) -> RunContextCompaction:
    measurement = measure_compaction_target(
        entry_token_counts=entry_token_counts,
        retained_from=through_entry_count,
        summary=summary,
        target_tokens=target_tokens,
        provider=provider,
        model=model,
    )
    return RunContextCompaction(
        run_id=run_id,
        generation=generation,
        through_entry_count=through_entry_count,
        through_turn=through_turn,
        trigger_reason=trigger_reason,
        trigger_prompt_tokens=trigger_prompt_tokens,
        retained_entry_count=retained_entry_count,
        watermark_tokens=watermark_tokens,
        target_tokens=target_tokens,
        retained_estimated_tokens=measurement.retained_estimated_tokens,
        target_met=measurement.target_met,
        overrun_reason=measurement.overrun_reason,
        summary=dict(summary),
        compacted_at=compacted_at,
    )


__all__ = [
    "CompactionTargetMeasurement",
    "approx_tokens",
    "build_measured_compaction",
    "measure_compaction_target",
]
