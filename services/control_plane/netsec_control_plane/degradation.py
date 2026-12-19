from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DegradationPolicy:
    consecutive_failure_threshold: int = 3


def degradation_strategy_for(
    *,
    kind: str,
    consecutive_failures: int,
    has_fallback_route: bool,
) -> dict[str, Any]:
    """Pick an automatic degradation strategy after repeated failures (G51)."""

    if consecutive_failures >= 5:
        strategy = "conclude"
        reason = "Repeated failures across strategies; conclude honestly and ask the operator."
    elif kind == "model" and has_fallback_route:
        strategy = "switch_model"
        reason = "Primary model route keeps failing; fall back to the configured alternate route."
    elif kind == "tool":
        strategy = "switch_tool"
        reason = "The selected tool keeps failing; change tool/parameters or use a different validation channel."
    else:
        strategy = "switch_strategy"
        reason = "Repeated failures detected; revise the plan, switch the approach, or conclude."
    return {
        "kind": kind,
        "consecutive_failures": consecutive_failures,
        "strategy": strategy,
        "reason": reason,
    }
