"""Platform-owned recoverability assessment for dynamic targets."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from netsec_runtime_v3_contracts import Observation


RecoveryRecommendation = Literal["continue", "cleanup", "probe", "reset"]

_DESTRUCTIVE_FAILURE_CODES = {
    "timeout",
    "transport_error",
    "tool_crashed",
}


@dataclass(frozen=True)
class TargetRecoveryAssessment:
    recommendation: RecoveryRecommendation
    health_probability: float
    confidence: float
    consecutive_failures: int
    current_generation: int
    reset_available: bool
    expected_reset_gain: float
    reason: str

    def as_dict(self) -> dict[str, str | float | int | bool]:
        return {
            "recommendation": self.recommendation,
            "health_probability": self.health_probability,
            "confidence": self.confidence,
            "consecutive_failures": self.consecutive_failures,
            "current_generation": self.current_generation,
            "reset_available": self.reset_available,
            "expected_reset_gain": self.expected_reset_gain,
            "reason": self.reason,
        }


def _error_code(observation: Observation) -> str:
    raw = getattr(observation, "error_code", "")
    return str(getattr(raw, "value", raw) or "").strip().casefold()


def _generation(observation: Observation) -> int:
    payload = observation.payload if isinstance(observation.payload, Mapping) else {}
    try:
        return max(0, int(payload.get("target_generation") or 0))
    except (TypeError, ValueError):
        return 0


def _is_target_observation(observation: Observation) -> bool:
    if observation.target:
        return True
    if _generation(observation) > 0:
        return True
    return observation.kind in {"target_reset", "target_provisioned", "target_disposed"}


def assess_target_recovery(
    observations: Sequence[Observation],
    *,
    pending_mutation_ids: Sequence[str] = (),
    reset_available: bool,
    current_generation: int = 0,
    window: int = 12,
    remaining_budget_ratio: float = 1.0,
) -> TargetRecoveryAssessment:
    """Estimate target health and recommend a bounded recovery action.

    The assessment is intentionally conservative: policy/scope/validation errors
    are not evidence of target damage, and normal exploratory failures need a
    repeated transport/crash streak before reset becomes the recommendation.
    """

    if pending_mutation_ids:
        return TargetRecoveryAssessment(
            recommendation="cleanup",
            health_probability=0.35,
            confidence=0.9,
            consecutive_failures=0,
            current_generation=max(0, int(current_generation)),
            reset_available=bool(reset_available),
            expected_reset_gain=0.0,
            reason=(
                "A prior action may have changed target state; perform compensating "
                "cleanup and same-path readback before further mutations."
            ),
        )

    relevant = [item for item in observations if _is_target_observation(item)]
    if window > 0:
        relevant = relevant[-max(1, int(window)) :]
    generation = max(0, int(current_generation))
    if generation <= 0:
        generations = [_generation(item) for item in relevant if _generation(item) > 0]
        generation = max(generations, default=0)
    if generation > 0:
        current = [
            item
            for item in relevant
            if _generation(item) in {0, generation}
        ]
        if current:
            relevant = current

    health = 0.85
    consecutive_failures = 0
    for observation in relevant:
        status = str(observation.status or "").casefold()
        code = _error_code(observation)
        if observation.kind == "target_reset" and status == "ok":
            health = min(0.99, health + 0.30)
            consecutive_failures = 0
            continue
        if status == "ok":
            health = min(0.99, health + 0.08)
            consecutive_failures = 0
            continue
        if status in {"error", "unknown"} and code in _DESTRUCTIVE_FAILURE_CODES:
            health = max(0.05, health - 0.27)
            consecutive_failures += 1
            continue
        if status in {"blocked", "error", "unknown"}:
            health = max(0.15, health - 0.05)
            consecutive_failures = 0

    budget_factor = max(0.0, min(1.0, float(remaining_budget_ratio)))
    if (
        reset_available
        and (consecutive_failures >= 2 or health < 0.45)
        and budget_factor > 0.05
    ):
        risk = max(0.0, 1.0 - health)
        return TargetRecoveryAssessment(
            recommendation="reset",
            health_probability=round(health, 6),
            confidence=round(min(0.99, 0.62 + consecutive_failures * 0.10), 6),
            consecutive_failures=consecutive_failures,
            current_generation=generation,
            reset_available=True,
            expected_reset_gain=round(risk * (0.65 + 0.35 * budget_factor), 6),
            reason=(
                "Repeated target transport/tool failures or a low health belief "
                "make continued mutation unsafe without a verified new generation."
            ),
        )

    if consecutive_failures >= 1 or health < 0.65:
        return TargetRecoveryAssessment(
            recommendation="probe",
            health_probability=round(health, 6),
            confidence=round(min(0.9, 0.55 + consecutive_failures * 0.08), 6),
            consecutive_failures=consecutive_failures,
            current_generation=generation,
            reset_available=bool(reset_available),
            expected_reset_gain=0.0,
            reason=(
                "Recent target failures reduce confidence. Prefer a fresh read-only "
                "status/readback before repeating a mutating action."
            ),
        )

    return TargetRecoveryAssessment(
        recommendation="continue",
        health_probability=round(health, 6),
        confidence=0.72,
        consecutive_failures=0,
        current_generation=generation,
        reset_available=bool(reset_available),
        expected_reset_gain=0.0,
        reason="No repeated target-health failure pattern is present.",
    )


__all__ = [
    "RecoveryRecommendation",
    "TargetRecoveryAssessment",
    "assess_target_recovery",
]
