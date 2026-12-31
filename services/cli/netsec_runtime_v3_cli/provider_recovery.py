"""Shared provider circuit breaking for multi-task competition campaigns."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any, Callable, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ProviderRecoveryPolicy(_Frozen):
    enabled: bool = True
    failure_threshold: int = Field(default=2, ge=1, le=20)
    initial_backoff_seconds: float = Field(
        default=30.0,
        ge=0.01,
        le=86400.0,
        allow_inf_nan=False,
    )
    max_backoff_seconds: float = Field(
        default=900.0,
        ge=0.01,
        le=86400.0,
        allow_inf_nan=False,
    )
    backoff_multiplier: float = Field(
        default=2.0,
        ge=1.0,
        le=10.0,
        allow_inf_nan=False,
    )
    max_retry_after_seconds: float = Field(
        default=21600.0,
        ge=0.01,
        le=7 * 86400.0,
        allow_inf_nan=False,
    )
    max_outage_seconds: float = Field(
        default=14400.0,
        ge=1.0,
        le=7 * 86400.0,
        allow_inf_nan=False,
        description=(
            "Maximum continuous outage before remaining tasks for this "
            "provider are failed instead of waiting indefinitely."
        ),
    )

    @model_validator(mode="after")
    def validate_backoff(self) -> ProviderRecoveryPolicy:
        if self.max_backoff_seconds < self.initial_backoff_seconds:
            raise ValueError(
                "max_backoff_seconds must be at least initial_backoff_seconds"
            )
        return self


@dataclass(frozen=True)
class ProviderCircuitEvent:
    kind: str
    provider_key: str
    entry_id: str = ""
    state: str = ""
    failure_count: int = 0
    retryable: bool = True
    delay_seconds: float = 0.0
    fatal: bool = False

    def as_payload(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "provider_key": self.provider_key,
            "entry_id": self.entry_id,
            "state": self.state,
            "failure_count": self.failure_count,
            "retryable": self.retryable,
            "delay_seconds": round(max(0.0, self.delay_seconds), 6),
            "fatal": self.fatal,
        }


@dataclass
class _CircuitState:
    status: Literal["closed", "open", "half_open", "fatal"] = "closed"
    consecutive_failures: int = 0
    open_count: int = 0
    retry_at: float = 0.0
    probe_entry_id: str = ""
    outage_started_at: float = 0.0


class ProviderCircuitBreaker:
    """Pause new work for a failing provider and probe recovery with one task."""

    def __init__(
        self,
        policy: ProviderRecoveryPolicy | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.policy = policy or ProviderRecoveryPolicy()
        self._clock = clock or time.monotonic
        self._circuits: dict[str, _CircuitState] = {}

    @staticmethod
    def binding(provider_identity: str = "", model_identity: str = "") -> str:
        provider = " ".join(str(provider_identity or "unknown").split()).casefold()
        model = " ".join(str(model_identity or "").split()).casefold()
        return f"{provider or 'unknown'}|{model}" if model else provider or "unknown"

    def _state(self, key: str) -> _CircuitState:
        return self._circuits.setdefault(key, _CircuitState())

    def _backoff(self, state: _CircuitState) -> float:
        raw = float(self.policy.initial_backoff_seconds) * (
            float(self.policy.backoff_multiplier) ** max(0, state.open_count)
        )
        return min(float(self.policy.max_backoff_seconds), max(0.0, raw))

    def claim_launch(
        self,
        entry_id: str,
        provider_key: str,
        *,
        now: float | None = None,
    ) -> tuple[bool, str]:
        if not self.policy.enabled:
            return True, "disabled"
        current = self._clock() if now is None else float(now)
        state = self._state(provider_key)
        if state.status == "closed":
            return True, "closed"
        if state.status == "fatal":
            return False, "fatal"
        if (
            state.outage_started_at > 0
            and current + 1e-9
            >= state.outage_started_at + float(self.policy.max_outage_seconds)
        ):
            state.status = "fatal"
            state.probe_entry_id = ""
            return False, "fatal"
        if state.status == "half_open":
            if not state.probe_entry_id or state.probe_entry_id == entry_id:
                state.probe_entry_id = entry_id
                return True, "half_open_probe"
            return False, "half_open_busy"
        if current + 1e-9 < state.retry_at:
            return False, "open"
        state.status = "half_open"
        state.probe_entry_id = entry_id
        return True, "half_open_probe"

    def record_success(
        self,
        entry_id: str,
        provider_key: str,
        *,
        now: float | None = None,
    ) -> ProviderCircuitEvent | None:
        del now
        if not self.policy.enabled:
            return None
        state = self._state(provider_key)
        if state.status == "fatal":
            return None
        previous = state.status
        if previous == "half_open" and state.probe_entry_id not in {"", entry_id}:
            return None
        state.status = "closed"
        state.consecutive_failures = 0
        state.open_count = 0
        state.retry_at = 0.0
        state.probe_entry_id = ""
        state.outage_started_at = 0.0
        if previous in {"open", "half_open"}:
            return ProviderCircuitEvent(
                kind="closed",
                provider_key=provider_key,
                entry_id=entry_id,
                state="closed",
            )
        return None

    def release_attempt(
        self,
        entry_id: str,
        provider_key: str,
        *,
        now: float | None = None,
    ) -> ProviderCircuitEvent | None:
        """Return a half-open probe without claiming provider health."""

        if not self.policy.enabled:
            return None
        current = self._clock() if now is None else float(now)
        state = self._state(provider_key)
        if state.status != "half_open" or state.probe_entry_id != entry_id:
            return None
        state.status = "open"
        state.probe_entry_id = ""
        state.retry_at = current
        return ProviderCircuitEvent(
            kind="probe_released",
            provider_key=provider_key,
            entry_id=entry_id,
            state="open",
            failure_count=state.consecutive_failures,
        )

    def record_failure(
        self,
        entry_id: str,
        provider_key: str,
        *,
        retryable: bool,
        retry_after_seconds: float | None = None,
        now: float | None = None,
    ) -> tuple[bool, float, ProviderCircuitEvent]:
        current = self._clock() if now is None else float(now)
        state = self._state(provider_key)
        if not self.policy.enabled:
            return False, 0.0, ProviderCircuitEvent(
                kind="disabled",
                provider_key=provider_key,
                entry_id=entry_id,
                state="disabled",
            )
        if not retryable:
            state.status = "fatal"
            state.probe_entry_id = ""
            return True, 0.0, ProviderCircuitEvent(
                kind="fatal",
                provider_key=provider_key,
                entry_id=entry_id,
                state="fatal",
                failure_count=state.consecutive_failures + 1,
                retryable=False,
                fatal=True,
            )
        state.consecutive_failures += 1
        if state.outage_started_at <= 0:
            state.outage_started_at = current
        if current + 1e-9 >= (
            state.outage_started_at
            + float(self.policy.max_outage_seconds)
        ):
            state.status = "fatal"
            state.open_count += 1
            state.probe_entry_id = ""
            return True, 0.0, ProviderCircuitEvent(
                kind="fatal",
                provider_key=provider_key,
                entry_id=entry_id,
                state="fatal",
                failure_count=state.consecutive_failures,
                retryable=False,
                fatal=True,
            )
        should_open = (
            state.status == "half_open"
            or state.consecutive_failures >= int(self.policy.failure_threshold)
        )
        if not should_open:
            delay = min(
                float(self.policy.max_backoff_seconds),
                float(self.policy.initial_backoff_seconds),
            )
            return False, delay, ProviderCircuitEvent(
                kind="failure",
                provider_key=provider_key,
                entry_id=entry_id,
                state=state.status,
                failure_count=state.consecutive_failures,
                delay_seconds=delay,
            )
        backoff = self._backoff(state)
        raw_retry_after = (
            max(0.0, float(retry_after_seconds))
            if retry_after_seconds is not None
            and math.isfinite(float(retry_after_seconds))
            else 0.0
        )
        delay = min(
            float(self.policy.max_retry_after_seconds),
            max(backoff, raw_retry_after),
        )
        state.status = "open"
        state.open_count += 1
        state.retry_at = current + delay
        state.probe_entry_id = ""
        return True, delay, ProviderCircuitEvent(
            kind="opened",
            provider_key=provider_key,
            entry_id=entry_id,
            state="open",
            failure_count=state.consecutive_failures,
            delay_seconds=delay,
        )

    def is_fatal(self, provider_key: str) -> bool:
        return self._state(provider_key).status == "fatal"

    def retry_at(self, provider_key: str) -> float:
        state = self._state(provider_key)
        return state.retry_at if state.status == "open" else 0.0

    def snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        current = self._clock() if now is None else float(now)
        return {
            key: {
                "status": state.status,
                "consecutive_failures": state.consecutive_failures,
                "open_count": state.open_count,
                "retry_in_seconds": round(max(0.0, state.retry_at - current), 6),
                "probe_entry_id": state.probe_entry_id,
                "outage_elapsed_seconds": (
                    round(max(0.0, current - state.outage_started_at), 6)
                    if state.outage_started_at > 0
                    else 0.0
                ),
                "outage_remaining_seconds": (
                    round(
                        max(
                            0.0,
                            state.outage_started_at
                            + float(self.policy.max_outage_seconds)
                            - current,
                        ),
                        6,
                    )
                    if state.outage_started_at > 0
                    and state.status != "fatal"
                    else 0.0
                ),
            }
            for key, state in sorted(self._circuits.items())
        }


__all__ = [
    "ProviderCircuitBreaker",
    "ProviderCircuitEvent",
    "ProviderRecoveryPolicy",
]
