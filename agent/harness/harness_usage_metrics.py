"""Model usage and cache sampling for Runtime V3 harness metrics."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import (
    HarnessCacheMetrics,
    HarnessModelUsageMetrics,
    TaskSpec,
)

from agent.harness.harness_metric_utils import non_negative_float, non_negative_int


_CACHE_HIT_KEYS = (
    "cached_prompt_tokens",
    "prompt_cache_hit_tokens",
    "cache_read_input_tokens",
    "cached_tokens",
)
_CACHE_MISS_KEYS = (
    "uncached_prompt_tokens",
    "prompt_cache_miss_tokens",
    "cache_creation_input_tokens",
)
_CACHE_KEYS = frozenset((*_CACHE_HIT_KEYS, *_CACHE_MISS_KEYS))


def _first_int(usage: Mapping[str, Any], keys: Sequence[str]) -> int:
    for key in keys:
        if key in usage:
            return non_negative_int(usage.get(key))
    return 0


def _usage_parts(usage: object) -> tuple[int, int, int, int, bool]:
    if not isinstance(usage, Mapping):
        return 0, 0, 0, 0, False
    prompt = non_negative_int(usage.get("prompt_tokens"))
    cached = _first_int(usage, _CACHE_HIT_KEYS)
    reported_miss = _first_int(usage, _CACHE_MISS_KEYS)
    if not cached and reported_miss and prompt:
        cached = max(0, prompt - reported_miss)
    cached = min(cached, prompt)
    uncached = (
        min(reported_miss, max(0, prompt - cached))
        if prompt and reported_miss
        else max(0, prompt - cached)
    )
    reported = bool(usage.get("cache_telemetry_reported")) or any(
        key in usage for key in _CACHE_KEYS
    )
    return (
        prompt,
        cached,
        uncached,
        non_negative_int(usage.get("completion_tokens")),
        reported,
    )


class UsageAccumulator:
    """Aggregate reported model usage without inventing missing cache data."""

    def __init__(self, task: TaskSpec) -> None:
        self.model_calls = 0
        self.prompt_tokens = 0
        self.cached_prompt_tokens = 0
        self.uncached_prompt_tokens = 0
        self.completion_tokens = 0
        self.estimated_cost_usd = 0.0
        self.providers: set[str] = set()
        self.models: set[str] = set()
        bindings = task.metadata.get("model_bindings")
        binding = bindings.get("planner") if isinstance(bindings, Mapping) else None
        if isinstance(binding, Mapping):
            if binding.get("provider"):
                self.providers.add(str(binding["provider"]))
            if binding.get("model"):
                self.models.add(str(binding["model"]))
        self.agent_invocations = 0
        self.measured_samples = 0
        self.agent_cache_samples = 0
        self.missing_telemetry_samples = 0
        self.cache_prompt_tokens = 0
        self.cache_cached_tokens = 0
        self.cold_start_samples = 0
        self._agent_seen: set[str] = set()
        self.steady_state_samples = 0
        self.steady_state_prompt_tokens = 0
        self.steady_state_cached_prompt_tokens = 0

    def record(
        self,
        usage: object,
        *,
        count_model_call: bool,
        agent_invocation: bool = False,
        agent_stream: str = "",
    ) -> int | None:
        if count_model_call:
            self.model_calls += 1
        if agent_invocation:
            self.agent_invocations += 1
        if not isinstance(usage, Mapping):
            if count_model_call:
                self.missing_telemetry_samples += 1
            return None
        prompt, cached, uncached, completion, reported = _usage_parts(usage)
        self.prompt_tokens += prompt
        self.cached_prompt_tokens += cached
        self.uncached_prompt_tokens += uncached
        self.completion_tokens += completion
        self.estimated_cost_usd += non_negative_float(usage.get("estimated_cost_usd"))
        provider = str(usage.get("provider") or "").strip()
        model = str(usage.get("model") or "").strip()
        if provider:
            self.providers.add(provider)
        if model:
            self.models.add(model)
        usable = prompt > 0 and reported
        if count_model_call:
            if usable:
                self.measured_samples += 1
                self.cache_prompt_tokens += prompt
                self.cache_cached_tokens += cached
            else:
                self.missing_telemetry_samples += 1
        if agent_invocation and usable:
            key = agent_stream or "root"
            self.agent_cache_samples += 1
            if key not in self._agent_seen:
                self._agent_seen.add(key)
                self.cold_start_samples += 1
            else:
                self.steady_state_samples += 1
                self.steady_state_prompt_tokens += prompt
                self.steady_state_cached_prompt_tokens += cached
        return prompt

    def model_metrics(self) -> HarnessModelUsageMetrics:
        return HarnessModelUsageMetrics(
            model_calls=self.model_calls,
            prompt_tokens=self.prompt_tokens,
            cached_prompt_tokens=self.cached_prompt_tokens,
            uncached_prompt_tokens=self.uncached_prompt_tokens,
            completion_tokens=self.completion_tokens,
            estimated_cost_usd=round(self.estimated_cost_usd, 6),
            provider_identities=tuple(sorted(self.providers)),
            model_identities=tuple(sorted(self.models)),
        )

    def cache_metrics(self) -> HarnessCacheMetrics:
        overall = (
            round(self.cache_cached_tokens / self.cache_prompt_tokens, 6)
            if self.cache_prompt_tokens
            else None
        )
        steady = (
            round(
                self.steady_state_cached_prompt_tokens
                / self.steady_state_prompt_tokens,
                6,
            )
            if self.steady_state_prompt_tokens
            else None
        )
        return HarnessCacheMetrics(
            agent_invocations=self.agent_invocations,
            measured_samples=self.measured_samples,
            agent_cache_samples=self.agent_cache_samples,
            missing_telemetry_samples=self.missing_telemetry_samples,
            measured_prompt_tokens=self.cache_prompt_tokens,
            measured_cached_prompt_tokens=self.cache_cached_tokens,
            overall_cache_hit_rate=overall,
            cold_start_samples=self.cold_start_samples,
            steady_state_samples=self.steady_state_samples,
            steady_state_prompt_tokens=self.steady_state_prompt_tokens,
            steady_state_cached_prompt_tokens=self.steady_state_cached_prompt_tokens,
            steady_state_cache_hit_rate=steady,
        )
