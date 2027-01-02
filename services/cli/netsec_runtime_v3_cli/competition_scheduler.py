"""Bounded model-directed scheduling for headless competition campaigns.

The campaign director is an optional orchestration capability outside the
AgentKernel. It sees only bounded task summaries, chooses the next fair-wave
order and slice duration, and never changes scope, permissions, model routes,
task budgets or terminal authority. Invalid or unavailable model decisions fall
back to the deterministic progress ordering.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from agent.providers.model_runtime import metered_usage, plan_chat_invocation
from agent.providers.provider_trace import provider_chat_with_trace
from netsec_runtime_v3_contracts import TraceInvocationContext

from .portable_model import PortableOpenAIProvider
from .portable_pricing import portable_cost_estimator
from .json_response import decode_json_object


SCHEDULER_DECISION_SCHEMA_VERSION = (
    "netsec.runtime_v3_campaign_schedule_decision/1"
)


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CampaignSchedulerSpec(_Frozen):
    """Optional model-directed policy for one competition campaign."""

    mode: Literal["model"] = "model"
    provider_from_task: str = Field(default="", max_length=64)
    model: str = Field(default="", max_length=200)
    max_decisions: int = Field(default=8, ge=1, le=256)
    max_output_tokens: int = Field(default=600, ge=128, le=4096)
    max_cost_usd: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    max_total_tokens: int | None = Field(default=None, ge=1)
    max_uncached_tokens: int | None = Field(default=None, ge=1)
    timeout_seconds: float = Field(
        default=30.0,
        ge=1.0,
        le=300.0,
        allow_inf_nan=False,
    )
    min_time_slice_seconds: float = Field(
        default=15.0,
        ge=0.05,
        le=86400.0,
        allow_inf_nan=False,
    )


class CampaignTaskSummary(_Frozen):
    """Model-visible task state with no raw prompts, outputs or secrets."""

    entry_id: str = Field(min_length=1, max_length=64)
    attempts: int = Field(default=0, ge=0)
    active_seconds: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    progress_score: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    last_status: str = Field(default="", max_length=80)
    last_terminal_reason: str = Field(default="", max_length=120)
    official_status: str = Field(default="", max_length=80)
    effective_limits: dict[str, int | float | None] = Field(default_factory=dict)
    evidence_bound: int = Field(default=0, ge=0)
    artifacts_created: int = Field(default=0, ge=0)
    claims_submitted: int = Field(default=0, ge=0)
    verdicts_recorded: int = Field(default=0, ge=0)
    evaluator_feedback: int = Field(default=0, ge=0)
    rejected_actions: int = Field(default=0, ge=0)
    failed_tools: int = Field(default=0, ge=0)
    continuation_eligible: bool = False
    continuation_count: int = Field(default=0, ge=0)
    progress_since_last_grant: float = Field(
        default=0.0,
        ge=0.0,
        allow_inf_nan=False,
    )
    verified_progress_gain: float = Field(
        default=0.0,
        ge=0.0,
        allow_inf_nan=False,
    )
    productive_posterior: float = Field(
        default=0.5,
        ge=0.0,
        le=1.0,
        allow_inf_nan=False,
    )
    productive_uncertainty: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        allow_inf_nan=False,
    )
    official_progress: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        allow_inf_nan=False,
    )
    normalized_cost_since_grant: float = Field(
        default=0.0,
        ge=0.0,
        allow_inf_nan=False,
    )
    priority_index: float = Field(
        default=0.0,
        ge=0.0,
        allow_inf_nan=False,
    )
    progress_signal_available: bool = True


class CampaignSchedulerDecision(_Frozen):
    """Validated scheduling instruction for one fair wave."""

    order: tuple[str, ...] = Field(default_factory=tuple)
    slice_seconds: float = Field(gt=0.0, allow_inf_nan=False)
    reason: str = Field(default="", max_length=1000)
    source: Literal["model", "progress_round_robin", "fallback"] = (
        "progress_round_robin"
    )
    rejected_order_entries: tuple[str, ...] = Field(default_factory=tuple)
    continuation_weights: dict[str, float] = Field(default_factory=dict)
    warning: str = Field(default="", max_length=500)
    usage: dict[str, Any] = Field(default_factory=dict)
    trace_exchange_id: str = Field(default="", max_length=240)


class CampaignScheduler(Protocol):
    policy: str

    def decide(
        self,
        summaries: Sequence[CampaignTaskSummary],
        *,
        default_slice_seconds: float,
        min_slice_seconds: float,
        remaining_wall_seconds: float | None,
    ) -> CampaignSchedulerDecision: ...

    def usage(self) -> dict[str, Any]: ...


class ProgressRoundRobinScheduler:
    """Deterministic fallback using only durable Agent progress signals."""

    policy = "evidence_progress_round_robin"

    def __init__(self) -> None:
        self._waves = 0

    def decide(
        self,
        summaries: Sequence[CampaignTaskSummary],
        *,
        default_slice_seconds: float,
        min_slice_seconds: float,
        remaining_wall_seconds: float | None,
    ) -> CampaignSchedulerDecision:
        del min_slice_seconds, remaining_wall_seconds
        self._waves += 1
        return CampaignSchedulerDecision(
            order=tuple(item.entry_id for item in summaries),
            slice_seconds=float(default_slice_seconds),
            reason="deterministic durable-progress order",
            source="progress_round_robin",
            usage={"waves": self._waves},
        )

    def usage(self) -> dict[str, Any]:
        return {
            "policy": self.policy,
            "scheduler_waves": self._waves,
            "model_calls": 0,
            "model_decisions": 0,
            "fallback_decisions": 0,
        }

    def restore_usage(self, usage: Mapping[str, Any]) -> None:
        self._waves = max(
            self._waves,
            int(usage.get("scheduler_waves") or usage.get("waves") or 0),
        )


def _provider_task_fits_scheduler(config: Mapping[str, Any]) -> bool:
    provider_type = str(config.get("type") or "openai_compatible")
    return provider_type in {"openai", "openai_compatible"}


def resolve_scheduler_provider(
    spec: CampaignSchedulerSpec,
    tasks: Sequence[Any],
) -> tuple[Mapping[str, Any], Mapping[str, str]]:
    """Resolve the campaign scheduler provider without exposing its secrets."""

    target = None
    if spec.provider_from_task:
        target = next(
            (item for item in tasks if item.entry_id == spec.provider_from_task),
            None,
        )
        if target is None:
            raise ValueError(
                "scheduler.provider_from_task references an unknown campaign task"
            )
    else:
        target = next(
            (
                item
                for item in tasks
                if _provider_task_fits_scheduler(
                    item.challenge.config.provider
                )
            ),
            None,
        )
        if target is None:
            raise ValueError(
                "model scheduling requires an OpenAI-compatible task provider "
                "or scheduler.provider_from_task"
            )
    config = dict(target.challenge.config.provider)
    if not _provider_task_fits_scheduler(config):
        raise ValueError(
            "model scheduling requires an OpenAI-compatible provider; "
            f"task {target.entry_id!r} uses {config.get('type')!r}"
        )
    if spec.model.strip():
        config["model"] = spec.model.strip()
    if not str(config.get("base_url") or "").strip():
        raise ValueError("scheduler provider requires base_url")
    if not str(config.get("model") or "").strip():
        raise ValueError("scheduler provider requires model")
    return config, dict(target.challenge.secret_values)


def _worst_case_prompt_tokens(task_count: int) -> int:
    """Conservative token reserve for the compact, bounded scheduler payload."""

    return min(16_000, 1_024 + 160 * max(1, int(task_count)))


@dataclass(frozen=True)
class SchedulerBudgetPlan:
    max_decisions: int
    max_output_tokens: int
    max_total_tokens: int
    max_uncached_tokens: int
    max_cost_usd: float | None


def plan_scheduler_budget(
    spec: CampaignSchedulerSpec,
    config: Mapping[str, Any],
    *,
    task_count: int,
    require_cost_pricing: bool,
) -> SchedulerBudgetPlan:
    """Return finite scheduler caps, including worst-case cost when priced."""

    prompt_reserve = _worst_case_prompt_tokens(task_count)
    computed_total = spec.max_decisions * (prompt_reserve + spec.max_output_tokens)
    max_total_tokens = int(spec.max_total_tokens or computed_total)
    max_uncached_tokens = int(spec.max_uncached_tokens or computed_total)
    cost_estimator = portable_cost_estimator(
        config,
        require_known_price=bool(
            require_cost_pricing or spec.max_cost_usd is not None
        ),
    )
    provider_type = str(config.get("type") or "openai_compatible")
    provider_identity = str(
        config.get("provider_name")
        or ("openai" if provider_type == "openai" else "openai_compatible")
    )
    model_identity = str(config.get("model") or "")
    per_call_cost = float(
        cost_estimator(
            provider_identity,
            model_identity,
            prompt_reserve,
            spec.max_output_tokens,
            0,
        )
    )
    computed_cost = round(spec.max_decisions * max(0.0, per_call_cost), 6)
    max_cost_usd = (
        float(spec.max_cost_usd)
        if spec.max_cost_usd is not None
        else computed_cost
        if require_cost_pricing
        else None
    )
    return SchedulerBudgetPlan(
        max_decisions=spec.max_decisions,
        max_output_tokens=spec.max_output_tokens,
        max_total_tokens=max_total_tokens,
        max_uncached_tokens=max_uncached_tokens,
        max_cost_usd=max_cost_usd,
    )


def _bounded_slice(
    requested: Any,
    *,
    default_slice_seconds: float,
    min_slice_seconds: float,
) -> tuple[float, bool]:
    upper = max(0.05, float(default_slice_seconds))
    lower = min(max(0.05, float(min_slice_seconds)), upper)
    if requested is None:
        return upper, False
    if isinstance(requested, bool):
        return upper, True
    try:
        parsed = float(requested)
    except (TypeError, ValueError, OverflowError):
        return upper, True
    if not math.isfinite(parsed) or parsed <= 0:
        return upper, True
    clamped = min(max(parsed, lower), upper)
    return round(clamped, 6), abs(clamped - parsed) > 1e-9


class ModelCampaignScheduler:
    """Ask a bounded model to order the next fair wave of campaign tasks."""

    policy = "model_directed_round_robin"

    def __init__(
        self,
        *,
        provider: Any,
        cost_estimator: Any,
        budget: SchedulerBudgetPlan,
        campaign_id: str,
        provider_identity: str,
        model_identity: str,
        max_parallel: int,
        trace_recorder: Any | None = None,
        trace_context: TraceInvocationContext | None = None,
    ) -> None:
        self.provider = provider
        self.cost_estimator = cost_estimator
        self.budget = budget
        self.campaign_id = campaign_id
        self.provider_identity = provider_identity
        self.model_identity = model_identity
        self.max_parallel = max(1, int(max_parallel))
        self.trace_recorder = trace_recorder
        self.trace_context = trace_context
        self._last_trace_exchange_id = ""
        self._waves = 0
        self._model_calls = 0
        self._model_decisions = 0
        self._fallback_decisions = 0
        self._total_tokens = 0
        self._uncached_tokens = 0
        self._cost_usd = 0.0
        self._usage_reported_calls = 0
        self._usage_estimated_calls = 0
        self._cost_estimate_calls = 0

    def _remaining_budget(self) -> dict[str, int | float]:
        remaining: dict[str, int | float] = {
            "total_tokens": max(0, self.budget.max_total_tokens - self._total_tokens),
            "uncached_tokens": max(
                0,
                self.budget.max_uncached_tokens - self._uncached_tokens,
            ),
        }
        if self.budget.max_cost_usd is not None:
            remaining["cost_usd"] = max(
                0.0,
                self.budget.max_cost_usd - self._cost_usd,
            )
        return remaining

    def _fallback(
        self,
        summaries: Sequence[CampaignTaskSummary],
        *,
        default_slice_seconds: float,
        warning: str,
    ) -> CampaignSchedulerDecision:
        self._fallback_decisions += 1
        return CampaignSchedulerDecision(
            order=tuple(item.entry_id for item in summaries),
            slice_seconds=float(default_slice_seconds),
            reason="deterministic durable-progress order",
            source="fallback",
            warning=warning[:500],
            usage=self.usage(),
        )

    def decide(
        self,
        summaries: Sequence[CampaignTaskSummary],
        *,
        default_slice_seconds: float,
        min_slice_seconds: float,
        remaining_wall_seconds: float | None,
    ) -> CampaignSchedulerDecision:
        self._waves += 1
        if remaining_wall_seconds is not None and remaining_wall_seconds <= 0.5:
            return self._fallback(
                summaries,
                default_slice_seconds=default_slice_seconds,
                warning="campaign wall deadline is too close for model planning",
            )
        if self._model_calls >= self.budget.max_decisions:
            return self._fallback(
                summaries,
                default_slice_seconds=default_slice_seconds,
                warning="scheduler model decision budget exhausted",
            )
        if (
            self._total_tokens >= self.budget.max_total_tokens
            or self._uncached_tokens >= self.budget.max_uncached_tokens
            or (
                self.budget.max_cost_usd is not None
                and self._cost_usd >= self.budget.max_cost_usd
            )
        ):
            return self._fallback(
                summaries,
                default_slice_seconds=default_slice_seconds,
                warning="scheduler model resource budget exhausted",
            )

        eligible = [item.entry_id for item in summaries]
        payload = {
            "campaign_id": self.campaign_id,
            "max_parallel": self.max_parallel,
            "default_slice_seconds": round(float(default_slice_seconds), 6),
            "min_slice_seconds": round(
                min(
                    max(0.05, float(min_slice_seconds)),
                    max(0.05, float(default_slice_seconds)),
                ),
                6,
            ),
            "remaining_wall_seconds": (
                round(max(0.0, float(remaining_wall_seconds)), 3)
                if remaining_wall_seconds is not None
                else None
            ),
            "eligible_task_ids": eligible,
            "tasks": [item.model_dump(mode="json") for item in summaries],
        }
        messages = [
            {
                "role": "system",
                "content": (
                    "You are the bounded scheduling director for a headless "
                    "multi-task competition campaign. You never solve the tasks, "
                    "call tools, change scope, permissions, models, executors or "
                    "budgets. The platform, not you, decides whether an eligible "
                    "budget-continuation candidate receives an extension and "
                    "enforces every aggregate/task ceiling. Decide the order of "
                    "the next fair wave, one shared slice duration, and optional "
                    "bounded continuation weights. Return only JSON with keys "
                    "order, slice_seconds, continuation_weights and reason. "
                    "Return a prioritized prefix of at most 8 eligible task IDs "
                    "in order; the platform appends every omitted eligible task "
                    "deterministically. Do not include unknown or duplicate IDs. "
                    "Prefer tasks with verified evidence progress, "
                    "official evaluator feedback, or cheap decisive verification; "
                    "temporarily deprioritize repeatedly rejected or stalled tasks "
                    "For continuation_eligible tasks, you may "
                    "return continuation_weights mapping task IDs to numbers in "
                    "[0.5, 1.5] to prioritize ordering or slice allocation. Those "
                    "weights never enlarge a budget increment. You cannot grant "
                    "or increase any final budget. verified_progress_gain, "
                    "productive_posterior, productive_uncertainty, official_progress, "
                    "normalized_cost_since_grant and priority_index are platform-owned "
                    "advisory facts; never alter or invent them. Tasks with "
                    "progress_signal_available=false must not be treated as proven "
                    "progressing. Do not infer hidden answers or use "
                    "benchmark identity, task titles or target names."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    payload,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ),
            },
        ]
        try:
            plan = plan_chat_invocation(
                provider=self.provider,
                provider_identity=self.provider_identity,
                model_identity=self.model_identity,
                messages=messages,
                maximum_completion_tokens=self.budget.max_output_tokens,
                cost_estimator=self.cost_estimator,
                remaining_budget=self._remaining_budget(),
            )
        except Exception as exc:  # noqa: BLE001 - scheduler failure is fallback-only
            return self._fallback(
                summaries,
                default_slice_seconds=default_slice_seconds,
                warning=(
                    "scheduler model budget rejected the call: "
                    f"{type(exc).__name__}"
                ),
            )

        self._model_calls += 1
        try:
            traced = provider_chat_with_trace(
                provider=self.provider,
                trace_recorder=self.trace_recorder,
                trace_context=(
                    self.trace_context.model_copy(
                        update={"step": max(0, self._waves - 1)}
                    )
                    if self.trace_context is not None
                    else None
                ),
                messages=messages,
                request_kwargs={
                    "temperature": 0,
                    "response_format": {"type": "json_object"},
                    "max_tokens": int(plan.get("max_tokens") or 0),
                },
                provider_identity=self.provider_identity,
                model_identity=self.model_identity,
                meter_usage=lambda result, provider, model: metered_usage(
                    getattr(result, "usage", {}),
                    provider_identity=provider,
                    model_identity=model,
                    cost_estimator=self.cost_estimator,
                    estimated_usage=plan.get("projected_usage"),
                ),
                metadata={"campaign_id": self.campaign_id},
            )
            result = traced.result
            usage = traced.usage
            self._last_trace_exchange_id = traced.exchange_id
            prompt_tokens = int(usage.get("prompt_tokens") or 0)
            completion_tokens = int(usage.get("completion_tokens") or 0)
            uncached_prompt = int(usage.get("uncached_prompt_tokens") or 0)
            self._total_tokens += max(0, prompt_tokens + completion_tokens)
            self._uncached_tokens += max(0, uncached_prompt + completion_tokens)
            if usage.get("usage_estimated") is True:
                self._usage_estimated_calls += 1
            elif prompt_tokens > 0 or completion_tokens > 0:
                self._usage_reported_calls += 1
            raw_cost = usage.get("estimated_cost_usd")
            if raw_cost is not None:
                self._cost_estimate_calls += 1
            if self.budget.max_cost_usd is not None and raw_cost is None:
                return self._fallback(
                    summaries,
                    default_slice_seconds=default_slice_seconds,
                    warning=(
                        "scheduler cost telemetry unavailable for capped decision"
                    ),
                )
            cost_usd = max(0.0, float(raw_cost or 0.0))
            self._cost_usd = round(self._cost_usd + cost_usd, 6)
            message = getattr(result, "message", {}) or {}
            content = (
                str(message.get("content") or "")
                if isinstance(message, Mapping)
                else ""
            )
            decoded = decode_json_object(
                content,
                label="scheduler model response",
            )
        except Exception as exc:  # noqa: BLE001 - invalid output is fallback-only
            return self._fallback(
                summaries,
                default_slice_seconds=default_slice_seconds,
                warning=f"scheduler model response rejected: {type(exc).__name__}",
            )

        raw_order = decoded.get("order")
        rejected: list[str] = []
        selected: list[str] = []
        if isinstance(raw_order, Sequence) and not isinstance(
            raw_order, (str, bytes)
        ):
            for raw in raw_order:
                entry_id = str(raw)
                if entry_id in eligible and entry_id not in selected:
                    selected.append(entry_id)
                elif entry_id not in rejected:
                    rejected.append(entry_id)
        elif raw_order is not None:
            rejected.append("<non-list-order>")
        if not selected:
            return self._fallback(
                summaries,
                default_slice_seconds=default_slice_seconds,
                warning="scheduler model returned no eligible task order",
            )
        for entry_id in eligible:
            if entry_id not in selected:
                selected.append(entry_id)
        slice_seconds, clamped = _bounded_slice(
            decoded.get("slice_seconds"),
            default_slice_seconds=default_slice_seconds,
            min_slice_seconds=min_slice_seconds,
        )
        continuation_weights: dict[str, float] = {}
        weight_warning = ""
        raw_weights = decoded.get("continuation_weights")
        if isinstance(raw_weights, Mapping):
            for raw_key, raw_value in raw_weights.items():
                weight_key = str(raw_key)
                if weight_key not in eligible:
                    if weight_key not in rejected:
                        rejected.append(weight_key)
                    continue
                if isinstance(raw_value, bool):
                    weight_warning = "scheduler ignored non-numeric continuation weight"
                    continue
                try:
                    parsed_weight = float(raw_value)
                except (TypeError, ValueError, OverflowError):
                    weight_warning = "scheduler ignored non-numeric continuation weight"
                    continue
                if not math.isfinite(parsed_weight):
                    weight_warning = "scheduler ignored non-finite continuation weight"
                    continue
                clamped_weight = min(1.5, max(0.5, parsed_weight))
                if abs(clamped_weight - parsed_weight) > 1e-9:
                    weight_warning = "scheduler continuation weight clamped to 0.5..1.5"
                continuation_weights[weight_key] = round(clamped_weight, 6)
        elif raw_weights is not None:
            weight_warning = "scheduler ignored non-object continuation_weights"
        warning = ""
        if rejected:
            warning = "scheduler ignored unknown or duplicate task ids"
        elif clamped:
            warning = "scheduler slice clamped to platform bounds"
        if weight_warning:
            warning = f"{warning}; {weight_warning}" if warning else weight_warning
        self._model_decisions += 1
        return CampaignSchedulerDecision(
            order=tuple(selected),
            slice_seconds=slice_seconds,
            reason=str(decoded.get("reason") or "")[:1000],
            source="model",
            rejected_order_entries=tuple(rejected),
            continuation_weights=continuation_weights,
            warning=warning,
            usage=self.usage(),
            trace_exchange_id=self._last_trace_exchange_id,
        )

    def usage(self) -> dict[str, Any]:
        return {
            "policy": self.policy,
            "provider": self.provider_identity,
            "model": self.model_identity,
            "scheduler_waves": self._waves,
            "model_calls": self._model_calls,
            "model_decisions": self._model_decisions,
            "fallback_decisions": self._fallback_decisions,
            "total_tokens": self._total_tokens,
            "uncached_tokens": self._uncached_tokens,
            "estimated_cost_usd": round(self._cost_usd, 6),
            "usage_reported_calls": self._usage_reported_calls,
            "usage_estimated_calls": self._usage_estimated_calls,
            "usage_unavailable_calls": max(
                0,
                self._model_calls
                - self._usage_reported_calls
                - self._usage_estimated_calls,
            ),
            "cost_estimate_calls": self._cost_estimate_calls,
            "cost_unavailable_calls": max(
                0,
                self._model_calls - self._cost_estimate_calls,
            ),
            "trace_exchange_id": self._last_trace_exchange_id,
            "limits": {
                "max_decisions": self.budget.max_decisions,
                "max_output_tokens": self.budget.max_output_tokens,
                "max_total_tokens": self.budget.max_total_tokens,
                "max_uncached_tokens": self.budget.max_uncached_tokens,
                "max_cost_usd": self.budget.max_cost_usd,
            },
        }

    def restore_usage(self, usage: Mapping[str, Any]) -> None:
        self._waves = max(0, int(usage.get("scheduler_waves") or 0))
        self._model_calls = max(0, int(usage.get("model_calls") or 0))
        self._model_decisions = max(0, int(usage.get("model_decisions") or 0))
        self._fallback_decisions = max(
            0, int(usage.get("fallback_decisions") or 0)
        )
        self._total_tokens = max(0, int(usage.get("total_tokens") or 0))
        self._uncached_tokens = max(
            0, int(usage.get("uncached_tokens") or 0)
        )
        self._usage_reported_calls = min(
            self._model_calls,
            max(0, int(usage.get("usage_reported_calls") or 0)),
        )
        self._usage_estimated_calls = min(
            self._model_calls - self._usage_reported_calls,
            max(0, int(usage.get("usage_estimated_calls") or 0)),
        )
        self._cost_estimate_calls = min(
            self._model_calls,
            max(0, int(usage.get("cost_estimate_calls") or 0)),
        )
        raw_cost = usage.get("estimated_cost_usd")
        if isinstance(raw_cost, (int, float)) and not isinstance(raw_cost, bool):
            self._cost_usd = round(max(0.0, float(raw_cost)), 6)


def build_model_campaign_scheduler(
    *,
    spec: CampaignSchedulerSpec,
    config: Mapping[str, Any],
    secrets: Mapping[str, str],
    campaign_id: str,
    task_count: int,
    max_parallel: int,
    require_cost_pricing: bool = False,
        trace_recorder: Any | None = None,
        trace_context: TraceInvocationContext | None = None,
) -> ModelCampaignScheduler:
    provider_type = str(config.get("type") or "openai_compatible")
    provider_identity = str(
        config.get("provider_name")
        or ("openai" if provider_type == "openai" else "openai_compatible")
    )
    model_identity = str(config.get("model") or "")
    require_cost = bool(require_cost_pricing or spec.max_cost_usd is not None)
    cost_estimator = portable_cost_estimator(
        config,
        require_known_price=require_cost,
    )
    budget = plan_scheduler_budget(
        spec,
        config,
        task_count=task_count,
        require_cost_pricing=require_cost,
    )
    provider = PortableOpenAIProvider(
        base_url=str(config.get("base_url") or ""),
        model=model_identity,
        provider_identity=provider_identity,
        api_path=str(config.get("api_path") or "/chat/completions"),
        api_key_env=str(config.get("api_key_env") or ""),
        api_key=(
            str(secrets.get(str(config.get("api_key_env") or "")) or "")
            or None
        ),
        headers=(
            dict(config.get("headers") or {})
            if isinstance(config.get("headers"), Mapping)
            else None
        ),
        timeout_seconds=float(spec.timeout_seconds),
    )
    return ModelCampaignScheduler(
        provider=provider,
        cost_estimator=cost_estimator,
        budget=budget,
        campaign_id=campaign_id,
        provider_identity=provider_identity,
        model_identity=model_identity,
        max_parallel=max_parallel,
        trace_recorder=trace_recorder,
        trace_context=trace_context,
    )


__all__ = [
    "SCHEDULER_DECISION_SCHEMA_VERSION",
    "CampaignScheduler",
    "CampaignSchedulerDecision",
    "CampaignSchedulerSpec",
    "CampaignTaskSummary",
    "ModelCampaignScheduler",
    "ProgressRoundRobinScheduler",
    "SchedulerBudgetPlan",
    "build_model_campaign_scheduler",
    "plan_scheduler_budget",
    "resolve_scheduler_provider",
]
