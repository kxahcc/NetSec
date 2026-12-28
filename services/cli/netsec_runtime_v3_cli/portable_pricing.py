"""Cost estimators for the portable OpenAI-compatible provider."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agent.providers.model_pricing import (
    estimate_reviewed_cost,
    load_model_pricing,
    resolved_reviewed_rates,
)


def _cost_rate(value: Any, *, label: str, required: bool) -> float | None:
    if value is None:
        if required:
            raise ValueError(f"provider.pricing.{label} is required")
        return None
    if isinstance(value, bool):
        raise ValueError(f"provider.pricing.{label} must be a non-negative number")
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(
            f"provider.pricing.{label} must be a non-negative number"
        ) from exc
    if not (parsed >= 0 and parsed == parsed and parsed != float("inf")):
        raise ValueError(
            f"provider.pricing.{label} must be a finite non-negative number"
        )
    return parsed


def portable_cost_estimator(
    config: Mapping[str, Any],
    *,
    require_known_price: bool = False,
):
    """Return a cost estimator for the portable OpenAI-compatible provider."""

    provider_type = str(config.get("type") or "openai_compatible")
    provider_name = str(
        config.get("provider_name")
        or ("openai" if provider_type == "openai" else "openai_compatible")
    )
    model_name = str(config.get("model") or "")
    raw_pricing = config.get("pricing")
    if isinstance(raw_pricing, Mapping):
        input_rate = _cost_rate(
            raw_pricing.get("input_usd_per_million"),
            label="input_usd_per_million",
            required=True,
        )
        output_rate = _cost_rate(
            raw_pricing.get("output_usd_per_million"),
            label="output_usd_per_million",
            required=True,
        )
        cached_rate = _cost_rate(
            raw_pricing.get("cached_input_usd_per_million"),
            label="cached_input_usd_per_million",
            required=False,
        )
        assert input_rate is not None and output_rate is not None
        if cached_rate is None:
            cached_rate = input_rate

        def explicit_estimate(
            _provider: str,
            _model: str,
            prompt_tokens: int,
            completion_tokens: int,
            cached_tokens: int,
        ) -> float:
            prompt = max(0, int(prompt_tokens or 0))
            completion = max(0, int(completion_tokens or 0))
            cached = min(prompt, max(0, int(cached_tokens or 0)))
            return round(
                (
                    (prompt - cached) * input_rate
                    + cached * cached_rate
                    + completion * output_rate
                )
                / 1_000_000,
                6,
            )

        return explicit_estimate

    if raw_pricing is not None:
        raise ValueError("provider.pricing must be a mapping when provided")

    pricing = load_model_pricing()
    _rates, source = resolved_reviewed_rates(
        provider_name,
        model_name,
        pricing=pricing,
    )
    has_known_price = source == "model" or (
        source == "provider_family" and provider_name != "openai_compatible"
    )
    if require_known_price and not has_known_price:
        raise ValueError(
            "max_cost_usd requires provider.pricing or a reviewed price for "
            f"provider={provider_name!r}, model={model_name!r}"
        )

    def reviewed_estimate(
        provider: str,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        cached_tokens: int,
    ) -> float:
        return estimate_reviewed_cost(
            provider,
            model,
            prompt_tokens,
            completion_tokens,
            cached_tokens,
            pricing=pricing,
        )

    return reviewed_estimate


__all__ = ["portable_cost_estimator"]
