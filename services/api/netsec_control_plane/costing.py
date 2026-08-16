"""LLM cost estimation.

Pricing is sourced from LiteLLM's bundled model cost map (local data that
ships with the package and is refreshed by upgrading litellm), so current
per-model input/output/cache-hit rates are maintained without hand-editing a
table.  ``LITELLM_LOCAL_MODEL_COST_MAP=true`` is forced by the control plane
package so the optional remote refresh never blocks or times out at import.

For models LiteLLM does not know (or that carry no input/output price), the
reviewed baseline in configs/model-pricing.json is the fallback, with
runtime/config/model-pricing.json as an operator deep-merge override.
"""

from __future__ import annotations

import os
from typing import Any

os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "true")

from .external_policy import load_model_pricing  # noqa: E402
from agent.llm.litellm_provider import litellm_model_name, provider_key  # noqa: E402


def _rate(rates: dict[str, Any], key: str, default: float) -> float:
    # A present zero rate is meaningful (local/free providers); only fall back
    # when the key is missing or null.
    if isinstance(rates, dict) and key in rates and rates[key] is not None:
        try:
            return float(rates[key])
        except (TypeError, ValueError):
            return default
    return default


def _litellm_rates(provider: str, model: str) -> dict[str, Any] | None:
    """Return per-1M-token rates from LiteLLM's bundled map when available."""
    try:
        import litellm
    except Exception:  # noqa: BLE001 - pricing must degrade gracefully
        return None
    cost_map = getattr(litellm, "model_cost", None)
    if not isinstance(cost_map, dict):
        return None
    model_key = str(model or "").strip().lower()
    candidates: list[str] = []
    try:
        candidates.append(str(litellm_model_name(provider, model) or "").lower())
    except Exception:  # noqa: BLE001
        pass
    if model_key:
        candidates.append(model_key)
    pk = provider_key(provider)
    if pk:
        candidates.append(f"{pk}/{model_key}")
    aliases = {
        "deepseek_official": "deepseek",
        "google_gemini": "google",
        "gemini": "google",
        "claude": "anthropic",
    }
    alias_pk = aliases.get(pk)
    if alias_pk and model_key:
        candidates.append(f"{alias_pk}/{model_key}")
    for candidate in candidates:
        entry = cost_map.get(candidate)
        if not isinstance(entry, dict):
            continue
        input_cost = entry.get("input_cost_per_token")
        output_cost = entry.get("output_cost_per_token")
        if input_cost is None or output_cost is None:
            continue
        cache_cost = entry.get("cache_read_input_token_cost")
        return {
            "input": float(input_cost) * 1_000_000,
            "output": float(output_cost) * 1_000_000,
            "cache_hit": float(cache_cost) * 1_000_000 if cache_cost is not None else None,
        }
    return None


def _layered_rates(default: dict[str, Any], family: dict[str, Any], model: dict[str, Any] | None = None) -> dict[str, Any]:
    """Merge rate layers with precedence model entry > provider family > default.

    Catalog entries may be curated for the Web picker without per-model prices
    (e.g. ``{"status": "current"}``); in that case the provider family or the
    document default supplies the missing rates instead of silently using the
    document default for everything.
    """
    merged: dict[str, Any] = {}
    for layer in (default, family, model):
        if isinstance(layer, dict):
            merged.update(layer)
    return merged


def _config_rates(
    pricing: dict[str, Any],
    provider: str,
    model: str,
) -> tuple[dict[str, Any], bool]:
    models = pricing.get("models") if isinstance(pricing.get("models"), dict) else {}
    families = pricing.get("provider_family") if isinstance(pricing.get("provider_family"), dict) else {}
    default = pricing.get("default") if isinstance(pricing.get("default"), dict) else {}

    provider_key_l = str(provider or "").strip().lower()
    model_key = str(model or "").strip().lower()
    route_key = f"{provider_key_l}/{model_key}"

    # Catalog keys are operator-authored and may use mixed case; match
    # case-insensitively so deepseek-ai/DeepSeek-V3 and similar names resolve.
    models_lower = {str(key).lower(): value for key, value in models.items()}

    family: dict[str, Any] = {}
    for key, candidate in families.items():
        if key == provider_key_l or (key and key in provider_key_l):
            family = candidate
            break

    if route_key in models_lower:
        return _layered_rates(default, family, models_lower[route_key]), True
    if model_key in models_lower:
        return _layered_rates(default, family, models_lower[model_key]), True
    for key, candidate in models_lower.items():
        if key.startswith(route_key + ":") or key.startswith(model_key + ":"):
            return _layered_rates(default, family, candidate), True
    if family:
        return _layered_rates(default, family), False
    return default, False


def estimate_llm_cost(
    provider: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    cached_tokens: int = 0,
) -> float:
    """Estimate USD cost for one model call.

    Precedence: LiteLLM bundled price map -> reviewed config models ->
    provider family -> document default.  Prompt tokens are split into cached
    and uncached parts when usage reports a cache hit.
    """
    pricing = load_model_pricing()
    litellm_rates = _litellm_rates(provider, model)
    config_rates, _exact = _config_rates(pricing, provider, model)

    if litellm_rates is not None:
        if litellm_rates.get("cache_hit") is None:
            litellm_rates["cache_hit"] = _rate(config_rates, "cache_hit", _rate(pricing.get("default") or {}, "cache_hit", 0.0))
        rates = litellm_rates
    else:
        rates = config_rates

    default = pricing.get("default") if isinstance(pricing.get("default"), dict) else {}
    input_rate = _rate(rates, "input", _rate(default, "input", 1.0))
    output_rate = _rate(rates, "output", _rate(default, "output", 3.0))
    cache_rate = _rate(rates, "cache_hit", _rate(default, "cache_hit", 0.0))

    prompt = max(0, int(prompt_tokens or 0))
    completion = max(0, int(completion_tokens or 0))
    cached = max(0, min(int(cached_tokens or 0), prompt))
    uncached = prompt - cached

    cost = (
        uncached * input_rate
        + cached * cache_rate
        + completion * output_rate
    ) / 1_000_000
    return round(cost, 6)
