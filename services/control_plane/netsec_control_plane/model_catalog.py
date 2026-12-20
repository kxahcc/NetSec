"""Runtime V3 model catalog API projection.

Model feature and price metadata comes from the installed LiteLLM package and
the reviewed local pricing overrides.  The control plane does not maintain a
second handwritten list of current model ids; the Web UI consumes this API and
still permits free-form model ids for brand-new/custom deployments.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agent.providers.llm.catalog import (
    REASONING_EFFORT_LEVELS,
    list_litellm_models,
    litellm_model_metadata,
)
from agent.providers.llm.litellm_provider import litellm_model_name, provider_key

from .model_pricing import load_model_pricing


MODEL_CATALOG_SCHEMA_VERSION = "netsec.runtime_v3_model_catalog/1"


class ModelCatalogEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str
    model: str
    litellm_model: str
    context_window_tokens: int | None = None
    max_output_tokens: int | None = None
    supports_tool_calling: bool | None = None
    supports_json_mode: bool | None = None
    supports_streaming: bool | None = None
    supports_prompt_cache: bool | None = None
    supports_reasoning: bool | None = None
    supports_vision: bool | None = None
    input_cost_per_million: float | None = None
    output_cost_per_million: float | None = None
    cache_read_cost_per_million: float | None = None
    cache_write_cost_per_million: float | None = None
    pricing_source: str = "unknown"
    metadata_source: str = "unknown"
    reasoning_effort_options: tuple[str, ...] = Field(default_factory=tuple)
    status: str = "current"
    notes: str = ""


class ModelCatalogResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = MODEL_CATALOG_SCHEMA_VERSION
    litellm_available: bool
    provider: str = ""
    query: str = ""
    total: int = Field(default=0, ge=0)
    models: tuple[ModelCatalogEntry, ...] = Field(default_factory=tuple)
    reasoning_effort_options: tuple[str, ...] = REASONING_EFFORT_LEVELS


def _provider_matches_model(provider: str, model: str) -> bool:
    p = provider_key(provider)
    name = str(model or "").strip().lower()
    if not name:
        return False
    if p.startswith("deepseek"):
        return name.startswith("deepseek") and not name.startswith("deepseek-ai/")
    if p == "openai":
        return name.startswith("gpt") or name.startswith("o") or name.startswith("computer-use")
    if p in {"anthropic", "claude"}:
        return name.startswith("claude")
    if p in {"gemini", "google", "google_gemini"}:
        return name.startswith("gemini")
    if p in {"dashscope", "qwen", "qwen_dashscope", "alibaba_dashscope"}:
        return name.startswith("qwen")
    if p in {"moonshot", "kimi"}:
        return name.startswith("kimi") or name.startswith("moonshot")
    if p in {"zhipu", "glm"}:
        return name.startswith("glm")
    if p in {"xai", "grok"}:
        return name.startswith("grok")
    if p in {"doubao", "doubao_ark", "ark", "volcengine", "bytedance"}:
        return name.startswith("doubao")
    if p in {"siliconflow", "openrouter", "together", "together_ai", "fireworks", "fireworks_ai"}:
        return True
    if p in {"openai_compatible", "vllm", "lmstudio", "ollama", "local", "local_ollama"}:
        return True
    return True


def _fallback_prices(provider: str, model: str, pricing: dict[str, Any]) -> dict[str, Any]:
    families = pricing.get("provider_family") if isinstance(pricing.get("provider_family"), dict) else {}
    family = families.get(provider) or families.get(provider_key(provider)) or {}
    if not family and provider.lower().startswith("deepseek"):
        family = families.get("deepseek") or families.get("deepseek_official") or {}
    if not isinstance(family, dict):
        family = {}
    # Only use explicit reviewed model entries for a fallback display; family
    # defaults are too coarse to present as a model's real published rate.
    del model
    return (
        {str(key): float(value) for key, value in family.items() if isinstance(value, (int, float))}
        if family
        else {}
    )


def _apply_operator_pricing(
    entry: dict[str, Any],
    pricing: dict[str, Any],
) -> ModelCatalogEntry:
    raw_models = pricing.get("models") if isinstance(pricing.get("models"), dict) else {}
    raw = raw_models.get(str(entry.get("model") or ""))
    if not isinstance(raw, dict):
        return ModelCatalogEntry(**entry)
    merged = dict(entry)
    merged["input_cost_per_million"] = _optional_float(raw.get("input"), merged.get("input_cost_per_million"))
    merged["output_cost_per_million"] = _optional_float(raw.get("output"), merged.get("output_cost_per_million"))
    cache_hit = _optional_float(raw.get("cache_hit"), merged.get("cache_read_cost_per_million"))
    merged["cache_read_cost_per_million"] = cache_hit
    merged["pricing_source"] = "operator_model_pricing"
    if raw.get("context_window_tokens") is not None:
        merged["context_window_tokens"] = _positive_int(raw.get("context_window_tokens"))
    if raw.get("max_output_tokens") is not None:
        merged["max_output_tokens"] = _positive_int(raw.get("max_output_tokens"))
    if raw.get("supports_reasoning") is not None:
        merged["supports_reasoning"] = bool(raw.get("supports_reasoning"))
    merged["status"] = str(raw.get("status") or merged.get("status") or "current")
    merged["notes"] = str(raw.get("note") or merged.get("notes") or "")
    return ModelCatalogEntry(**merged)


def _optional_float(value: Any, fallback: Any) -> float | None:
    if value is None:
        try:
            return float(fallback) if fallback is not None else None
        except (TypeError, ValueError):
            return None
    try:
        return round(float(value), 9)
    except (TypeError, ValueError, OverflowError):
        return None


def _positive_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed > 0 else None


def _entry_from_operator_pricing(
    provider: str,
    model: str,
    raw: dict[str, Any],
    pricing: dict[str, Any],
) -> dict[str, Any]:
    fallback = _fallback_prices(provider, model, pricing)
    return {
        "provider": provider,
        "model": model,
        "litellm_model": litellm_model_name(provider, model),
        "context_window_tokens": _positive_int(raw.get("context_window_tokens")),
        "max_output_tokens": _positive_int(raw.get("max_output_tokens")),
        "supports_tool_calling": (
            bool(raw.get("supports_tool_calling"))
            if raw.get("supports_tool_calling") is not None
            else None
        ),
        "supports_json_mode": (
            bool(raw.get("supports_json_mode"))
            if raw.get("supports_json_mode") is not None
            else None
        ),
        "supports_streaming": (
            bool(raw.get("supports_streaming"))
            if raw.get("supports_streaming") is not None
            else None
        ),
        "supports_prompt_cache": (
            bool(raw.get("supports_prompt_cache"))
            if raw.get("supports_prompt_cache") is not None
            else None
        ),
        "supports_reasoning": (
            bool(raw.get("supports_reasoning"))
            if raw.get("supports_reasoning") is not None
            else None
        ),
        "supports_vision": (
            bool(raw.get("supports_vision"))
            if raw.get("supports_vision") is not None
            else None
        ),
        "input_cost_per_million": _optional_float(raw.get("input"), fallback.get("input")),
        "output_cost_per_million": _optional_float(raw.get("output"), fallback.get("output")),
        "cache_read_cost_per_million": _optional_float(raw.get("cache_hit"), fallback.get("cache_hit")),
        "cache_write_cost_per_million": None,
        "pricing_source": "operator_model_pricing",
        "metadata_source": "netsec_operator_override" if not raw.get("context_window_tokens") else "netsec_operator_override",
        "reasoning_effort_options": REASONING_EFFORT_LEVELS if raw.get("supports_reasoning") else (),
        "status": str(raw.get("status") or "current"),
        "notes": str(raw.get("note") or ""),
    }


def model_catalog(
    provider: str | None = None,
    *,
    query: str = "",
    limit: int = 200,
    include_legacy: bool = False,
) -> ModelCatalogResponse:
    provider_value = str(provider or "").strip()
    query_value = str(query or "").strip()
    pricing = load_model_pricing()
    entries: dict[str, dict[str, Any]] = {}
    for item in list_litellm_models(
        provider_value or None,
        query=query_value,
        limit=max(1, min(int(limit), 1000)),
    ):
        model = str(item.get("model") or "").strip()
        if not model:
            continue
        provider_route = provider_value or str(item.get("provider") or "")
        normalized = dict(item)
        normalized.pop("litellm_metadata_key", None)
        normalized["provider"] = provider_route
        normalized["litellm_model"] = litellm_model_name(provider_route, model)
        normalized["reasoning_effort_options"] = (
            REASONING_EFFORT_LEVELS if normalized.get("supports_reasoning") else ()
        )
        entries[model] = normalized

    if provider_value:
        raw_models = pricing.get("models") if isinstance(pricing.get("models"), dict) else {}
        custom_provider = provider_key(provider_value) in {
            "openai_compatible",
            "vllm",
            "lmstudio",
            "ollama",
            "local",
            "local_ollama",
        }
        candidates = (
            {query_value: raw_models[query_value]}
            if custom_provider and query_value and query_value in raw_models
            else {}
            if custom_provider
            else raw_models
        )
        for model, raw in candidates.items():
            if not isinstance(raw, dict):
                continue
            if not _provider_matches_model(provider_value, str(model)):
                continue
            if query_value and query_value.casefold() not in str(model).casefold():
                continue
            if not include_legacy and str(raw.get("status") or "current") != "current":
                continue
            if str(model) not in entries:
                entries[str(model)] = _entry_from_operator_pricing(
                    provider_value,
                    str(model),
                    raw,
                    pricing,
                )

    projected: list[ModelCatalogEntry] = []
    for model in sorted(entries):
        entry = _apply_operator_pricing(entries[model], pricing)
        if not include_legacy and entry.status != "current":
            continue
        projected.append(entry)
        if len(projected) >= max(1, int(limit)):
            break

    try:
        import litellm  # noqa: F401

        available = True
    except Exception:  # noqa: BLE001
        available = False
    return ModelCatalogResponse(
        litellm_available=available,
        provider=provider_value,
        query=query_value,
        total=len(projected),
        models=tuple(projected),
    )


def model_catalog_entry(
    provider: str,
    model: str,
    *,
    include_legacy: bool = True,
) -> ModelCatalogEntry | None:
    """Look up one exact provider/model entry without scanning a large list."""

    provider_value = str(provider or "").strip()
    model_value = str(model or "").strip()
    if not provider_value or not model_value:
        return None
    pricing = load_model_pricing()
    raw_models = pricing.get("models") if isinstance(pricing.get("models"), dict) else {}
    raw_override = raw_models.get(model_value)
    if isinstance(raw_override, dict) and (
        include_legacy or str(raw_override.get("status") or "current") == "current"
    ):
        if _provider_matches_model(provider_value, model_value):
            return _apply_operator_pricing(
                _entry_from_operator_pricing(
                    provider_value,
                    model_value,
                    raw_override,
                    pricing,
                ),
                pricing,
            )
    metadata = litellm_model_metadata(provider_value, model_value)
    if metadata is None:
        return None
    normalized = dict(metadata)
    normalized.pop("litellm_metadata_key", None)
    normalized["provider"] = provider_value
    normalized["litellm_model"] = litellm_model_name(provider_value, model_value)
    normalized["reasoning_effort_options"] = (
        REASONING_EFFORT_LEVELS if normalized.get("supports_reasoning") else ()
    )
    return _apply_operator_pricing(normalized, pricing)


__all__ = [
    "MODEL_CATALOG_SCHEMA_VERSION",
    "ModelCatalogEntry",
    "ModelCatalogResponse",
    "model_catalog",
    "model_catalog_entry",
]
