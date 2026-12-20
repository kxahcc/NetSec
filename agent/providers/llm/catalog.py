"""Provider-neutral model metadata and reasoning-capability helpers.

The installed LiteLLM package carries the maintained model cost and feature
metadata for hosted/local providers.  NetSec consumes that metadata instead of
keeping a second hand-written model table in the control plane or Web UI.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Mapping

from agent.providers.llm.litellm_provider import litellm_model_name, provider_key
from agent.providers.llm.reasoning import REASONING_EFFORT_LEVELS, normalize_reasoning_effort


_PROVIDER_TO_LITELLM_PROVIDERS: dict[str, tuple[str, ...]] = {
    "deepseek": ("deepseek",),
    "deepseek_official": ("deepseek",),
    "openai": ("openai",),
    "anthropic": ("anthropic",),
    "claude": ("anthropic",),
    "google": ("gemini",),
    "google_gemini": ("gemini",),
    "gemini": ("gemini",),
    "dashscope": ("dashscope",),
    "qwen": ("dashscope",),
    "qwen_dashscope": ("dashscope",),
    "alibaba_dashscope": ("dashscope",),
    "moonshot": ("moonshot",),
    "kimi": ("moonshot",),
    "zhipu": ("zhipu",),
    "glm": ("zhipu",),
    "doubao": ("volcengine", "volcengine_ai"),
    "doubao_ark": ("volcengine", "volcengine_ai"),
    "ark": ("volcengine", "volcengine_ai"),
    "volcengine": ("volcengine", "volcengine_ai"),
    "bytedance": ("volcengine", "volcengine_ai"),
    "groq": ("groq",),
    "mistral": ("mistral",),
    "xai": ("xai",),
    "grok": ("xai",),
    "openrouter": ("openrouter",),
    "siliconflow": ("siliconflow",),
    "together": ("together_ai",),
    "together_ai": ("together_ai",),
    "fireworks": ("fireworks_ai",),
    "fireworks_ai": ("fireworks_ai",),
    "perplexity": ("perplexity",),
    "azure": ("azure", "azure_ai"),
    "azure_openai": ("azure", "azure_ai"),
    "bedrock": ("bedrock", "bedrock_converse"),
    "aws_bedrock": ("bedrock", "bedrock_converse"),
    "replicate": ("replicate",),
    "cohere": ("cohere",),
    "vllm": ("hosted_vllm", "openai"),
    "lmstudio": ("lm_studio", "openai"),
    "ollama": ("ollama", "ollama_chat"),
    "local_ollama": ("ollama", "ollama_chat"),
}


def clear_model_catalog_cache() -> None:
    """Clear local metadata caches (used by tests and Live provider checks)."""

    _litellm_model_cost_items.cache_clear()
    _litellm_model_cost_index.cache_clear()


@lru_cache(maxsize=1)
def _litellm_model_cost_items() -> tuple[tuple[str, dict[str, Any]], ...]:
    try:
        import litellm  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - metadata must degrade gracefully
        return ()
    model_cost = getattr(litellm, "model_cost", None)
    if not isinstance(model_cost, Mapping):
        return ()
    items: list[tuple[str, dict[str, Any]]] = []
    for raw_name, raw_meta in model_cost.items():
        if not isinstance(raw_meta, Mapping):
            continue
        name = str(raw_name or "").strip()
        if not name or name.startswith("ft:"):
            continue
        mode = str(raw_meta.get("mode") or "chat").strip().lower()
        if mode and mode != "chat":
            continue
        items.append((name, dict(raw_meta)))
    return tuple(items)


@lru_cache(maxsize=1)
def _litellm_model_cost_index() -> dict[str, dict[str, Any]]:
    return {name: dict(meta) for name, meta in _litellm_model_cost_items()}


def _positive_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed > 0 else None


def _non_negative_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed >= 0 else None


def _per_million(value: Any) -> float | None:
    parsed = _non_negative_float(value)
    return round(parsed * 1_000_000, 9) if parsed is not None else None


def _metadata_models(provider: str) -> set[str]:
    normalized = provider_key(provider)
    names = set(_PROVIDER_TO_LITELLM_PROVIDERS.get(normalized, (normalized,)))
    if normalized.endswith("_compatible"):
        # Custom OpenAI-compatible endpoints have no provider-wide catalog;
        # operators type or live-probe their deployed model identifier.
        return set()
    return {item for item in names if item}


def _model_display_name(provider: str, litellm_key: str, meta: Mapping[str, Any]) -> str:
    normalized_provider = provider_key(provider)
    key = str(litellm_key or "").strip()
    prefix, separator, rest = key.partition("/")
    targets = _metadata_models(provider)
    if separator and prefix.lower() in targets:
        return rest
    if normalized_provider == "openai":
        return key
    if separator and prefix.lower() not in {"openai", "azure"}:
        return rest
    return key


def _normalized_metadata(
    provider: str,
    model: str,
    litellm_key: str,
    meta: Mapping[str, Any],
) -> dict[str, Any]:
    max_input = _positive_int(meta.get("max_input_tokens"))
    max_output = _positive_int(meta.get("max_output_tokens"))
    context_window = max_input or _positive_int(meta.get("max_tokens"))
    if context_window is None:
        context_window = _positive_int(meta.get("context_window"))

    def optional_bool(keys: tuple[str, ...]) -> bool | None:
        for key in keys:
            if key in meta and meta.get(key) is not None:
                return bool(meta.get(key))
        return None

    modalities = meta.get("supported_modalities")
    vision = optional_bool(("supports_vision",))
    if vision is None and isinstance(modalities, (list, tuple)):
        vision = "image" in {str(item).lower() for item in modalities}
    prompt_cache = optional_bool(("supports_prompt_caching", "supports_prompt_cache", "supports_cache_control"))
    reasoning = optional_bool(("supports_reasoning",))
    return {
        "provider": provider,
        "model": model,
        "litellm_model": litellm_model_name(provider, model) if model else litellm_key,
        "litellm_metadata_key": litellm_key,
        "context_window_tokens": context_window,
        "max_output_tokens": max_output,
        "supports_tool_calling": optional_bool(
            ("supports_function_calling", "supports_tool_calling", "supports_tools")
        ),
        "supports_json_mode": optional_bool(
            ("supports_response_schema", "supports_json_mode", "supports_json_object")
        ),
        "supports_streaming": optional_bool(
            ("supports_native_streaming", "supports_streaming")
        ),
        "supports_prompt_cache": prompt_cache,
        "supports_reasoning": reasoning,
        "supports_vision": vision,
        "input_cost_per_million": _per_million(meta.get("input_cost_per_token")),
        "output_cost_per_million": _per_million(meta.get("output_cost_per_token")),
        "cache_read_cost_per_million": _per_million(
            meta.get("cache_read_input_token_cost")
            if meta.get("cache_read_input_token_cost") is not None
            else meta.get("input_cost_per_token_cache_hit")
        ),
        "cache_write_cost_per_million": _per_million(
            meta.get("cache_creation_input_token_cost")
        ),
        "pricing_source": "litellm_model_cost",
        "metadata_source": str(meta.get("source") or "litellm_model_cost"),
        "notes": "",
    }


def _lookup_metadata(
    model_cost: Mapping[str, Mapping[str, Any]],
    provider: str,
    model: str,
) -> tuple[str, Mapping[str, Any]] | None:
    normalized_model = str(model or "").strip()
    if not normalized_model:
        return None
    candidates = [
        litellm_model_name(provider, normalized_model),
        normalized_model,
    ]
    if provider_key(provider).startswith("deepseek") and not normalized_model.startswith("deepseek/"):
        candidates.append(f"deepseek/{normalized_model}")
    if provider_key(provider) in {"openai"} and not normalized_model.startswith("openai/"):
        candidates.append(f"openai/{normalized_model}")
    if provider_key(provider) in {"anthropic", "claude"} and not normalized_model.startswith("anthropic/"):
        candidates.append(f"anthropic/{normalized_model}")
    if provider_key(provider) in {"gemini", "google", "google_gemini"} and not normalized_model.startswith("gemini/"):
        candidates.append(f"gemini/{normalized_model}")
    seen: set[str] = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        entry = model_cost.get(candidate)
        if isinstance(entry, Mapping):
            return candidate, entry
    return None


def litellm_model_metadata(provider: str, model: str) -> dict[str, Any] | None:
    """Return normalized LiteLLM metadata for one provider/model pair."""

    found = _lookup_metadata(_litellm_model_cost_index(), provider, model)
    if found is None:
        return None
    key, meta = found
    return _normalized_metadata(provider, str(model or "").strip() or key, key, meta)


def list_litellm_models(
    provider: str | None = None,
    *,
    query: str = "",
    limit: int = 200,
) -> tuple[dict[str, Any], ...]:
    """List chat models from the installed LiteLLM metadata catalog.

    The result is deduplicated by the operator-facing model id.  Custom
    ``*_compatible`` providers intentionally return an empty metadata list;
    their model ids are free-form and can be validated with a live probe.
    """

    normalized_query = str(query or "").strip().casefold()
    limit = max(1, int(limit))
    normalized_provider = provider_key(provider or "")
    target_providers = _metadata_models(normalized_provider) if normalized_provider else set()
    if normalized_provider and not target_providers:
        return ()

    by_model: dict[str, dict[str, Any]] = {}
    for key, meta in _litellm_model_cost_items():
        metadata_provider = provider_key(str(meta.get("litellm_provider") or ""))
        key_provider = provider_key(key.split("/", 1)[0]) if "/" in key else ""
        if normalized_provider:
            if metadata_provider not in target_providers and key_provider not in target_providers:
                continue
        else:
            if not metadata_provider and not key_provider:
                continue
        if normalized_provider:
            display = _model_display_name(normalized_provider, key, meta)
        else:
            display = key.split("/", 1)[1] if "/" in key else key
        if not display:
            continue
        if normalized_query and normalized_query not in display.casefold() and normalized_query not in key.casefold():
            continue
        entry = _normalized_metadata(
            normalized_provider or metadata_provider or "unknown",
            display,
            key,
            meta,
        )
        existing = by_model.get(display)
        # Prefer entries whose metadata provider matches the requested route,
        # then the canonical provider/model spelling used by LiteLLM.
        if existing is None or (
            metadata_provider in target_providers
            and existing.get("litellm_metadata_key") != litellm_model_name(normalized_provider, display)
        ):
            by_model[display] = entry

    def sort_key(item: dict[str, Any]) -> tuple[int, str]:
        model = str(item.get("model") or "").casefold()
        prefixed = str(item.get("litellm_model") or "").startswith(f"{normalized_provider}/")
        return (0 if prefixed else 1, model)

    return tuple(sorted(by_model.values(), key=sort_key)[:limit])


__all__ = [
    "REASONING_EFFORT_LEVELS",
    "clear_model_catalog_cache",
    "list_litellm_models",
    "litellm_model_metadata",
    "normalize_reasoning_effort",
]
