"""Model-name normalization between the operator's route and the vendor endpoint.

The console lets an operator write ``zhipu/glm-5.3-flash`` in the model field: the prefix
names the *route*, not part of the vendor's model id.  Zhipu's own endpoint expects the
bare ``glm-5.3-flash``; a gateway such as SiliconFlow expects its own namespaced ids
(``deepseek-ai/DeepSeek-V3``), so those prefixes must be preserved.  This module is the
one place that distinction lives.
"""

from __future__ import annotations


def provider_key(provider: str) -> str:
    return str(provider or "").strip().lower().replace("-", "_")


#: Providers whose OpenAI-compatible streaming API accepts
#: ``stream_options.include_usage``.  Providers are added only after their
#: endpoint has been verified to accept the field; unsolicited usage returned in
#: the stream is still parsed for every provider.
_STREAM_USAGE_PROVIDERS = frozenset(
    {
        "openai",
        "deepseek",
        "deepseek_official",
        "openrouter",
        "siliconflow",
        "vllm",
        "lmstudio",
    }
)


def provider_supports_stream_usage(provider: str) -> bool:
    return provider_key(provider) in _STREAM_USAGE_PROVIDERS


#: Route prefixes that belong to the console's route vocabulary, not the vendor's model id.
#: Stripping them is safe only for providers whose API takes the bare model name.
_OWN_ROUTE_PREFIXES: dict[str, tuple[str, ...]] = {
    "zhipu": ("zhipu", "glm"),
    "glm": ("zhipu", "glm"),
}


def bare_model_name(provider: str, model: str) -> str:
    """The model id the provider's own endpoint expects.

    ``zhipu/glm-5.3-flash`` and ``glm-5.3-flash`` are the same model on Zhipu's endpoint;
    the first spelling is the operator naming the route, the second is what the API takes.
    Providers whose model ids legitimately contain a slash (gateways) are returned
    unchanged.
    """

    text = str(model or "").strip()
    if not text:
        return text
    prefixes = _OWN_ROUTE_PREFIXES.get(provider_key(provider), ())
    lowered = text.lower()
    for prefix in prefixes:
        if lowered.startswith(f"{prefix}/"):
            return text[len(prefix) + 1 :].strip()
    return text
