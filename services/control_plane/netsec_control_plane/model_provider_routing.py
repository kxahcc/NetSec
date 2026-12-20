"""Low-level provider backend selection shared by model configuration modules."""

from __future__ import annotations

import importlib.util

from agent.providers.llm.litellm_provider import (
    provider_key,
    provider_prefers_direct_client,
)


def litellm_available() -> bool:
    return importlib.util.find_spec("litellm") is not None


def resolve_provider_backend(
    *,
    provider: str,
    backend: str | None,
    litellm_installed: bool | None = None,
) -> str:
    normalized_backend = provider_key(backend or "auto")
    normalized_provider = provider_key(provider)
    if normalized_provider in {"recorded", "recorded_replay", "replay", "fixture"}:
        return "recorded_replay"
    if normalized_backend in {"litellm", "litellm_chat"}:
        return "litellm"
    if normalized_backend == "openai_compatible":
        return "openai_compatible"
    if normalized_backend == "ollama":
        return "ollama"
    if normalized_backend not in {"", "auto"}:
        return normalized_backend
    available = litellm_available() if litellm_installed is None else bool(litellm_installed)
    if available:
        return "litellm"
    if provider_prefers_direct_client(normalized_provider):
        if normalized_provider.startswith("ollama") or normalized_provider in {"local", "deephat"}:
            return "ollama"
        return "openai_compatible"
    if normalized_provider.startswith("ollama") or normalized_provider in {"local", "deephat"}:
        return "ollama"
    return "openai_compatible"


__all__ = ["litellm_available", "resolve_provider_backend"]
