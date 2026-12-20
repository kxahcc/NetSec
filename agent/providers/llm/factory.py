from __future__ import annotations

from agent.providers.llm.config import LLMConfig
from agent.providers.llm.litellm_provider import (
    LiteLLMProvider,
    provider_key,
    provider_prefers_direct_client,
    provider_requires_litellm,
)
from agent.providers.llm.openai_compatible import OpenAICompatibleProvider
from agent.providers.llm.ollama import OllamaProvider
from agent.providers.llm.recorded import RecordedReplayProvider


def build_provider(config: LLMConfig):
    backend = provider_key(getattr(config, "backend", "auto"))
    provider = provider_key(config.provider)
    if backend in {"recorded", "recorded_replay", "replay", "fixture"}:
        replay_path = config.base_url or config.api_path
        if not replay_path:
            raise ValueError("Recorded replay backend requires fixture path in base_url or api_path")
        return RecordedReplayProvider(replay_path)
    if provider.startswith("deepseek"):
        if _use_litellm_backend(backend, provider=provider):
            return LiteLLMProvider(config)
        # DeepSeek is an OpenAI-compatible endpoint; the non-LiteLLM fallback
        # uses the shared compatible client instead of a vendor-specific one.
        return OpenAICompatibleProvider(config)
    if provider in {
        "openai",
        "azure",
        "azure_openai",
        "anthropic",
        "claude",
        "google",
        "google_gemini",
        "gemini",
        "qwen",
        "qwen_dashscope",
        "dashscope",
        "alibaba_dashscope",
        "moonshot",
        "kimi",
        "zhipu",
        "glm",
        "openai_compatible",
        "openrouter",
        "siliconflow",
        "volcengine",
        "doubao",
        "doubao_ark",
        "ark",
        "bytedance",
        "groq",
        "mistral",
        "cohere",
        "together",
        "together_ai",
        "fireworks",
        "fireworks_ai",
        "xai",
        "grok",
        "bedrock",
        "aws_bedrock",
        "replicate",
        "perplexity",
        "vllm",
        "lmstudio",
    } or provider.endswith("_compatible"):
        if _use_litellm_backend(backend, provider=provider):
            return LiteLLMProvider(config)
        return OpenAICompatibleProvider(config)
    if provider.startswith("ollama"):
        if _use_litellm_backend(backend, provider=provider):
            return LiteLLMProvider(config)
        return OllamaProvider(config)
    if provider in {"local", "deephat"}:
        return OllamaProvider(config)
    if provider in {"recorded", "recorded_replay", "replay", "fixture"}:
        replay_path = config.base_url or config.api_path
        if not replay_path:
            raise ValueError("Recorded replay provider requires fixture path in base_url or api_path")
        return RecordedReplayProvider(replay_path)
    raise ValueError(f"Unsupported LLM provider: {config.provider}")


def _use_litellm_backend(backend: str, *, provider: str) -> bool:
    if backend in {"litellm", "litellm_chat"}:
        return True
    if backend in {"openai_compatible", "ollama"}:
        return False
    if backend in {"", "auto"}:
        # LiteLLM is the canonical provider transport and model catalog.  The
        # package is configured for the local cost map and telemetry-off in
        # litellm_provider.py, so it stays usable on restricted networks.
        try:
            import litellm  # noqa: F401
        except ImportError:
            return False
        return True
    return False
