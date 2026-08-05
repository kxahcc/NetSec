from __future__ import annotations

from agent.core.models import LLMConfig
from agent.llm.litellm_provider import (
    LiteLLMProvider,
    provider_key,
    provider_prefers_direct_client,
    provider_requires_litellm,
)
from agent.llm.openai_compatible import OpenAICompatibleProvider
from agent.llm.ollama import OllamaProvider
from agent.llm.recorded import RecordedReplayProvider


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
    if backend in {"legacy", "legacy_openai_compatible", "openai_compatible", "deepseek_legacy", "ollama", "ollama_legacy"}:
        return False
    if backend in {"", "auto"}:
        # Auto now prefers the built-in direct client for OpenAI-compatible
        # endpoints so restricted Kali networks never depend on LiteLLM's
        # external cost-map/telemetry fetches.  Only providers whose wire
        # protocol is not OpenAI-shaped (or unknown ones, conservatively)
        # route through LiteLLM.
        if provider_prefers_direct_client(provider):
            return False
        if provider_requires_litellm(provider):
            try:
                import litellm  # noqa: F401
            except ImportError:
                return False
            return True
        try:
            import litellm  # noqa: F401
        except ImportError:
            return False
        return True
    return False
