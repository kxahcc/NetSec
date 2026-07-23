from __future__ import annotations

from agent.core.models import LLMConfig
from agent.llm.deepseek import DeepSeekProvider
from agent.llm.openai_compatible import OpenAICompatibleProvider
from agent.llm.ollama import OllamaProvider


def build_provider(config: LLMConfig):
    provider = config.provider.lower()
    if provider.startswith("deepseek"):
        return DeepSeekProvider(config)
    if provider in {
        "openai",
        "openai_compatible",
        "openrouter",
        "siliconflow",
        "volcengine",
        "dashscope",
        "vllm",
        "lmstudio",
    } or provider.endswith("_compatible"):
        return OpenAICompatibleProvider(config)
    if provider.startswith("ollama"):
        return OllamaProvider(config)
    if provider in {"local", "deephat"}:
        return OllamaProvider(config)
    raise ValueError(f"Unsupported LLM provider: {config.provider}")
