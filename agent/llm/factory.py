from __future__ import annotations

from agent.core.models import LLMConfig
from agent.llm.deepseek import DeepSeekProvider
from agent.llm.openai_compatible import OpenAICompatibleProvider
from agent.llm.ollama import OllamaProvider
from agent.llm.recorded import RecordedReplayProvider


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
    if provider in {"recorded", "recorded_replay", "replay", "fixture"}:
        replay_path = config.base_url or config.api_path
        if not replay_path:
            raise ValueError("Recorded replay provider requires fixture path in base_url or api_path")
        return RecordedReplayProvider(replay_path)
    raise ValueError(f"Unsupported LLM provider: {config.provider}")
