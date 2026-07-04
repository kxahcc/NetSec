from __future__ import annotations

from agent.core.models import LLMConfig
from agent.llm.deepseek import DeepSeekProvider
from agent.llm.factory import build_provider
from agent.llm.ollama import OllamaProvider


def test_provider_factory_switches_by_name() -> None:
    deepseek = build_provider(
        LLMConfig(
            provider="deepseek_official",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-pro",
            auth_env="DEEPSEEK_API_KEY",
        )
    )
    ollama = build_provider(
        LLMConfig(
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            api_path="/api/chat",
            model="DeepHat-V1-7B",
            auth_env="IGNORED",
        )
    )

    assert isinstance(deepseek, DeepSeekProvider)
    assert isinstance(ollama, OllamaProvider)
