from __future__ import annotations

from agent.core.models import LLMConfig
from agent.llm.deepseek import DeepSeekProvider
from agent.llm.factory import build_provider
from agent.llm.fallback import FallbackLLMProvider, LLMFallbackExhaustedError, LLMRoute, llm_route_metadata
from agent.llm.ollama import OllamaProvider
from agent.llm.base import LLMResult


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


class _FailingProvider:
    def chat(self, messages, tools=None, temperature=0.2, tool_choice="auto"):
        raise RuntimeError("LLM API HTTP 503: transient upstream error")


class _SuccessfulProvider:
    def chat(self, messages, tools=None, temperature=0.2, tool_choice="auto"):
        return LLMResult(
            raw={"id": "ok"},
            message={"role": "assistant", "content": "ok"},
            tool_calls=(),
            usage={"total_tokens": 9},
        )


def test_fallback_provider_routes_after_primary_failure() -> None:
    provider = FallbackLLMProvider(
        [
            LLMRoute(
                label="primary",
                provider_name="deepseek_official",
                model="deepseek-v4-pro",
                source="test",
                provider=_FailingProvider(),
            ),
            LLMRoute(
                label="fallback_1",
                provider_name="ollama",
                model="DeepHat-V1-7B",
                source="test",
                provider=_SuccessfulProvider(),
            ),
        ]
    )

    result = provider.chat(messages=[{"role": "user", "content": "hi"}])

    assert result.message["content"] == "ok"
    assert result.usage["total_tokens"] == 9
    route = llm_route_metadata(result)
    assert route["label"] == "fallback_1"
    assert route["fallback_used"] is True
    assert route["failures"][0]["provider"] == "deepseek_official"


def test_fallback_provider_reports_exhausted_routes() -> None:
    provider = FallbackLLMProvider(
        [
            LLMRoute(
                label="primary",
                provider_name="deepseek_official",
                model="deepseek-v4-pro",
                source="test",
                provider=_FailingProvider(),
            ),
            LLMRoute(
                label="fallback_1",
                provider_name="ollama",
                model="DeepHat-V1-7B",
                source="test",
                provider=_SuccessfulProvider(),
                configured=False,
            ),
        ]
    )

    try:
        provider.chat(messages=[{"role": "user", "content": "hi"}])
    except LLMFallbackExhaustedError as exc:
        assert exc.failures[0]["provider"] == "deepseek_official"
        assert exc.failures[1]["status"] == "skipped_unconfigured"
        assert exc.last_error is not None
    else:  # pragma: no cover - defensive clarity
        raise AssertionError("expected fallback exhaustion")
