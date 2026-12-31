from __future__ import annotations

import sys
import socket
import urllib.error
from types import SimpleNamespace

import pytest

from agent.providers.llm.config import LLMConfig
from agent.providers.llm.factory import build_provider
from agent.providers.llm.fallback import FallbackLLMProvider, LLMFallbackExhaustedError, LLMRoute, llm_route_metadata
from agent.providers.llm.litellm_provider import (
    LiteLLMProvider,
    litellm_api_base,
    litellm_custom_provider,
    litellm_model_name,
)
from agent.providers.llm.model_names import bare_model_name
from agent.providers.llm.ollama import OllamaProvider
from agent.providers.llm.openai_compatible import OpenAICompatibleProvider
from agent.providers.llm.recorded import RecordedReplayProvider
from agent.providers.llm.base import LLMResult, extract_usage


def test_provider_factory_switches_by_name() -> None:
    deepseek = build_provider(
        LLMConfig(
            provider="deepseek_official",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-pro",
            auth_env="DEEPSEEK_API_KEY",
            backend="openai_compatible",
        )
    )
    ollama = build_provider(
        LLMConfig(
            provider="ollama",
            base_url="http://127.0.0.1:11434",
            api_path="/api/chat",
            model="DeepHat-V1-7B",
            auth_env="IGNORED",
            backend="ollama",
        )
    )

    assert isinstance(deepseek, OpenAICompatibleProvider)
    assert isinstance(ollama, OllamaProvider)


def test_provider_factory_can_use_litellm_backend_without_vendor_specific_client() -> None:
    provider = build_provider(
        LLMConfig(
            provider="anthropic",
            backend="litellm",
            base_url="",
            api_path="/chat/completions",
            model="claude-sonnet-latest",
            auth_env="ANTHROPIC_API_KEY",
        )
    )

    assert isinstance(provider, LiteLLMProvider)
    assert litellm_model_name("deepseek_official", "deepseek-chat") == "deepseek/deepseek-chat"
    assert litellm_model_name("openrouter", "anthropic/claude-sonnet-4") == "anthropic/claude-sonnet-4"
    assert litellm_api_base("https://models.example.test", "/v1/chat/completions") == "https://models.example.test/v1"


def test_provider_factory_auto_prefers_litellm_for_openai_compatible() -> None:
    provider = build_provider(
        LLMConfig(
            provider="deepseek_official",
            backend="auto",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-flash",
            auth_env="DEEPSEEK_API_KEY",
        )
    )

    assert isinstance(provider, LiteLLMProvider)


def test_provider_factory_auto_keeps_litellm_for_non_openai_compatible() -> None:
    provider = build_provider(
        LLMConfig(
            provider="anthropic",
            backend="auto",
            base_url="",
            api_path="/chat/completions",
            model="claude-sonnet-4",
            auth_env="ANTHROPIC_API_KEY",
        )
    )

    assert isinstance(provider, LiteLLMProvider)


def test_openai_compatible_chat_retries_transient_connection_reset(monkeypatch) -> None:
    import agent.providers.llm.openai_compatible as compatible_module

    calls: list[object] = []

    def fake_post_json(url, payload, headers, **kwargs):
        calls.append(url)
        if len(calls) < 3:
            raise urllib.error.URLError(socket.gaierror(104, "Connection reset by peer"))
        return {
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

    monkeypatch.setattr(compatible_module, "post_json", fake_post_json)
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="openai_compatible",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-flash",
            auth_env="",
        )
    )

    result = provider.chat([{"role": "user", "content": "ping"}], temperature=0)

    assert len(calls) == 3
    assert result.usage["total_tokens"] == 2


def test_openai_compatible_does_not_hide_retry_after_in_inner_retry_loop(
    monkeypatch,
) -> None:
    import io
    from email.message import Message

    import agent.providers.llm.openai_compatible as compatible_module

    calls: list[object] = []

    def fake_post_json(url, payload, headers, **kwargs):
        del payload, headers, kwargs
        calls.append(url)
        response_headers = Message()
        response_headers["Retry-After"] = "17"
        raise urllib.error.HTTPError(
            url,
            429,
            "rate limited",
            response_headers,
            io.BytesIO(b"rate limited"),
        )

    monkeypatch.setattr(compatible_module, "post_json", fake_post_json)
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="openai_compatible",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-flash",
            auth_env="",
        )
    )

    with pytest.raises(urllib.error.HTTPError) as raised:
        provider.chat([{"role": "user", "content": "ping"}], temperature=0)
    assert raised.value.code == 429
    assert len(calls) == 1


def test_openai_compatible_applies_zhipu_reasoning_effort(monkeypatch) -> None:
    import agent.providers.llm.openai_compatible as compatible_module

    payloads: list[dict] = []

    def fake_post_json(url, payload, headers, **kwargs):
        payloads.append(payload)
        return {
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        }

    monkeypatch.setattr(compatible_module, "post_json", fake_post_json)
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="zhipu",
            backend="openai_compatible",
            base_url="https://open.bigmodel.cn/api/paas/v4",
            api_path="/chat/completions",
            model="glm-5.3-flash",
            auth_env="",
            reasoning_effort="low",
        )
    )

    provider.chat([{"role": "user", "content": "ping"}], temperature=0)

    assert payloads[0]["thinking"] == {"type": "enabled"}
    assert payloads[0]["reasoning_effort"] == "low"


def test_openai_compatible_sends_json_object_response_format(monkeypatch) -> None:
    import agent.providers.llm.openai_compatible as compatible_module

    payloads: list[dict] = []

    def fake_post_json(url, payload, headers, **kwargs):
        payloads.append(payload)
        return {
            "choices": [{"message": {"role": "assistant", "content": "{}"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        }

    monkeypatch.setattr(compatible_module, "post_json", fake_post_json)
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="openai_compatible",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-flash",
            auth_env="",
        )
    )

    provider.chat(
        [{"role": "user", "content": "emit json"}],
        temperature=0,
        response_format={"type": "json_object"},
    )

    assert provider.supports_json_object is True
    assert payloads[0]["response_format"] == {"type": "json_object"}


def test_openai_compatible_chat_does_not_retry_client_error(monkeypatch) -> None:
    import agent.providers.llm.openai_compatible as compatible_module

    calls: list[object] = []

    def fake_post_json(url, payload, headers, **kwargs):
        calls.append(url)
        raise urllib.error.HTTPError(url, 400, "Bad Request", {}, None)

    monkeypatch.setattr(compatible_module, "post_json", fake_post_json)
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="openai_compatible",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-flash",
            auth_env="",
        )
    )

    with pytest.raises(urllib.error.HTTPError):
        provider.chat([{"role": "user", "content": "ping"}], temperature=0)
    assert len(calls) == 1


def test_openai_compatible_chat_honors_config_timeout_and_retry_count(monkeypatch) -> None:
    import agent.providers.llm.openai_compatible as compatible_module

    calls: list[dict] = []

    def fake_post_json(url, payload, headers, **kwargs):
        calls.append(dict(kwargs))
        raise urllib.error.URLError("timed out")

    monkeypatch.setattr(compatible_module, "post_json", fake_post_json)
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="zhipu",
            backend="openai_compatible",
            base_url="https://open.bigmodel.cn/api/paas/v4",
            api_path="/chat/completions",
            model="glm-5.3-flash",
            auth_env="",
            timeout_seconds=17,
            max_retries=1,
        )
    )

    with pytest.raises(urllib.error.URLError):
        provider.chat([{"role": "user", "content": "ping"}], temperature=0)

    assert calls == [{"timeout": 17}, {"timeout": 17}]

    calls.clear()
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="zhipu",
            backend="openai_compatible",
            base_url="https://open.bigmodel.cn/api/paas/v4",
            api_path="/chat/completions",
            model="glm-5.3-flash",
            auth_env="",
            timeout_seconds=19,
            max_retries=0,
        )
    )
    with pytest.raises(urllib.error.URLError):
        provider.chat([{"role": "user", "content": "ping"}], temperature=0)
    assert calls == [{"timeout": 19}]


def test_openai_compatible_stream_retries_pre_first_byte_reset(monkeypatch) -> None:
    import agent.providers.llm.openai_compatible as compatible_module

    calls: list[object] = []

    def fake_stream(url, payload, headers):
        calls.append(url)
        if len(calls) < 3:
            raise urllib.error.URLError(socket.gaierror(104, "Connection reset by peer"))
        yield SimpleNamespace(content="ok", reasoning="", tool_call_deltas=(), usage={}, done=False)
        yield SimpleNamespace(content="", reasoning="", tool_call_deltas=(), usage={}, done=True)

    monkeypatch.setattr(compatible_module, "streamed_openai_chunks", fake_stream)
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="openai_compatible",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-flash",
            auth_env="",
        )
    )

    chunks = list(provider.chat_stream([{"role": "user", "content": "ping"}], temperature=0))

    assert len(calls) == 3
    assert any(getattr(chunk, "done", False) for chunk in chunks)


def test_openai_compatible_stream_requests_final_usage(monkeypatch) -> None:
    import agent.providers.llm.openai_compatible as compatible_module

    captured: dict[str, object] = {}

    def fake_stream(url, payload, headers):
        captured.update(payload)
        yield SimpleNamespace(
            content="ok",
            reasoning="",
            tool_call_deltas=(),
            usage={},
            done=False,
        )
        yield SimpleNamespace(
            content="",
            reasoning="",
            tool_call_deltas=(),
            usage={
                "prompt_tokens": 120,
                "completion_tokens": 8,
                "cached_prompt_tokens": 96,
                "uncached_prompt_tokens": 24,
            },
            done=True,
        )

    monkeypatch.setattr(compatible_module, "streamed_openai_chunks", fake_stream)
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="openai_compatible",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-flash",
            auth_env="",
        )
    )

    chunks = list(provider.chat_stream([{"role": "user", "content": "ping"}]))

    assert captured["stream_options"] == {"include_usage": True}
    assert chunks[-1].usage["cached_prompt_tokens"] == 96


def test_usage_normalizes_deepseek_and_nested_prompt_cache_tokens() -> None:
    deepseek_usage = extract_usage(
        {
            "usage": {
                "prompt_tokens": 120,
                "completion_tokens": 8,
                "total_tokens": 128,
                "prompt_cache_hit_tokens": 96,
                "prompt_cache_miss_tokens": 24,
            }
        }
    )
    nested_usage = extract_usage(
        {
            "usage": {
                "prompt_tokens": 120,
                "prompt_tokens_details": {"cached_tokens": 96},
            }
        }
    )

    assert deepseek_usage["cached_prompt_tokens"] == 96
    assert deepseek_usage["uncached_prompt_tokens"] == 24
    assert deepseek_usage["prompt_cache_hit_tokens"] == 96
    assert nested_usage["cached_prompt_tokens"] == 96


def test_litellm_provider_sends_role_output_budget(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def completion(**payload):
        captured.update(payload)
        return {
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 4, "completion_tokens": 1, "total_tokens": 5},
        }

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(completion=completion))
    provider = LiteLLMProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="litellm",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-flash",
            auth_env="",
            max_output_tokens=384,
        )
    )

    result = provider.chat([{"role": "user", "content": "ping"}], temperature=0)

    assert captured["model"] == "deepseek/deepseek-v4-flash"
    assert captured["max_tokens"] == 384
    assert result.usage["total_tokens"] == 5


def test_litellm_provider_honors_runtime_max_tokens_override(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def completion(**payload):
        captured.update(payload)
        return {
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 4, "completion_tokens": 1, "total_tokens": 5},
        }

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(completion=completion))
    provider = LiteLLMProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="litellm",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-flash",
            auth_env="",
            max_output_tokens=384,
        )
    )

    provider.chat(
        [{"role": "user", "content": "ping"}],
        temperature=0,
        max_tokens=96,
    )

    assert captured["max_tokens"] == 96


def test_litellm_provider_forwards_reasoning_effort(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def completion(**payload):
        captured.update(payload)
        return {
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(completion=completion))
    provider = LiteLLMProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="litellm",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-flash",
            auth_env="",
            reasoning_effort="medium",
        )
    )

    provider.chat([{"role": "user", "content": "ping"}], temperature=0)

    assert captured["reasoning_effort"] == "medium"


def test_openai_compatible_forwards_standard_reasoning_effort(monkeypatch) -> None:
    import agent.providers.llm.openai_compatible as compatible_module

    captured: dict[str, object] = {}

    def fake_post_json(url, payload, headers, **kwargs):
        captured.update(payload)
        return {
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        }

    monkeypatch.setattr(compatible_module, "post_json", fake_post_json)
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="openai_compatible",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-flash",
            auth_env="",
            reasoning_effort="xhigh",
        )
    )

    provider.chat([{"role": "user", "content": "ping"}], temperature=0)

    assert captured["reasoning_effort"] == "xhigh"


def test_litellm_stream_requests_and_emits_usage_only_chunk(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def completion(**payload):
        captured.update(payload)
        return iter(
            [
                SimpleNamespace(
                    choices=[
                        SimpleNamespace(
                            delta=SimpleNamespace(
                                content="ok",
                                reasoning_content="",
                                tool_calls=None,
                            )
                        )
                    ],
                    usage=None,
                ),
                SimpleNamespace(
                    choices=[],
                    usage=SimpleNamespace(
                        model_dump=lambda: {
                            "prompt_tokens": 120,
                            "completion_tokens": 8,
                            "prompt_cache_hit_tokens": 96,
                            "prompt_cache_miss_tokens": 24,
                        }
                    ),
                ),
            ]
        )

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(completion=completion))
    provider = LiteLLMProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="litellm",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-flash",
            auth_env="",
        )
    )

    chunks = list(provider.chat_stream([{"role": "user", "content": "ping"}]))

    assert captured["stream_options"] == {"include_usage": True}
    usage_chunks = [chunk for chunk in chunks if chunk.usage]
    assert usage_chunks[-1].usage["cached_prompt_tokens"] == 96
    assert usage_chunks[-1].usage["uncached_prompt_tokens"] == 24


def test_litellm_provider_sends_request_timeout(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def completion(**payload):
        captured.update(payload)
        return {
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(completion=completion))
    provider = LiteLLMProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="litellm",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-flash",
            auth_env="",
            timeout_seconds=123.0,
        )
    )

    provider.chat([{"role": "user", "content": "ping"}], temperature=0)

    assert captured["timeout"] == 123.0


def test_litellm_provider_defaults_request_timeout(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def completion(**payload):
        captured.update(payload)
        return {
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(completion=completion))
    provider = LiteLLMProvider(
        LLMConfig(
            provider="deepseek_official",
            backend="litellm",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-flash",
            auth_env="",
        )
    )

    provider.chat([{"role": "user", "content": "ping"}], temperature=0)

    assert captured["timeout"] == 600.0
    assert captured["num_retries"] == 1


def test_provider_factory_routes_modern_providers_through_litellm() -> None:
    provider_cases = {
        "groq": "groq/llama-3.3-70b-versatile",
        "mistral": "mistral/mistral-large-latest",
        "xai": "xai/grok-4",
        "doubao": "volcengine/doubao-seed-1-6",
        "aws_bedrock": "bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0",
        "perplexity": "perplexity/sonar-pro",
    }

    for provider_name, expected_litellm_model in provider_cases.items():
        provider = build_provider(
            LLMConfig(
                provider=provider_name,
                backend="litellm",
                base_url="",
                api_path="/chat/completions",
                model=expected_litellm_model.split("/", 1)[1],
                auth_env=f"{provider_name.upper()}_API_KEY",
            )
        )
        assert isinstance(provider, LiteLLMProvider)
        assert litellm_model_name(provider_name, expected_litellm_model.split("/", 1)[1]) == expected_litellm_model


def test_zhipu_routes_through_the_openai_passthrough() -> None:
    """LiteLLM 1.93 has no native `zhipu` provider; the route must still work.

    Measured 2026-10-24: `zhipu/glm-5.3-flash` answered
    `BadRequestError: LLM Provider NOT provided` because the model string reached
    LiteLLM unchanged.  Zhipu speaks the OpenAI protocol, so both spellings route as
    `openai/<bare model>` with the provider base URL.
    """

    assert litellm_model_name("zhipu", "zhipu/glm-5.3-flash") == "openai/glm-5.3-flash"
    assert litellm_model_name("zhipu", "glm-5.3-flash") == "openai/glm-5.3-flash"
    assert litellm_model_name("glm", "glm-5.3-flash") == "openai/glm-5.3-flash"
    assert litellm_custom_provider("zhipu") == "openai"
    assert litellm_custom_provider("glm") == "openai"


def test_siliconflow_routes_through_the_openai_passthrough_and_keeps_its_namespaces() -> None:
    assert litellm_model_name("siliconflow", "deepseek-ai/DeepSeek-V3") == "openai/deepseek-ai/DeepSeek-V3"
    assert litellm_custom_provider("siliconflow") == "openai"


def test_the_direct_client_strips_only_the_routes_own_prefix() -> None:
    assert bare_model_name("zhipu", "zhipu/glm-5.3-flash") == "glm-5.3-flash"
    assert bare_model_name("glm", "glm-5.3-flash") == "glm-5.3-flash"
    # A gateway id is the vendor's own spelling, not this console's route prefix.
    assert bare_model_name("siliconflow", "deepseek-ai/DeepSeek-V3") == "deepseek-ai/DeepSeek-V3"
    assert bare_model_name("openrouter", "anthropic/claude-sonnet-4") == "anthropic/claude-sonnet-4"


def test_the_direct_client_sends_the_bare_zhipu_model(monkeypatch) -> None:
    seen: dict[str, object] = {}

    def fake_post_json(url, payload, headers=None, **kwargs):
        seen["url"] = url
        seen["payload"] = payload
        return {"choices": [{"message": {"role": "assistant", "content": "ok"}}], "usage": {}}

    monkeypatch.setattr("agent.providers.llm.openai_compatible.post_json", fake_post_json)
    provider = OpenAICompatibleProvider(
        LLMConfig(
            provider="zhipu",
            backend="openai_compatible",
            base_url="https://open.bigmodel.cn/api/paas/v4",
            api_path="/chat/completions",
            model="zhipu/glm-5.3-flash",
            auth_env="ZHIPUAI_API_KEY",
        )
    )
    monkeypatch.setenv("ZHIPUAI_API_KEY", "test-key")
    provider.chat(messages=[{"role": "user", "content": "ping"}], temperature=0)

    assert seen["url"] == "https://open.bigmodel.cn/api/paas/v4/chat/completions"
    assert seen["payload"]["model"] == "glm-5.3-flash"


def test_the_zhipu_preset_has_an_endpoint_and_does_not_force_litellm() -> None:
    """The preset is what the settings page writes; it was the actual failure.

    It defaulted to `backend="litellm"` with no base URL, so the operator's
    zhipu/glm-5.3-flash reached a LiteLLM that has no native zhipu provider, with
    nowhere to fall back to.
    """

    from netsec_control_plane.model_config import provider_presets

    preset = next(item for item in provider_presets() if item.provider == "zhipu")
    assert preset.backend == "auto"
    assert preset.default_base_url == "https://open.bigmodel.cn/api/paas/v4"
    assert preset.default_auth_env == "ZHIPUAI_API_KEY"


def test_auto_prefers_litellm_for_zhipu_when_available() -> None:
    provider = build_provider(
        LLMConfig(
            provider="zhipu",
            backend="auto",
            base_url="https://open.bigmodel.cn/api/paas/v4",
            api_path="/chat/completions",
            model="zhipu/glm-5.3-flash",
            auth_env="ZHIPUAI_API_KEY",
        )
    )
    assert isinstance(provider, LiteLLMProvider)


def test_provider_factory_honors_recorded_backend_over_provider_name(tmp_path) -> None:
    fixture = tmp_path / "replay.json"
    fixture.write_text(
        '{"schema_version":"netsec.recorded_llm_replay/1","turns":[{"message":{"role":"assistant","content":"ok"}}]}',
        encoding="utf-8",
    )

    provider = build_provider(
        LLMConfig(
            provider="openai",
            backend="recorded_replay",
            base_url=str(fixture),
            api_path="",
            model="recorded-fixture",
            auth_env="",
        )
    )

    assert isinstance(provider, RecordedReplayProvider)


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
