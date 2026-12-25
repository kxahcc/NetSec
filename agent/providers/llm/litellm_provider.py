from __future__ import annotations

import json
import os
from typing import Any

from agent.providers.llm.config import LLMConfig
from agent.providers.llm.base import LLMResult, LLMStreamChunk, extract_message_and_tool_calls, extract_usage
from agent.providers.llm.reasoning import normalize_reasoning_effort
from agent.providers.llm.model_names import bare_model_name, provider_supports_stream_usage
from agent.providers.llm.stream_guard import bounded_stream


os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
# Prevent LiteLLM from reaching GitHub (model cost map) and its telemetry
# endpoint on every call when the network is restricted.  The cost map is
# bundled locally with the installed package; the flag makes LiteLLM use it
# instead of fetching the remote JSON.
os.environ.setdefault("LITELLM_TELEMETRY", "False")

_DEFAULT_REQUEST_TIMEOUT_SECONDS = 600.0


# Providers whose REST APIs are OpenAI-compatible (chat/completions + Bearer
# auth) and can run through the built-in direct client without LiteLLM.
_OPENAI_COMPATIBLE_PROVIDERS = frozenset(
    {
        "openai",
        "deepseek",
        "deepseek_official",
        "openai_compatible",
        "openrouter",
        "siliconflow",
        "volcengine",
        "doubao",
        "doubao_ark",
        "ark",
        "bytedance",
        "moonshot",
        "kimi",
        "zhipu",
        "glm",
        "qwen",
        "qwen_dashscope",
        "dashscope",
        "alibaba_dashscope",
        "groq",
        "mistral",
        "together",
        "together_ai",
        "fireworks",
        "fireworks_ai",
        "xai",
        "grok",
        "perplexity",
        "vllm",
        "lmstudio",
        "ollama",
        "local",
        "local_ollama",
        "deephat",
    }
)


# Providers whose APIs are NOT OpenAI-shaped (different auth, endpoint schema
# or wire protocol) and therefore need LiteLLM's normalization layer.
_NON_OPENAI_COMPATIBLE_PROVIDERS = frozenset(
    {
        "anthropic",
        "claude",
        "google",
        "google_gemini",
        "gemini",
        "azure",
        "azure_openai",
        "bedrock",
        "aws_bedrock",
        "replicate",
        "cohere",
    }
)


def provider_prefers_direct_client(provider: str) -> bool:
    """Return True when ``auto`` should choose the built-in direct client."""

    key = provider_key(provider)
    return key in _OPENAI_COMPATIBLE_PROVIDERS or key.endswith("_compatible")


def provider_requires_litellm(provider: str) -> bool:
    """Return True when the provider wire protocol is not OpenAI-compatible."""

    return provider_key(provider) in _NON_OPENAI_COMPATIBLE_PROVIDERS


class LiteLLMProvider:
    """Mature multi-provider chat backend for NetSec Agent roles.

    NetSec keeps its own role profile, budget, audit and ToolResultEnvelope
    contracts. LiteLLM is used underneath as the provider-normalization layer so
    the platform can route to current commercial, domestic, gateway and local
    OpenAI-compatible models without adding a handwritten client for each one.
    """

    def __init__(self, config: LLMConfig) -> None:
        self.config = config
        self.supports_json_object = True

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
        response_format: dict[str, Any] | None = None,
        max_tokens: int | None = None,
    ) -> LLMResult:
        try:
            import litellm  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - exercised through factory/capability tests.
            raise RuntimeError(
                "LiteLLM backend is not installed. Install requirements.txt or set provider backend to auto/openai_compatible."
            ) from exc
        litellm.telemetry = False

        payload: dict[str, Any] = {
            "model": litellm_model_name(self.config.provider, self.config.model),
            "messages": messages,
            "temperature": temperature,
            # Bound every provider request: without this, a stalled streaming
            # connection can block a worker thread indefinitely.  Read/idle
            # timeouts raise, and the worker auto-requeues retryable failures.
            "timeout": (
                float(self.config.timeout_seconds)
                if self.config.timeout_seconds is not None
                else _DEFAULT_REQUEST_TIMEOUT_SECONDS
            ),
            # LiteLLM-native retries absorb transient provider resets before
            # the Agent task ever sees a failure.
            "num_retries": int(os.environ.get("NETSEC_LLM_REQUEST_RETRIES", "1")),
        }
        effective_max_tokens = (
            int(max_tokens)
            if max_tokens is not None
            else self.config.max_output_tokens
        )
        if effective_max_tokens:
            payload["max_tokens"] = int(effective_max_tokens)
        reasoning_effort = normalize_reasoning_effort(self.config.reasoning_effort)
        if reasoning_effort:
            payload["reasoning_effort"] = reasoning_effort
        if response_format:
            payload["response_format"] = dict(response_format)
        api_key = os.environ.get(self.config.auth_env) if self.config.auth_env else None
        if api_key:
            payload["api_key"] = api_key
        api_base = litellm_api_base(self.config.base_url, self.config.api_path)
        if api_base:
            payload["api_base"] = api_base
        custom_provider = litellm_custom_provider(self.config.provider)
        if custom_provider:
            payload["custom_llm_provider"] = custom_provider
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice
        raw_value = litellm.completion(**payload)
        raw = normalize_litellm_response(raw_value)
        raw.setdefault(
            "_netsec_llm_backend",
            {
                "backend": "litellm",
                "provider": self.config.provider,
                "model": self.config.model,
                "litellm_model": payload["model"],
                "api_base_configured": bool(api_base),
                "custom_llm_provider": custom_provider or "",
            },
        )
        message, tool_calls = extract_message_and_tool_calls(raw)
        return LLMResult(raw=raw, message=message, tool_calls=tool_calls, usage=extract_usage(raw))

    def chat_stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ):
        try:
            import litellm  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - exercised through factory/capability tests.
            raise RuntimeError(
                "LiteLLM backend is not installed. Install requirements.txt or set provider backend to auto/openai_compatible."
            ) from exc
        litellm.telemetry = False

        payload: dict[str, Any] = {
            "model": litellm_model_name(self.config.provider, self.config.model),
            "messages": messages,
            "temperature": temperature,
            "stream": True,
            "timeout": (
                float(self.config.timeout_seconds)
                if self.config.timeout_seconds is not None
                else _DEFAULT_REQUEST_TIMEOUT_SECONDS
            ),
            "num_retries": int(os.environ.get("NETSEC_LLM_REQUEST_RETRIES", "1")),
        }
        if self.config.max_output_tokens:
            payload["max_tokens"] = int(self.config.max_output_tokens)
        reasoning_effort = normalize_reasoning_effort(self.config.reasoning_effort)
        if reasoning_effort:
            payload["reasoning_effort"] = reasoning_effort
        api_key = os.environ.get(self.config.auth_env) if self.config.auth_env else None
        if api_key:
            payload["api_key"] = api_key
        api_base = litellm_api_base(self.config.base_url, self.config.api_path)
        if api_base:
            payload["api_base"] = api_base
        custom_provider = litellm_custom_provider(self.config.provider)
        if custom_provider:
            payload["custom_llm_provider"] = custom_provider
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice
        if provider_supports_stream_usage(self.config.provider):
            payload["stream_options"] = {"include_usage": True}
        try:
            stream = bounded_stream(
                litellm.completion(**payload),
                timeout_seconds=(
                    float(self.config.timeout_seconds)
                    if self.config.timeout_seconds is not None
                    else _DEFAULT_REQUEST_TIMEOUT_SECONDS
                ),
            )
            for event in stream:
                choices = getattr(event, "choices", None) or []
                event_usage = getattr(event, "usage", None)
                usage: dict[str, int] = {}
                if event_usage is not None:
                    raw_usage = (
                        dict(event_usage)
                        if isinstance(event_usage, dict)
                        else normalize_litellm_response(event_usage)
                    )
                    usage = extract_usage({"usage": raw_usage})
                if not choices:
                    if usage:
                        yield LLMStreamChunk(
                            content="",
                            reasoning="",
                            tool_call_deltas=(),
                            usage=usage,
                        )
                    continue
                delta = getattr(choices[0], "delta", None)
                if delta is None:
                    continue
                if isinstance(delta, dict):
                    content = str(delta.get("content") or "")
                    reasoning = str(delta.get("reasoning_content") or "")
                    tool_deltas = tuple(
                        dict(item) for item in (delta.get("tool_calls") or ()) if isinstance(item, dict)
                    )
                else:
                    content = str(getattr(delta, "content", None) or "")
                    reasoning = str(getattr(delta, "reasoning_content", None) or "")
                    tool_deltas = tuple(
                        _litellm_tool_call_delta(item)
                        for item in (getattr(delta, "tool_calls", None) or ())
                    )
                yield LLMStreamChunk(content=content, reasoning=reasoning, tool_call_deltas=tool_deltas, usage=usage)
            yield LLMStreamChunk(done=True)
        except Exception:
            # Streaming is an observability enhancement; fall back to the exact
            # non-streamed result so execution never depends on stream support.
            yield LLMStreamChunk(done=True, result=self.chat(messages=messages, tools=tools, temperature=temperature, tool_choice=tool_choice))


def _litellm_tool_call_delta(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        return dict(item)
    function = getattr(item, "function", None)
    return {
        "index": getattr(item, "index", 0) or 0,
        "id": getattr(item, "id", None) or "",
        "type": getattr(item, "type", "function") or "function",
        "function": {
            "name": (getattr(function, "name", None) or "") if function is not None else "",
            "arguments": (getattr(function, "arguments", None) or "") if function is not None else "",
        },
    }


def normalize_litellm_response(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    if hasattr(value, "model_dump"):
        dumped = value.model_dump()
        if isinstance(dumped, dict):
            return dumped
    if hasattr(value, "dict"):
        dumped = value.dict()
        if isinstance(dumped, dict):
            return dumped
    try:
        return json.loads(json.dumps(value, default=_json_default))
    except TypeError:
        return {"raw": repr(value)}


def litellm_api_base(base_url: str | None, api_path: str | None = None) -> str | None:
    base = (base_url or "").strip().rstrip("/")
    path = (api_path or "").strip()
    if not base:
        return None
    normalized_path = "/" + path.lstrip("/") if path else ""
    for suffix in ("/chat/completions", "/api/chat"):
        if normalized_path.endswith(suffix):
            prefix = normalized_path[: -len(suffix)].rstrip("/")
            return f"{base}{prefix}".rstrip("/") or base
    return base


#: NetSec provider key -> the LiteLLM provider prefix it routes through.
_LITELLM_PREFIX_BY_PROVIDER: dict[str, str] = {
    "anthropic": "anthropic",
    "claude": "anthropic",
    "azure": "azure",
    "azure_openai": "azure",
    "deepseek": "deepseek",
    "deepseek_official": "deepseek",
    "gemini": "gemini",
    "google": "gemini",
    "google_gemini": "gemini",
    "dashscope": "dashscope",
    "qwen": "dashscope",
    "qwen_dashscope": "dashscope",
    "alibaba_dashscope": "dashscope",
    "moonshot": "moonshot",
    "kimi": "moonshot",
    "zhipu": "zhipu",
    "glm": "zhipu",
    "siliconflow": "siliconflow",
    "volcengine": "volcengine",
    "doubao": "volcengine",
    "doubao_ark": "volcengine",
    "ark": "volcengine",
    "bytedance": "volcengine",
    "groq": "groq",
    "mistral": "mistral",
    "cohere": "cohere",
    "together": "together_ai",
    "together_ai": "together_ai",
    "fireworks": "fireworks_ai",
    "fireworks_ai": "fireworks_ai",
    "xai": "xai",
    "grok": "xai",
    "bedrock": "bedrock",
    "aws_bedrock": "bedrock",
    "replicate": "replicate",
    "perplexity": "perplexity",
    "openrouter": "openrouter",
    "ollama": "ollama",
    "local_ollama": "ollama",
    "vllm": "openai",
    "lmstudio": "openai",
    "openai_compatible": "openai",
}

_LITELLM_PROVIDER_PREFIXES: frozenset[str] | None = None


def _litellm_provider_prefixes() -> frozenset[str]:
    """Provider names the installed LiteLLM knows, read once per process.

    The answer depends on the installed version (1.93 has no ``zhipu``), so the
    routing below asks rather than assumes: a provider upgrade must not turn a
    working route into ``LLM Provider NOT provided``.
    """

    global _LITELLM_PROVIDER_PREFIXES
    if _LITELLM_PROVIDER_PREFIXES is None:
        try:
            from litellm import provider_list  # type: ignore[import-not-found]

            # LiteLLM >= 1.9x hands out LlmProviders enum members, not strings;
            # str(member) is "<LlmProviders.GROQ: 'groq'>", so read .value first.
            _LITELLM_PROVIDER_PREFIXES = frozenset(
                str(getattr(item, "value", item)) for item in provider_list
            )
        except Exception:  # noqa: BLE001 - without LiteLLM nothing can be "known"
            _LITELLM_PROVIDER_PREFIXES = frozenset()
    return _LITELLM_PROVIDER_PREFIXES


def _openai_passthrough_model(provider: str, model: str) -> str | None:
    """``openai/<model>`` when the installed LiteLLM cannot route this provider.

    Every NetSec preset that reaches here speaks the OpenAI wire protocol (Zhipu,
    SiliconFlow, and any provider a LiteLLM upgrade adds or removes), so the call
    routes through the OpenAI passthrough with the provider's own ``api_base``.
    ``bare_model_name`` strips only a route prefix the console itself owns (an
    operator may write ``zhipu/glm-5.3-flash``); vendor-namespaced ids stay as
    written.
    """

    normalized = provider_key(provider)
    if normalized not in _OPENAI_COMPATIBLE_PROVIDERS and not normalized.endswith("_compatible"):
        return None
    return f"openai/{bare_model_name(normalized, model)}"


def litellm_model_name(provider: str, model: str) -> str:
    normalized_provider = provider_key(provider)
    normalized_model = str(model or "").strip()
    if not normalized_model:
        return normalized_model
    prefix = _LITELLM_PREFIX_BY_PROVIDER.get(normalized_provider)
    if prefix and prefix not in _litellm_provider_prefixes():
        passthrough = _openai_passthrough_model(normalized_provider, normalized_model)
        if passthrough:
            return passthrough
    if "/" in normalized_model:
        return normalized_model
    if not prefix or normalized_provider == "openai":
        return normalized_model
    return f"{prefix}/{normalized_model}"


def litellm_custom_provider(provider: str) -> str | None:
    normalized = provider_key(provider)
    if normalized in {"openai_compatible", "vllm", "lmstudio"}:
        return "openai"
    prefix = _LITELLM_PREFIX_BY_PROVIDER.get(normalized)
    if prefix and prefix not in _litellm_provider_prefixes():
        if _openai_passthrough_model(normalized, "probe") is not None:
            return "openai"
    if normalized in {"azure_openai"}:
        return "azure"
    if normalized in {"doubao", "doubao_ark", "ark", "bytedance"}:
        return "volcengine"
    if normalized in {"grok"}:
        return "xai"
    if normalized in {"aws_bedrock"}:
        return "bedrock"
    return None


def provider_key(provider: str) -> str:
    return str(provider or "").strip().lower().replace("-", "_")


def _json_default(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump()
    if hasattr(value, "__dict__"):
        return value.__dict__
    return repr(value)
