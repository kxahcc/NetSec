from __future__ import annotations

import http.client
import json
import os
import socket
import time
import urllib.error
from typing import Any

from tenacity import Retrying, retry_if_exception, stop_after_attempt
from agent.providers.llm.config import LLMConfig
from agent.providers.llm.reasoning import normalize_reasoning_effort
from agent.providers.llm.model_names import bare_model_name, provider_supports_stream_usage
from agent.providers.llm.base import (
    LLMResult,
    bearer_headers,
    extract_message_and_tool_calls,
    extract_usage,
    post_json,
    streamed_openai_chunks,
)
from agent.providers.llm.stream_guard import bounded_stream
from agent.providers.provider_errors import retry_after_seconds

MAX_PROVIDER_RETRIES = 3


def _supports_zhipu_reasoning_effort(config: LLMConfig) -> bool:
    provider = str(config.provider or "").strip().lower()
    model = str(config.model or "").strip().lower()
    return provider in {"zhipu", "glm"} or model.startswith("glm-5.")


def _apply_reasoning_controls(payload: dict[str, Any], config: LLMConfig) -> None:
    effort = normalize_reasoning_effort(config.reasoning_effort)
    if not effort:
        return
    payload["reasoning_effort"] = effort
    if _supports_zhipu_reasoning_effort(config):
        payload["thinking"] = {"type": "enabled"}


def _is_transient_provider_error(exc: BaseException) -> bool:
    """Return True for network jitter and retryable provider status codes."""

    if isinstance(exc, urllib.error.HTTPError):
        transient = exc.code in {408, 429} or exc.code >= 500
        retry_after = retry_after_seconds(exc)
        # A positive Retry-After is owned by the shared Campaign circuit. Do
        # not hide it behind an immediate in-process retry loop.
        return transient and (retry_after is None or retry_after <= 0)
    if isinstance(
        exc,
        (
            json.JSONDecodeError,
            UnicodeDecodeError,
            http.client.HTTPException,
        ),
    ):
        return True
    return isinstance(exc, (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError, OSError))


def _provider_retry_delay(attempt: int) -> float:
    # 1s, 2s, 4s, 8s backoff capped at 30s; five total attempts absorb
    # transient resets without bouncing the whole Agent task back to ready.

    return min(30.0, float(2 ** attempt))

def _provider_retry_wait(state: Any) -> float:
    return _provider_retry_delay(int(state.attempt_number))


class OpenAICompatibleProvider:
    """Small OpenAI-compatible chat/completions client used by Runtime V3.

    DeepSeek already speaks this shape, and Runtime V3 role profiles also need to route
    to OpenAI-compatible gateways such as OpenRouter, SiliconFlow, self-hosted
    vLLM, or vendor-specific compatible endpoints without adding a provider
    class for every brand.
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
        self._require_api_key()
        payload: dict[str, Any] = {
            # The operator may write the route prefix (zhipu/glm-5.3-flash); the endpoint
            # takes the bare model id. Gateways whose ids are namespaced keep them.
            "model": bare_model_name(self.config.provider, self.config.model),
            "messages": messages,
            "temperature": temperature,
        }
        effective_max_tokens = (
            int(max_tokens)
            if max_tokens is not None
            else self.config.max_output_tokens
        )
        if effective_max_tokens:
            payload["max_tokens"] = int(effective_max_tokens)
        _apply_reasoning_controls(payload, self.config)
        if response_format:
            payload["response_format"] = dict(response_format)
        url = self.config.base_url.rstrip("/") + "/" + self.config.api_path.lstrip("/")
        headers = bearer_headers(self.config.auth_env)
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice
        timeout_seconds = int(self.config.timeout_seconds or 90)
        retry_count = (
            self.config.max_retries
            if self.config.max_retries is not None
            else max(0, MAX_PROVIDER_RETRIES - 1)
        )
        retry_count = max(0, int(retry_count))

        def _attempt() -> LLMResult:
            raw = post_json(url, payload, headers=headers, timeout=timeout_seconds)
            message, tool_calls = extract_message_and_tool_calls(raw)
            return LLMResult(
                raw=raw,
                message=message,
                tool_calls=tool_calls,
                usage=extract_usage(raw),
            )

        retryer = Retrying(
            sleep=time.sleep,
            stop=stop_after_attempt(retry_count + 1),
            retry=retry_if_exception(_is_transient_provider_error),
            wait=_provider_retry_wait,
            reraise=True,
        )
        return retryer(_attempt)


    def chat_stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ):
        self._require_api_key()
        payload: dict[str, Any] = {
            "model": bare_model_name(self.config.provider, self.config.model),
            "messages": messages,
            "temperature": temperature,
        }
        if self.config.max_output_tokens:
            payload["max_tokens"] = int(self.config.max_output_tokens)
        _apply_reasoning_controls(payload, self.config)
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice
        if provider_supports_stream_usage(self.config.provider):
            payload["stream_options"] = {"include_usage": True}
        url = self.config.base_url.rstrip("/") + "/" + self.config.api_path.lstrip("/")
        headers = bearer_headers(self.config.auth_env)
        retry_count = (
            self.config.max_retries
            if self.config.max_retries is not None
            else max(0, MAX_PROVIDER_RETRIES - 1)
        )
        retry_count = max(0, int(retry_count))
        stream_state = {"yielded_any": False}

        def _retryable_stream_error(exc: BaseException) -> bool:
            # A retry after the first token would duplicate observations.
            return not stream_state["yielded_any"] and _is_transient_provider_error(exc)

        retryer = Retrying(
            sleep=time.sleep,
            stop=stop_after_attempt(retry_count + 1),
            retry=retry_if_exception(_retryable_stream_error),
            wait=_provider_retry_wait,
            reraise=True,
        )
        for attempt in retryer:
            with attempt:
                stream_state["yielded_any"] = False
                for chunk in bounded_stream(
                    streamed_openai_chunks(url, payload, headers=headers),
                    timeout_seconds=float(getattr(self.config, "timeout_seconds", None) or 180.0),
                ):
                    stream_state["yielded_any"] = True
                    yield chunk
                    if chunk.done:
                        return
                if stream_state["yielded_any"]:
                    return
        raise RuntimeError("provider stream ended without a terminal chunk")

    def _require_api_key(self) -> None:
        if self.config.auth_env and not os.environ.get(self.config.auth_env):
            raise RuntimeError(f"Missing API key environment variable: {self.config.auth_env}")
