from __future__ import annotations

import os
import socket
import time
import urllib.error
from typing import Any

from agent.core.models import LLMConfig
from agent.llm.model_names import bare_model_name, provider_supports_stream_usage
from agent.llm.base import (
    LLMResult,
    bearer_headers,
    extract_message_and_tool_calls,
    extract_usage,
    post_json,
    streamed_openai_chunks,
)
from agent.llm.stream_guard import bounded_stream

MAX_PROVIDER_RETRIES = 3


def _supports_zhipu_reasoning_effort(config: LLMConfig) -> bool:
    provider = str(config.provider or "").strip().lower()
    model = str(config.model or "").strip().lower()
    return provider in {"zhipu", "glm"} or model.startswith("glm-5.")


def _apply_reasoning_controls(payload: dict[str, Any], config: LLMConfig) -> None:
    effort = str(config.reasoning_effort or "").strip().lower()
    if not effort or not _supports_zhipu_reasoning_effort(config):
        return
    if effort not in {"low", "high", "max"}:
        return
    payload["thinking"] = {"type": "enabled"}
    payload["reasoning_effort"] = effort


def _is_transient_provider_error(exc: BaseException) -> bool:
    """Return True for network jitter and retryable provider status codes."""

    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in {408, 429} or exc.code >= 500
    return isinstance(exc, (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError, OSError))


def _provider_retry_delay(attempt: int) -> float:
    # 1s, 2s, 4s, 8s backoff capped at 30s; five total attempts absorb
    # transient resets without bouncing the whole Agent task back to ready.
    return min(30.0, float(2 ** attempt))


class OpenAICompatibleProvider:
    """Small OpenAI-compatible chat/completions client used by V2 workers.

    DeepSeek already speaks this shape, but V2 role profiles also need to route
    to OpenAI-compatible gateways such as OpenRouter, SiliconFlow, self-hosted
    vLLM, or vendor-specific compatible endpoints without adding a provider
    class for every brand.
    """

    def __init__(self, config: LLMConfig) -> None:
        self.config = config

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> LLMResult:
        self._require_api_key()
        payload: dict[str, Any] = {
            # The operator may write the route prefix (zhipu/glm-5.3-flash); the endpoint
            # takes the bare model id. Gateways whose ids are namespaced keep them.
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

        url = self.config.base_url.rstrip("/") + "/" + self.config.api_path.lstrip("/")
        headers = bearer_headers(self.config.auth_env)
        last_exc: BaseException | None = None
        timeout_seconds = int(self.config.timeout_seconds or 90)
        retry_count = (
            self.config.max_retries
            if self.config.max_retries is not None
            else max(0, MAX_PROVIDER_RETRIES - 1)
        )
        retry_count = max(0, int(retry_count))
        attempt_count = retry_count + 1
        for attempt in range(1, attempt_count + 1):
            try:
                raw = post_json(url, payload, headers=headers, timeout=timeout_seconds)
                message, tool_calls = extract_message_and_tool_calls(raw)
                return LLMResult(raw=raw, message=message, tool_calls=tool_calls, usage=extract_usage(raw))
            except Exception as exc:  # noqa: BLE001 - provider transport errors are classified below.
                last_exc = exc
                if attempt >= attempt_count or not _is_transient_provider_error(exc):
                    raise
                time.sleep(_provider_retry_delay(attempt))
        raise RuntimeError("no provider attempt was made") from last_exc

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
        last_exc: BaseException | None = None
        retry_count = (
            self.config.max_retries
            if self.config.max_retries is not None
            else max(0, MAX_PROVIDER_RETRIES - 1)
        )
        retry_count = max(0, int(retry_count))
        attempt_count = retry_count + 1
        for attempt in range(1, attempt_count + 1):
            yielded_any = False
            try:
                for chunk in bounded_stream(
                    streamed_openai_chunks(url, payload, headers=headers),
                    timeout_seconds=float(getattr(self.config, "timeout_seconds", None) or 180.0),
                ):
                    yielded_any = True
                    yield chunk
                    if chunk.done:
                        return
            except Exception as exc:  # noqa: BLE001 - provider transport errors are classified below.
                last_exc = exc
                # Never retry a stream that already yielded tokens: the caller
                # already saw partial content, so a fresh request would
                # duplicate observations.  Retry only pre-first-byte resets.
                if yielded_any or attempt >= attempt_count or not _is_transient_provider_error(exc):
                    raise
                time.sleep(_provider_retry_delay(attempt))
        raise RuntimeError("no provider attempt was made") from last_exc

    def _require_api_key(self) -> None:
        if self.config.auth_env and not os.environ.get(self.config.auth_env):
            raise RuntimeError(f"Missing API key environment variable: {self.config.auth_env}")
