from __future__ import annotations

import os
from typing import Any

from agent.core.models import LLMConfig
from agent.llm.base import (
    LLMResult,
    LLMStreamChunk,
    bearer_headers,
    extract_message_and_tool_calls,
    extract_usage,
    post_json,
    streamed_openai_chunks,
)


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
            "model": self.config.model,
            "messages": messages,
            "temperature": temperature,
        }
        if self.config.max_output_tokens:
            payload["max_tokens"] = int(self.config.max_output_tokens)
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice

        url = self.config.base_url.rstrip("/") + "/" + self.config.api_path.lstrip("/")
        raw = post_json(url, payload, headers=bearer_headers(self.config.auth_env))
        message, tool_calls = extract_message_and_tool_calls(raw)
        return LLMResult(raw=raw, message=message, tool_calls=tool_calls, usage=extract_usage(raw))

    def chat_stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ):
        self._require_api_key()
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": temperature,
        }
        if self.config.max_output_tokens:
            payload["max_tokens"] = int(self.config.max_output_tokens)
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice
        url = self.config.base_url.rstrip("/") + "/" + self.config.api_path.lstrip("/")
        yield from streamed_openai_chunks(url, payload, headers=bearer_headers(self.config.auth_env))

    def _require_api_key(self) -> None:
        if self.config.auth_env and not os.environ.get(self.config.auth_env):
            raise RuntimeError(f"Missing API key environment variable: {self.config.auth_env}")
