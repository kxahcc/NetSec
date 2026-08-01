from __future__ import annotations

import json
import os
from typing import Any

from agent.core.models import LLMConfig
from agent.llm.base import (
    LLMResult,
    LLMStreamChunk,
    extract_message_and_tool_calls,
    extract_usage,
    post_json,
    streamed_openai_chunks,
)


class DeepSeekProvider:
    def __init__(self, config: LLMConfig) -> None:
        self.config = config

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> LLMResult:
        token = os.environ.get(self.config.auth_env)
        if not token:
            raise RuntimeError(f"Missing API key environment variable: {self.config.auth_env}")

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
        raw = post_json(
            url,
            payload,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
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
        token = os.environ.get(self.config.auth_env)
        if not token:
            raise RuntimeError(f"Missing API key environment variable: {self.config.auth_env}")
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
        yield from streamed_openai_chunks(
            url,
            payload,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "text/event-stream",
            },
        )
