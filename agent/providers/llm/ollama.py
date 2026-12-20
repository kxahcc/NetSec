from __future__ import annotations

from typing import Any

from agent.providers.llm.config import LLMConfig
from agent.providers.llm.base import LLMResult, extract_message_and_tool_calls, post_json


class OllamaProvider:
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
    ) -> LLMResult:
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": temperature,
        }
        if self.config.max_output_tokens:
            payload["options"] = {"num_predict": int(self.config.max_output_tokens)}
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice
        if response_format and str(response_format.get("type") or "") == "json_object":
            payload["format"] = "json"

        url = self.config.base_url.rstrip("/") + "/" + self.config.api_path.lstrip("/")
        raw = post_json(url, payload, headers={"Content-Type": "application/json", "Accept": "application/json"})
        message, tool_calls = extract_message_and_tool_calls(raw)
        return LLMResult(raw=raw, message=message, tool_calls=tool_calls)
