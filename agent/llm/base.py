from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol
import json
import os
import urllib.error
import urllib.request


@dataclass(frozen=True)
class LLMResult:
    raw: dict[str, Any]
    message: dict[str, Any]
    tool_calls: tuple[dict[str, Any], ...]
    usage: dict[str, int] = field(default_factory=dict)


class LLMProvider(Protocol):
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> LLMResult:
        ...


def extract_message_and_tool_calls(raw: dict[str, Any]) -> tuple[dict[str, Any], tuple[dict[str, Any], ...]]:
    if isinstance(raw.get("message"), dict):
        message = dict(raw["message"])
    else:
        choices = raw.get("choices") or []
        message = dict(choices[0].get("message") or {}) if choices else {}
    tool_calls = message.get("tool_calls") or raw.get("tool_calls") or ()
    return message, tuple(tool_calls)


def extract_usage(raw: dict[str, Any]) -> dict[str, int]:
    usage = raw.get("usage") if isinstance(raw, dict) else None
    if not isinstance(usage, dict):
        return {}
    result: dict[str, int] = {}
    for key, value in usage.items():
        if isinstance(value, bool):
            continue
        try:
            result[str(key)] = int(value)
        except (TypeError, ValueError):
            continue

    # Providers expose prompt-cache accounting under different compatible
    # shapes. Preserve their top-level counters and add stable canonical fields
    # for budgets, events and UI diagnostics.
    prompt_details = usage.get("prompt_tokens_details")
    if isinstance(prompt_details, dict):
        cached_tokens = _usage_int(prompt_details.get("cached_tokens"))
        if cached_tokens is not None:
            result.setdefault("cached_prompt_tokens", cached_tokens)
        cache_write_tokens = _usage_int(
            prompt_details.get("cache_creation_tokens")
            or prompt_details.get("cache_write_tokens")
        )
        if cache_write_tokens is not None:
            result.setdefault("cache_write_prompt_tokens", cache_write_tokens)

    cached_tokens = _first_usage_int(
        usage,
        "prompt_cache_hit_tokens",
        "cache_read_input_tokens",
        "cached_tokens",
    )
    if cached_tokens is not None:
        result.setdefault("cached_prompt_tokens", cached_tokens)
    uncached_tokens = _first_usage_int(
        usage,
        "prompt_cache_miss_tokens",
        "cache_creation_input_tokens",
    )
    if uncached_tokens is not None:
        result.setdefault("uncached_prompt_tokens", uncached_tokens)
    return result


def _first_usage_int(usage: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        number = _usage_int(usage.get(key))
        if number is not None:
            return number
    return None


def _usage_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def usage_from_result(result: Any) -> dict[str, int]:
    direct = getattr(result, "usage", None)
    if isinstance(direct, dict) and direct:
        return {str(key): int(value) for key, value in direct.items() if isinstance(value, int)}
    raw = getattr(result, "raw", None)
    if isinstance(raw, dict):
        return extract_usage(raw)
    return {}


def post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: int = 120) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"LLM API HTTP {exc.code}: {body}") from exc


def bearer_headers(auth_env: str | None = None) -> dict[str, str]:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if auth_env:
        token = os.environ.get(auth_env)
        if token:
            headers["Authorization"] = f"Bearer {token}"
    return headers
