from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterator, Protocol
import json
import os
import urllib.error
import urllib.request

from agent.providers.http_transport import urlopen_with_address_fallback


@dataclass(frozen=True)
class LLMResult:
    raw: dict[str, Any]
    message: dict[str, Any]
    tool_calls: tuple[dict[str, Any], ...]
    usage: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class LLMStreamChunk:
    """One incremental model-output delta.

    ``content`` carries assistant text, ``tool_call_deltas`` carries OpenAI
    style incremental tool-call fragments, and ``result`` is set by providers
    that cannot meaningfully stream (recorded replays, fallbacks) so the caller
    can use the exact non-streamed result without re-assembly.
    """

    content: str = ""
    reasoning: str = ""
    tool_call_deltas: tuple[dict[str, Any], ...] = ()
    usage: dict[str, int] = field(default_factory=dict)
    done: bool = False
    result: LLMResult | None = None


class LLMProvider(Protocol):
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
        response_format: dict[str, Any] | None = None,
        max_tokens: int | None = None,
    ) -> LLMResult:
        ...

    def chat_stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> Iterator[LLMStreamChunk]:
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
        "cached_prompt_tokens",
        "cache_read_input_tokens",
        "cached_tokens",
    )
    if cached_tokens is not None:
        result.setdefault("cached_prompt_tokens", cached_tokens)
    uncached_tokens = _first_usage_int(
        usage,
        "prompt_cache_miss_tokens",
        "uncached_prompt_tokens",
        "cache_creation_input_tokens",
    )
    prompt_tokens = _usage_int(result.get("prompt_tokens"))
    if cached_tokens is None and uncached_tokens is not None and prompt_tokens is not None:
        cached_tokens = max(0, prompt_tokens - uncached_tokens)
    if uncached_tokens is not None:
        result.setdefault("uncached_prompt_tokens", uncached_tokens)
    elif cached_tokens is not None and prompt_tokens is not None:
        uncached_tokens = max(0, prompt_tokens - cached_tokens)
        result.setdefault("uncached_prompt_tokens", uncached_tokens)
    if cached_tokens is not None and prompt_tokens is not None:
        result.setdefault("cached_prompt_tokens", min(cached_tokens, prompt_tokens))
        if uncached_tokens is not None:
            result["uncached_prompt_tokens"] = min(uncached_tokens, max(0, prompt_tokens - cached_tokens))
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
        merged = {str(key): int(value) for key, value in direct.items() if isinstance(value, int)}
        raw = getattr(result, "raw", None)
        if isinstance(raw, dict):
            canonical = extract_usage(raw)
            for key, value in canonical.items():
                merged.setdefault(key, value)
        return merged
    raw = getattr(result, "raw", None)
    if isinstance(raw, dict):
        return extract_usage(raw)
    return {}


def post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: int = 90) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen_with_address_fallback(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        # Preserve status and response headers for transient classification and
        # Retry-After handling. Boundedly drain the body without echoing it.
        try:
            exc.read(4096)
        except Exception:  # noqa: BLE001 - error body is optional
            pass
        finally:
            try:
                exc.close()
            except Exception:  # noqa: BLE001 - error close is best-effort
                pass
        raise


def post_json_stream(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: int = 120,
) -> Iterator[dict[str, Any]]:
    """POST an OpenAI-compatible request with stream=true and yield SSE JSON."""

    stream_payload = {**payload, "stream": True}
    request = urllib.request.Request(
        url,
        data=json.dumps(stream_payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen_with_address_fallback(request, timeout=timeout) as response:
            for raw_line in response:
                line = raw_line.strip()
                if not line or line.startswith(b":"):
                    continue
                if line.startswith(b"data:"):
                    data = line[5:].strip()
                    if data == b"[DONE]":
                        return
                    yield json.loads(data)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"LLM API HTTP {exc.code}: {body}") from exc


def llm_result_from_stream_chunks(chunks: list[LLMStreamChunk]) -> LLMResult:
    """Reassemble OpenAI-style streamed deltas into a stable LLMResult."""

    content_parts: list[str] = []
    tool_call_slots: dict[int, dict[str, Any]] = {}
    usage: dict[str, int] = {}
    for chunk in chunks:
        if chunk.content:
            content_parts.append(chunk.content)
        for delta in chunk.tool_call_deltas:
            try:
                index = int(delta.get("index", 0))
            except (TypeError, ValueError):
                index = 0
            slot = tool_call_slots.setdefault(
                index,
                {
                    "id": "",
                    "type": "function",
                    "function": {"name": "", "arguments": ""},
                },
            )
            call_id = delta.get("id")
            if call_id:
                slot["id"] = call_id
            function = delta.get("function") if isinstance(delta.get("function"), dict) else {}
            if function.get("name"):
                slot["function"]["name"] = function["name"]
            if function.get("arguments"):
                slot["function"]["arguments"] += function["arguments"]
        if chunk.usage:
            usage = {**usage, **{str(key): int(value) for key, value in chunk.usage.items() if isinstance(value, int)}}
    content = "".join(content_parts)
    tool_calls = tuple(tool_call_slots[index] for index in sorted(tool_call_slots))
    message: dict[str, Any] = {"role": "assistant", "content": content or None}
    if tool_calls:
        message["tool_calls"] = tool_calls
    raw: dict[str, Any] = {"message": message, "tool_calls": tool_calls, "usage": usage}
    return LLMResult(raw=raw, message=message, tool_calls=tool_calls, usage=usage)


def streamed_openai_chunks(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: int = 120,
) -> Iterator[LLMStreamChunk]:
    """Yield LLMStreamChunk deltas from an OpenAI-compatible SSE response."""

    for raw in post_json_stream(url, payload, headers, timeout=timeout):
        choices = raw.get("choices") or []
        delta = dict(choices[0].get("delta") or {}) if choices else {}
        tool_deltas = tuple(dict(item) for item in (delta.get("tool_calls") or ()) if isinstance(item, dict))
        usage = extract_usage(raw) if isinstance(raw.get("usage"), dict) else {}
        yield LLMStreamChunk(
            content=str(delta.get("content") or ""),
            reasoning=str(delta.get("reasoning_content") or ""),
            tool_call_deltas=tool_deltas,
            usage=usage,
        )
    yield LLMStreamChunk(done=True)


def bearer_headers(auth_env: str | None = None) -> dict[str, str]:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if auth_env:
        token = os.environ.get(auth_env)
        if token:
            headers["Authorization"] = f"Bearer {token}"
    return headers
