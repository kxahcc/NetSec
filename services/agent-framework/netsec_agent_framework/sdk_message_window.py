"""LangChain-backed message window utilities.

Generic provider history concerns do not belong in the security domain layer.
This module owns the boundary that uses LangChain's official message
conversion, approximate token counting and trimming, while callers retain their
own durable typed state and evidence semantics.
"""

from __future__ import annotations

import json
from functools import lru_cache
from collections.abc import Iterable, Mapping
from typing import Any

from langchain_core.messages import (
    AIMessage,
    BaseMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
    trim_messages,
)
from langchain_core.messages.utils import (
    convert_to_messages,
)


def _provider_content(message: BaseMessage) -> Any:
    return message.content


def provider_message_dict(message: BaseMessage) -> dict[str, Any]:
    """Convert one LangChain message back to the provider-neutral dict shape."""

    if isinstance(message, AIMessage):
        row: dict[str, Any] = {
            "role": "assistant",
            "content": _provider_content(message),
        }
        calls: list[dict[str, Any]] = []
        for call in message.tool_calls:
            name = str(call.get("name") or "")
            if not name:
                continue
            arguments = call.get("args")
            calls.append(
                {
                    "id": str(call.get("id") or ""),
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": json.dumps(
                            arguments if isinstance(arguments, Mapping) else {},
                            ensure_ascii=False,
                            separators=(",", ":"),
                        ),
                    },
                }
            )
        if calls:
            row["tool_calls"] = calls
        return row
    if isinstance(message, ToolMessage):
        return {
            "role": "tool",
            "content": _provider_content(message),
            "tool_call_id": str(message.tool_call_id or ""),
            **({"name": str(message.name)} if message.name else {}),
        }
    if isinstance(message, SystemMessage):
        return {"role": "system", "content": _provider_content(message)}
    if isinstance(message, HumanMessage):
        return {"role": "user", "content": _provider_content(message)}
    role = {
        "human": "user",
        "ai": "assistant",
        "system": "system",
        "tool": "tool",
    }.get(str(message.type or ""), "user")
    return {
        "role": role,
        "content": _provider_content(message),
        **({"name": str(message.name)} if message.name else {}),
    }


def message_token_count(messages: Iterable[Mapping[str, Any]]) -> int:
    rows = _sdk_safe_rows(messages)
    return sum(
        _text_token_count(
            json.dumps(provider_message_dict(message), ensure_ascii=False, default=str)
        )
        + 3
        for message in convert_to_messages(rows)
    )


def trim_message_window(
    messages: Iterable[Mapping[str, Any]],
    *,
    max_tokens: int,
) -> tuple[dict[str, Any], ...]:
    """Keep the newest provider-valid suffix within ``max_tokens``.

    LangChain preserves AI/tool call pairs and knows the approximate token
    counter.  The caller is responsible for adding a durable domain summary for
    anything omitted from the window.
    """

    rows = _sdk_safe_rows(messages)
    if max_tokens <= 0 or not rows:
        return tuple(rows)
    kept = trim_messages(
        convert_to_messages(rows),
        max_tokens=max(1, int(max_tokens)),
        token_counter=_base_message_token_count,
        strategy="last",
        allow_partial=False,
        include_system=False,
    )
    rows_out = [provider_message_dict(message) for message in kept]
    while rows_out and str(rows_out[0].get("role") or "") == "tool":
        rows_out.pop(0)
    return tuple(rows_out)


@lru_cache(maxsize=1)
def _tokenizer() -> Any:
    try:
        import tiktoken

        return tiktoken.get_encoding("cl100k_base")
    except Exception:  # noqa: BLE001 - minimal installs keep the SDK fallback.
        return None


def _text_token_count(text: str) -> int:
    encoding = _tokenizer()
    if encoding is None:
        return max(1, len(str(text or "")) // 4)
    return len(encoding.encode(str(text or ""), disallowed_special=()))


def _base_message_token_count(messages: Any) -> int:
    rows = [messages] if isinstance(messages, BaseMessage) else list(messages)
    return sum(
        _text_token_count(
            json.dumps(provider_message_dict(row), ensure_ascii=False, default=str)
        )
        + 3
        for row in rows
        if isinstance(row, BaseMessage)
    )


def _sdk_safe_rows(
    messages: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Normalize historical rows LangChain cannot parse without losing data."""

    rows: list[dict[str, Any]] = []
    active_tool_ids: set[str] = set()
    for raw in messages:
        if not isinstance(raw, Mapping):
            continue
        row = dict(raw)
        role = str(row.get("role") or "")
        if role == "assistant":
            active_tool_ids = {
                str(call.get("id") or "")
                for call in (row.get("tool_calls") or ())
                if isinstance(call, Mapping) and str(call.get("id") or "")
            }
            rows.append(row)
            continue
        if role == "tool":
            call_id = str(row.get("tool_call_id") or "")
            if call_id and call_id in active_tool_ids:
                rows.append(row)
                active_tool_ids.discard(call_id)
            else:
                rows.append(
                    {
                        "role": "user",
                        "content": "Tool result (unpaired): "
                        + str(row.get("content") or "")[:1200],
                    }
                )
            continue
        rows.append(row)
        active_tool_ids = set()
    return rows
