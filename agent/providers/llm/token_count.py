"""Token accounting for context compaction and model request planning."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from agent.providers.llm.litellm_provider import litellm_model_name, provider_key


def _canonical_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
    except (TypeError, ValueError):
        return str(value)


@lru_cache(maxsize=8)
def _tiktoken_encoding(model: str = ""):
    import tiktoken

    normalized = str(model or "").strip().lower()
    if normalized:
        try:
            return tiktoken.encoding_for_model(normalized)
        except (KeyError, ValueError):
            pass
    try:
        return tiktoken.get_encoding("o200k_base")
    except (KeyError, ValueError):
        return tiktoken.get_encoding("cl100k_base")


def estimate_token_count(
    value: Any,
    *,
    provider: str = "",
    model: str = "",
) -> int:
    """Return a deterministic, locally computable token estimate.

    LiteLLM's counter is used when a model identity is available because it
    understands provider model aliases and chat-token conventions.  tiktoken
    is the local fallback, and a bounded character estimate is the final
    degradation path for minimal/offline installs.
    """

    text = _canonical_text(value)
    if not text:
        return 0
    normalized_model = str(model or "").strip()
    try:
        encoding = _tiktoken_encoding(normalized_model)
        count = len(encoding.encode(text, disallowed_special=()))
        if count > 0:
            return count
    except Exception:  # noqa: BLE001 - optional tokenizer dependency
        pass
    if normalized_model:
        try:
            import litellm  # type: ignore[import-not-found]

            count = litellm.token_counter(
                model=litellm_model_name(provider_key(provider), normalized_model),
                text=text,
            )
            if isinstance(count, int) and count > 0:
                return count
        except Exception:  # noqa: BLE001 - token accounting must not break a run
            pass
    return max(1, (len(text) + 3) // 4)


__all__ = ["estimate_token_count"]
