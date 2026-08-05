from __future__ import annotations

import json
import re
from typing import Any, TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)

_FENCE_BLOCK = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


def parse_json_model_content(content: Any) -> dict[str, Any]:
    """Parse a JSON object from model text output.

    Some providers reject the ``response_format`` parameter used by LangChain's
    structured-output chains, so model-backed lanes instruct JSON in the prompt
    and parse it here with progressive fallbacks: fenced block, raw payload,
    then the first balanced ``{...}`` slice.  Invalid output raises instead of
    silently producing an empty graph lane.
    """

    text = str(content or "").strip()
    if not text:
        raise ValueError("model returned empty content; expected a JSON object")
    candidates: list[str] = []
    fence_match = _FENCE_BLOCK.search(text)
    if fence_match:
        candidates.append(fence_match.group(1).strip())
    candidates.append(text)
    for candidate in candidates:
        if not candidate:
            continue
        try:
            value = json.loads(candidate)
        except (json.JSONDecodeError, ValueError, TypeError):
            continue
        if isinstance(value, dict):
            return value
    sliced = _json_object_slice(text)
    if sliced:
        try:
            value = json.loads(sliced)
        except (json.JSONDecodeError, ValueError, TypeError):
            value = None
        if isinstance(value, dict):
            return value
    raise ValueError("model output did not contain a parseable JSON object")


def invoke_structured_text(chain: Any, input: dict[str, Any], schema: type[T]) -> T:
    """Invoke a plain-text chat chain and validate its JSON payload."""

    raw = chain.invoke(input)
    content = getattr(raw, "content", raw)
    payload = parse_json_model_content(content)
    return schema.model_validate(payload)


class StructuredTextRunnable:
    """Adapter that keeps LangChain chains without ``with_structured_output``.

    Provider compatibility: OpenAI-compatible APIs that reject
    ``response_format`` still accept prompt-instructed JSON.  The returned
    object is the validated Pydantic schema instance, matching the protocol
    expected by knowledge-service callers.
    """

    def __init__(self, chain: Any, schema: type[T]) -> None:
        self._chain = chain
        self._schema = schema

    def invoke(self, input: dict[str, Any]) -> T:
        return invoke_structured_text(self._chain, input, self._schema)


def _json_object_slice(text: str) -> str:
    start = text.find("{")
    if start < 0:
        return ""
    depth = 0
    in_string = False
    escape = False
    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return ""
