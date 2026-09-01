from __future__ import annotations

import json
import re
from typing import Any, Callable, TypeVar

from langchain_core.output_parsers import BaseOutputParser
from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)

_FENCE_BLOCK = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


def parse_json_model_content(content: Any) -> dict[str, Any]:
    """Parse a JSON object from model text output.

    Some providers reject the ``response_format`` parameter used by LangChain's
    structured-output chains, so model-backed lanes instruct JSON in the prompt
    and parse it here with progressive fallbacks: fenced block, raw payload,
    then every balanced ``{...}`` slice.  Invalid output raises instead of
    silently producing an empty graph lane.
    """

    text = str(content or "").strip()
    if not text:
        raise ValueError("model returned empty content; expected a JSON object")
    for candidate in _json_candidates(text):
        try:
            value = json.loads(candidate)
        except (json.JSONDecodeError, ValueError, TypeError):
            continue
        if isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict):
            # Some providers return a single-element array for one structured
            # item; unwrap it so single-chunk extraction still validates.
            value = value[0]
        if isinstance(value, dict):
            return value
    preview = " ".join(text.split())[:800]
    raise ValueError(f"model output did not contain a parseable JSON object: {preview!r}")


def invoke_structured_text(
    chain: Any,
    input: dict[str, Any],
    schema: type[T],
    *,
    normalize: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> T:
    """Invoke a plain-text chat chain and validate its JSON payload."""

    raw = chain.invoke(input)
    content = _content_text(getattr(raw, "content", raw))
    return _parse_structured_content(content, schema, normalize=normalize)


def _parse_structured_content(
    content: Any,
    schema: type[T],
    *,
    normalize: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> T:
    last_error: Exception | None = None
    valid_payloads: list[tuple[T, int]] = []
    for candidate in _json_candidates(content):
        try:
            payload = json.loads(candidate)
            if not isinstance(payload, dict):
                continue
            if normalize is not None:
                payload = normalize(payload)
            proposal = schema.model_validate(payload)
        except Exception as exc:  # noqa: BLE001 - any candidate may be malformed.
            last_error = exc
            continue
        valid_payloads.append((proposal, _proposal_content_score(proposal)))
    if valid_payloads:
        # Reasoning output often contains an early empty placeholder
        # (e.g. {"items": []}) that validates before the real answer.  Prefer
        # the richest valid payload so a planning stub can never win.
        return max(valid_payloads, key=lambda item: item[1])[0]
    preview = " ".join(content.split())[:600]
    raise ValueError(
        f"model output did not contain a valid {schema.__name__} JSON payload: {preview!r}"
    ) from last_error


class NetSecPydanticOutputParser(BaseOutputParser[Any]):
    """Standard LangChain output parser for prompt-instructed JSON schemas.

    Providers that reject ``response_format`` still return JSON as plain text;
    this parser keeps the same progressive fallbacks (fenced block, raw object,
    balanced ``{...}`` slices) while exposing a normal LangChain
    ``BaseOutputParser`` interface for ``prompt | chat_model | parser`` chains.
    """

    schema_model: Any
    normalize: Any = None

    def parse(self, text: str) -> Any:
        return _parse_structured_content(
            _content_text(text),
            self.schema_model,
            normalize=self.normalize,
        )

    def parse_result(self, result: Any, *, partial: bool = False) -> Any:
        del partial
        texts: list[str] = []
        for generation in result:
            content = getattr(generation, "text", None)
            if content is None:
                content = getattr(generation, "message", None)
            texts.append(_content_text(content))
        return self.parse("\n".join(texts))

    @property
    def _type(self) -> str:
        return "netsec_pydantic_json"


class StructuredTextRunnable:
    """Adapter that keeps LangChain chains without ``with_structured_output``.

    Provider compatibility: OpenAI-compatible APIs that reject
    ``response_format`` still accept prompt-instructed JSON.  The returned
    object is the validated Pydantic schema instance, matching the protocol
    expected by knowledge-service callers.
    """

    def __init__(
        self,
        chain: Any,
        schema: type[T],
        *,
        normalize: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self._chain = chain
        self._schema = schema
        self._normalize = normalize

    def invoke(self, input: dict[str, Any]) -> T:
        return invoke_structured_text(
            self._chain,
            input,
            self._schema,
            normalize=self._normalize,
        )


def _json_candidates(text: str) -> list[str]:
    seen: set[str] = set()

    def _add(candidate: str) -> None:
        candidate = candidate.strip()
        if candidate and candidate not in seen:
            seen.add(candidate)

    for match in _FENCE_BLOCK.finditer(text):
        _add(match.group(1))
    _add(text)
    for slice_ in _balanced_json_slices(text):
        _add(slice_)
    return list(seen)


def _balanced_json_slices(text: str) -> list[str]:
    slices: list[str] = []
    start = 0
    while True:
        start = text.find("{", start)
        if start < 0:
            break
        end = _matching_brace(text, start)
        if end > start:
            slices.append(text[start : end + 1])
            start = end + 1
        else:
            start += 1
    return slices


def _matching_brace(text: str, start: int) -> int:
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
                return index
    return -1


def _content_text(content: Any) -> str:
    """Normalize provider content blocks (OpenAI-style lists) to plain text."""

    if isinstance(content, str):
        return content
    if isinstance(content, (list, tuple)):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                text = item.get("text") or item.get("content") or item.get("thinking") or item.get("reasoning")
                if isinstance(text, str):
                    parts.append(text)
        if parts:
            return "\n".join(parts)
    return str(content or "")


def _proposal_content_score(proposal: Any) -> int:
    """Rank structured payloads by how much extractable content they carry."""

    items = getattr(proposal, "items", None)
    if items is not None:
        total = len(items)
        for item in items:
            inner = getattr(item, "proposal", None)
            if inner is None:
                continue
            total += len(getattr(inner, "entities", None) or ()) + len(getattr(inner, "relations", None) or ())
        return total
    entities = getattr(proposal, "entities", None)
    relations = getattr(proposal, "relations", None)
    if entities is not None or relations is not None:
        return len(entities or ()) + len(relations or ())
    return 1
