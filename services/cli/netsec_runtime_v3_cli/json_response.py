"""Robust JSON object extraction for bounded model responses."""

from __future__ import annotations

import json
import re
from typing import Any


_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", flags=re.IGNORECASE | re.DOTALL)


def decode_json_object(text: str, *, label: str) -> dict[str, Any]:
    """Decode one JSON object, tolerating fences and short surrounding prose."""

    value = str(text or "").lstrip("\ufeff").strip()
    if not value:
        raise ValueError(f"{label} is empty")

    def decode(candidate: str) -> dict[str, Any] | None:
        try:
            decoded = json.loads(candidate.strip())
        except json.JSONDecodeError:
            return None
        return decoded if isinstance(decoded, dict) else None

    for fenced in reversed(_FENCE.findall(value)):
        decoded = decode(fenced)
        if decoded is not None:
            return decoded

    decoded = decode(value)
    if decoded is not None:
        return decoded

    # Accept a JSON object embedded in short prose while ignoring braces
    # that occur inside JSON string literals.
    last_object: dict[str, Any] | None = None
    start = -1
    depth = 0
    in_string = False
    escaped = False
    for index, character in enumerate(value):
        if start < 0:
            if character == "{":
                start = index
                depth = 1
            continue
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                candidate = decode(value[start : index + 1])
                if candidate is not None:
                    last_object = candidate
                start = -1
    if last_object is not None:
        return last_object
    raise ValueError(f"{label} must be a JSON object")


__all__ = ["decode_json_object"]
