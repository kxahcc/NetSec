from __future__ import annotations

from collections.abc import Callable
from typing import Any


ParserFn = Callable[[str, str], list[dict[str, Any]]]

_PARSERS: dict[str, ParserFn] = {}


def register_parser(name: str, parser: ParserFn, *, replace: bool = False) -> None:
    key = str(name).strip()
    if not key:
        raise ValueError("Parser name cannot be empty.")
    if key in _PARSERS and not replace:
        raise ValueError(f"Parser already registered: {key}")
    _PARSERS[key] = parser


def get_parser(name: str | None) -> ParserFn | None:
    if not name:
        return None
    return _PARSERS.get(str(name))


def list_parsers() -> list[str]:
    return sorted(_PARSERS)
