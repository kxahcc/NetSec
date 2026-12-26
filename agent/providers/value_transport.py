"""JSON-safe value transport shared by Runtime V3 out-of-process providers."""

from __future__ import annotations

import base64
from collections.abc import Mapping
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel


def encode_transport_value(value: Any) -> Any:
    """Encode Python/Pydantic values into deterministic JSON-safe values."""

    if isinstance(value, bytes):
        return {"__netsec_bytes__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, bytearray):
        return {"__netsec_bytes__": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, Path):
        return {"__netsec_path__": str(value)}
    if isinstance(value, BaseModel):
        return encode_transport_value(value.model_dump(mode="json"))
    if isinstance(value, Enum):
        return encode_transport_value(value.value)
    if isinstance(value, Mapping):
        return {
            str(key): encode_transport_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [encode_transport_value(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def decode_transport_value(value: Any) -> Any:
    """Decode the deterministic envelope produced by encode_transport_value."""

    if isinstance(value, Mapping):
        if set(value) == {"__netsec_bytes__"} and isinstance(
            value["__netsec_bytes__"], str
        ):
            return base64.b64decode(value["__netsec_bytes__"].encode("ascii"))
        if set(value) == {"__netsec_path__"} and isinstance(
            value["__netsec_path__"], str
        ):
            return value["__netsec_path__"]
        return {str(key): decode_transport_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [decode_transport_value(item) for item in value]
    return value


__all__ = ["decode_transport_value", "encode_transport_value"]
