"""Shared SQLite helpers for R2 product stores."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from .runtime_v3_product_models import utc_now


def parse_dt(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=utc_now().tzinfo)
    return parsed


def json_load(value: str, default: Any) -> Any:
    if not value:
        return default
    return json.loads(value)
