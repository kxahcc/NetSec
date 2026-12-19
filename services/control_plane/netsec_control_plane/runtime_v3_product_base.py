"""Shared primitives for Runtime V3 product contracts and projections."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ProductModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
