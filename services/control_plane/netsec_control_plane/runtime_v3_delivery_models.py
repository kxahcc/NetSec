"""Typed official-delivery projection for Runtime V3 product views."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from .runtime_v3_product_base import ProductModel


class ProjectDeliveryOutcome(ProductModel):
    run_id: str
    work_session_id: str = ""
    delivery_mode: str = ""
    adapter_id: str = ""
    status: Literal[
        "accepted", "rejected", "pending", "unknown", "unverified"
    ] = "unverified"
    answer_present: bool = False
    answer: str = ""
    answer_sha256: str = ""
    confirmed_results: tuple[str, ...] = Field(default_factory=tuple)
    evaluator_completion: str = ""
    completed_count: int | None = Field(default=None, ge=0)
    total_count: int | None = Field(default=None, ge=1)
    submission_id: str = ""
    score: float | None = None
    evaluator_message: str = ""
    terminal_status: str = ""
    terminal_reason: str = ""
    sequence: int = Field(default=0, ge=0)
