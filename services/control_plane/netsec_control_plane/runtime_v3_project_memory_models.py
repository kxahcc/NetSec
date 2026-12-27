"""Project-owned long-term memory ceiling carried in immutable config snapshots."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from netsec_runtime_v3_contracts import MemoryProfilePolicy

from .runtime_v3_product_base import ProductModel


class ProjectMemoryPolicy(ProductModel):
    """Project memory ceiling and defaults.

    Session, Run and role policies may only narrow these values. Keeping this
    contract separate prevents the aggregate product-model module from becoming
    an unbounded ownership sink.
    """

    mode: Literal["disabled", "read", "read_write"] = "read_write"
    max_records: int = Field(default=8, ge=0, le=100)
    working_ttl_seconds: int = Field(default=86_400, ge=60, le=31_536_000)
    work_session_ttl_seconds: int = Field(
        default=2_592_000,
        ge=60,
        le=31_536_000,
    )
    project_ttl_seconds: int = Field(
        default=15_552_000,
        ge=60,
        le=31_536_000,
    )

    def as_profile_policy(self) -> MemoryProfilePolicy:
        return MemoryProfilePolicy(
            mode=self.mode,
            max_records=self.max_records,
            working_ttl_seconds=self.working_ttl_seconds,
            work_session_ttl_seconds=self.work_session_ttl_seconds,
            project_ttl_seconds=self.project_ttl_seconds,
        )


__all__ = ["ProjectMemoryPolicy"]
