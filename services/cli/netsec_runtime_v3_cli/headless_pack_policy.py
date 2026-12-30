"""Resolve capability-pack limits at the headless Provider boundary."""

from __future__ import annotations

from agent.runtime import OPTIONAL_RUNTIME_PACK_IDS
from netsec_runtime_v3_contracts import ExecutionEnvironmentSpec


def headless_allowed_pack_ids(
    environment: ExecutionEnvironmentSpec,
) -> tuple[str, ...] | None:
    raw = environment.limits.get("allowed_packs")
    if not isinstance(raw, (list, tuple)):
        return None
    return tuple(
        str(item)
        for item in raw
        if str(item) not in OPTIONAL_RUNTIME_PACK_IDS
    )
