from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

import yaml

from agent.runtime import AdapterRegistry, EvaluatorTransport
from netsec_runtime_v3_contracts import TaskAdapterSpec


ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG = ROOT / "configs" / "runtime-v3" / "adapters.yaml"
SCHEMA_VERSION = "netsec.runtime_v3_adapters/1"


def load_adapter_registry(
    path: str | Path | None = None,
    *,
    transport: EvaluatorTransport | None = None,
) -> AdapterRegistry:
    config_path = Path(
        path
        or os.environ.get("NETSEC_RUNTIME_V3_ADAPTER_CONFIG")
        or DEFAULT_CONFIG
    )
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8-sig")) or {}
    if not isinstance(payload, Mapping):
        raise ValueError("runtime v3 adapter config must be an object")
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported runtime v3 adapter config schema")
    rows = payload.get("adapters") or ()
    if not isinstance(rows, (list, tuple)):
        raise ValueError("runtime v3 adapter config requires an adapters list")
    registry = AdapterRegistry()
    seen: set[str] = set()
    for row in rows:
        spec = TaskAdapterSpec.model_validate(row)
        if spec.adapter_id in seen:
            raise ValueError(
                f"duplicate runtime v3 adapter: {spec.adapter_id}"
            )
        seen.add(spec.adapter_id)
        registry.register(spec, transport=transport)
    return registry
