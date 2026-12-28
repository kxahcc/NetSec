from __future__ import annotations

import os
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path

import yaml

from agent.runtime import AdapterRegistry, EvaluatorTransport
from netsec_runtime_v3_contracts import TaskAdapterSpec, discover_project_root


ROOT = discover_project_root(Path(__file__))
DEFAULT_CONFIG = ROOT / "configs" / "runtime-v3" / "adapters.yaml"
OPERATOR_CONFIG = ROOT / "runtime" / "config" / "adapters.yaml"
SCHEMA_VERSION = "netsec.runtime_v3_adapters/1"


def _load_adapter_specs(path: Path) -> tuple[TaskAdapterSpec, ...]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8-sig")) or {}
    if not isinstance(payload, Mapping):
        raise ValueError("runtime v3 adapter config must be an object")
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported runtime v3 adapter config schema")
    rows = payload.get("adapters") or ()
    if not isinstance(rows, (list, tuple)):
        raise ValueError("runtime v3 adapter config requires an adapters list")
    specs: list[TaskAdapterSpec] = []
    seen: set[str] = set()
    for row in rows:
        spec = TaskAdapterSpec.model_validate(row)
        if spec.adapter_id in seen:
            raise ValueError(
                f"duplicate runtime v3 adapter: {spec.adapter_id}"
            )
        seen.add(spec.adapter_id)
        specs.append(spec)
    return tuple(specs)


def load_adapter_registry(
    path: str | Path | Sequence[str | Path] | None = None,
    *,
    transport: EvaluatorTransport | None = None,
) -> AdapterRegistry:
    configured = path or os.environ.get("NETSEC_RUNTIME_V3_ADAPTER_CONFIG")
    if isinstance(configured, (list, tuple)):
        paths = tuple(Path(item) for item in configured)
    else:
        paths = (Path(configured or DEFAULT_CONFIG),)
    registry = AdapterRegistry()
    for index, config_path in enumerate(paths):
        for spec in _load_adapter_specs(config_path):
            registry.register(
                spec,
                transport=transport,
                replace=index > 0,
            )
    return registry


class ReloadingAdapterRegistry(AdapterRegistry):
    """Reload declarative adapter files atomically when they change on disk."""

    def __init__(
        self,
        paths: Sequence[str | Path],
        *,
        transport: EvaluatorTransport | None = None,
    ) -> None:
        super().__init__()
        self._paths = tuple(Path(item) for item in paths)
        self._transport = transport
        self._reload_lock = threading.RLock()
        self._signature: tuple[tuple[str, bool, int, int], ...] | None = None
        self._refresh()

    def _current_signature(self) -> tuple[tuple[str, bool, int, int], ...]:
        items: list[tuple[str, bool, int, int]] = []
        for path in self._paths:
            try:
                stat = path.stat()
            except OSError:
                items.append((str(path), False, 0, 0))
            else:
                items.append(
                    (str(path), True, int(stat.st_mtime_ns), int(stat.st_size))
                )
        return tuple(items)

    def _refresh(self) -> None:
        signature = self._current_signature()
        with self._reload_lock:
            if signature == self._signature:
                return
            registry = AdapterRegistry()
            present = 0
            for path in self._paths:
                if not path.exists():
                    continue
                for spec in _load_adapter_specs(path):
                    registry.register(
                        spec,
                        transport=self._transport,
                        replace=present > 0,
                    )
                present += 1
            self._adapters = registry._adapters  # noqa: SLF001 - atomic swap
            self._signature = signature

    def has(self, adapter_id: str) -> bool:
        self._refresh()
        return super().has(adapter_id)

    def spec(self, adapter_id: str) -> TaskAdapterSpec:
        self._refresh()
        return super().spec(adapter_id)

    def specs(self) -> tuple[TaskAdapterSpec, ...]:
        self._refresh()
        return super().specs()

    def compile(
        self,
        adapter_id: str,
        *,
        task_id: str,
        objective_override: str = "",
    ):
        self._refresh()
        return super().compile(
            adapter_id,
            task_id=task_id,
            objective_override=objective_override,
        )

    def evaluator(self, adapter_id: str):
        self._refresh()
        return super().evaluator(adapter_id)

    def evaluator_for_task(self, task):
        self._refresh()
        return super().evaluator_for_task(task)


def load_runtime_adapter_registry(
    *,
    runtime_config_path: str | Path | None = None,
    transport: EvaluatorTransport | None = None,
) -> ReloadingAdapterRegistry:
    explicit = os.environ.get("NETSEC_RUNTIME_V3_ADAPTER_CONFIG", "").strip()
    if explicit:
        paths: tuple[Path, ...] = (Path(explicit),)
    else:
        operator = Path(runtime_config_path or OPERATOR_CONFIG)
        paths = (DEFAULT_CONFIG, operator)
    return ReloadingAdapterRegistry(paths, transport=transport)
