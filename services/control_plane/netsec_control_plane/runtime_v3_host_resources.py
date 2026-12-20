"""Best-effort live host/container resource probing for Run admission."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping


@dataclass(frozen=True)
class HostResourceSnapshot:
    cpu_cores: float = 0.0
    load_average_1m: float = 0.0
    memory_total_mb: int = 0
    memory_available_mb: int = 0
    disk_total_mb: int = 0
    disk_free_mb: int = 0
    source: str = "unavailable"
    available: bool = False


@dataclass(frozen=True)
class RunResourceBudget:
    cpu_cores: float = 0.5
    memory_mb: int = 512
    workspace_mb: int = 2048

    def as_dict(self) -> dict[str, float | int]:
        return {
            "cpu_cores": self.cpu_cores,
            "memory_mb": self.memory_mb,
            "workspace_mb": self.workspace_mb,
        }


DEFAULT_RUN_RESOURCE_BUDGET = RunResourceBudget()


def run_resource_budget(source: Any) -> RunResourceBudget:
    """Read a bounded per-Run resource reservation from profile/task metadata."""

    raw: Any = source
    if hasattr(source, "limits"):
        raw = getattr(source, "limits", {}).get("resource_reservation")
    elif isinstance(source, Mapping) and "limits" in source:
        limits = source.get("limits")
        raw = limits.get("resource_reservation") if isinstance(limits, Mapping) else None
    if not isinstance(raw, Mapping):
        return DEFAULT_RUN_RESOURCE_BUDGET
    try:
        cpu = float(raw.get("cpu_cores", DEFAULT_RUN_RESOURCE_BUDGET.cpu_cores))
        memory = int(raw.get("memory_mb", DEFAULT_RUN_RESOURCE_BUDGET.memory_mb))
        workspace = int(
            raw.get("workspace_mb", DEFAULT_RUN_RESOURCE_BUDGET.workspace_mb)
        )
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_RUN_RESOURCE_BUDGET
    if cpu <= 0 or memory <= 0 or workspace <= 0:
        return DEFAULT_RUN_RESOURCE_BUDGET
    return RunResourceBudget(
        cpu_cores=round(cpu, 2),
        memory_mb=memory,
        workspace_mb=workspace,
    )


def _read_text(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _cgroup_cpu_cores(host_cpu: float) -> float | None:
    raw = _read_text("/sys/fs/cgroup/cpu.max")
    if raw:
        parts = raw.split()
        if len(parts) == 2 and parts[0] != "max":
            try:
                quota = float(parts[0])
                period = float(parts[1])
                if quota > 0 and period > 0:
                    return min(host_cpu, quota / period)
            except ValueError:
                pass
    quota_raw = _read_text("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
    period_raw = _read_text("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
    if quota_raw and period_raw:
        try:
            quota = float(quota_raw)
            period = float(period_raw)
            if quota > 0 and period > 0:
                return min(host_cpu, quota / period)
        except ValueError:
            pass
    return None


def _cgroup_memory() -> tuple[int, int] | None:
    limit_raw = _read_text("/sys/fs/cgroup/memory.max")
    current_raw = _read_text("/sys/fs/cgroup/memory.current")
    if limit_raw and limit_raw != "max" and current_raw:
        try:
            limit = int(limit_raw)
            current = int(current_raw)
            if limit > 0:
                mib = 1024 * 1024
                return limit // mib, max(0, limit - current) // mib
        except ValueError:
            pass
    limit_raw = _read_text("/sys/fs/cgroup/memory/memory.limit_in_bytes")
    usage_raw = _read_text("/sys/fs/cgroup/memory/memory.usage_in_bytes")
    if limit_raw and usage_raw:
        try:
            limit = int(limit_raw)
            usage = int(usage_raw)
            if limit > 0 and limit < (1 << 50):
                return limit // (1024 * 1024), max(0, limit - usage) // (1024 * 1024)
        except ValueError:
            pass
    return None


def _procfs_values() -> tuple[int, int, float] | None:
    raw = _read_text("/proc/meminfo")
    if not raw:
        return None
    values: dict[str, int] = {}
    for line in raw.splitlines():
        key, _, rest = line.partition(":")
        parts = rest.strip().split()
        if parts:
            try:
                values[key.strip()] = int(parts[0])
            except ValueError:
                continue
    total_kb = values.get("MemTotal", 0)
    available_kb = values.get("MemAvailable", values.get("MemFree", 0))
    if total_kb <= 0:
        return None
    load = 0.0
    try:
        load = float(_read_text("/proc/loadavg").split()[0])
    except (IndexError, ValueError):
        pass
    return total_kb // 1024, available_kb // 1024, load


def _psutil_values() -> tuple[int, int, float] | None:
    try:
        import psutil  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        memory = psutil.virtual_memory()
        return (
            int(memory.total // (1024 * 1024)),
            int(memory.available // (1024 * 1024)),
            float(psutil.getloadavg()[0]),
        )
    except (AttributeError, OSError):
        return None


def probe_host_resources(workspace: str | Path) -> HostResourceSnapshot:
    """Read current capacity without introducing a hard-coded concurrency cap."""

    disk_path = Path(workspace)
    while not disk_path.exists() and disk_path.parent != disk_path:
        disk_path = disk_path.parent
    try:
        disk = shutil.disk_usage(disk_path)
        disk_total_mb = int(disk.total // (1024 * 1024))
        disk_free_mb = int(disk.free // (1024 * 1024))
    except OSError:
        disk_total_mb = 0
        disk_free_mb = 0

    host_cpu = float(os.cpu_count() or 0)
    cpu_cores = _cgroup_cpu_cores(host_cpu) if host_cpu > 0 else None
    if cpu_cores is None:
        cpu_cores = host_cpu

    memory = _procfs_values()
    source = "procfs"
    if memory is None:
        memory = _psutil_values()
        source = "psutil"
    if memory is None:
        memory_total_mb = memory_available_mb = 0
        load_average_1m = 0.0
        source = "unavailable" if disk_total_mb <= 0 and cpu_cores <= 0 else "partial"
    else:
        memory_total_mb, memory_available_mb, load_average_1m = memory

    cgroup_memory = _cgroup_memory()
    if cgroup_memory is not None:
        limit_mb, free_mb = cgroup_memory
        memory_total_mb = min(memory_total_mb, limit_mb) if memory_total_mb else limit_mb
        memory_available_mb = (
            min(memory_available_mb, free_mb)
            if memory_available_mb
            else free_mb
        )
        source = f"{source}+cgroup" if source != "unavailable" else "cgroup"

    available = cpu_cores > 0 and disk_total_mb > 0 and memory_total_mb > 0
    return HostResourceSnapshot(
        cpu_cores=round(max(0.0, float(cpu_cores)), 2),
        load_average_1m=round(max(0.0, float(load_average_1m)), 2),
        memory_total_mb=max(0, int(memory_total_mb)),
        memory_available_mb=max(0, int(memory_available_mb)),
        disk_total_mb=max(0, int(disk_total_mb)),
        disk_free_mb=max(0, int(disk_free_mb)),
        source=source,
        available=available,
    )


__all__ = [
    "DEFAULT_RUN_RESOURCE_BUDGET",
    "HostResourceSnapshot",
    "RunResourceBudget",
    "probe_host_resources",
    "run_resource_budget",
]
