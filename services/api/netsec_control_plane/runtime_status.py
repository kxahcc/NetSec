from __future__ import annotations

import ctypes
import gc
import os
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url


CONTROL_PLANE_SERVICE_ID = "netsec-control-plane"
CONTROL_PLANE_API_VERSION = "2.0"
CONTROL_PLANE_CONTRACT_VERSION = "netsec.control_plane/2"
CONTROL_PLANE_CAPABILITIES = (
    "missions",
    "conversations",
    "langgraph_checkpoint_resume_fork",
    "action_requests",
    "agent_runtime",
    "knowledge",
    "skills",
    "reports",
    "runtime_configuration",
    "pgvector_migration",
    "external_mcp_client",
    "websocket_events",
    "sse_events",
)


def process_memory_snapshot() -> dict[str, int | bool | str]:
    """Return process RSS/peak memory without adding a third-party dependency."""

    rss_bytes = 0
    peak_bytes = 0
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            fields = {
                line.split(":", 1)[0]: line.split(":", 1)[1].strip()
                for line in handle
                if ":" in line
            }
        rss_bytes = int(fields.get("VmRSS", "0 kB").split()[0]) * 1024
        peak_kib = fields.get("VmHWM")
        peak_bytes = int(peak_kib.split()[0]) * 1024 if peak_kib else rss_bytes
    except (OSError, ValueError, IndexError):
        peak_bytes = rss_bytes
    if not rss_bytes and os.name == "nt":
        class _ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        try:
            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            psapi.GetProcessMemoryInfo.argtypes = (
                ctypes.c_void_p,
                ctypes.POINTER(_ProcessMemoryCounters),
                ctypes.c_ulong,
            )
            psapi.GetProcessMemoryInfo.restype = ctypes.c_bool
            process = kernel32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(
                process,
                ctypes.byref(counters),
                counters.cb,
            ):
                rss_bytes = int(counters.WorkingSetSize)
                peak_bytes = int(counters.PeakWorkingSetSize)
        except (AttributeError, OSError, ValueError):
            peak_bytes = rss_bytes
    return {
        "platform": os.name,
        "rss_bytes": rss_bytes,
        "peak_rss_bytes": peak_bytes,
        "sample_available": rss_bytes > 0,
    }


def release_process_memory() -> dict[str, int | bool | str]:
    """Collect Python cycles and return freed allocator pages on glibc Linux."""

    gc.collect()
    trimmed = False
    if os.name == "posix":
        try:
            libc = ctypes.CDLL("libc.so.6")
            trimmed = bool(libc.malloc_trim(0))
        except (OSError, AttributeError):
            trimmed = False
    return {**process_memory_snapshot(), "malloc_trimmed": trimmed}


class ControlPlaneContract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    service_id: Literal["netsec-control-plane"] = CONTROL_PLANE_SERVICE_ID
    api_version: str = CONTROL_PLANE_API_VERSION
    contract_version: str = CONTROL_PLANE_CONTRACT_VERSION
    build_revision: str = "development"
    capabilities: tuple[str, ...] = Field(default=CONTROL_PLANE_CAPABILITIES)


class DatabaseRuntimeStatus(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: Literal[
        "in_memory",
        "sqlite",
        "postgresql",
        "postgresql_pgvector",
        "connection_failed",
        "unsupported",
    ]
    configured: bool
    persistent: bool
    connected: bool
    dialect: str = ""
    driver: str = ""
    location: str = ""
    pgvector_available: bool = False
    pgvector_version: str | None = None
    vector_retrieval_backend: Literal["disabled", "python_json_cosine", "pgvector_exact", "pgvector_ann"] = "disabled"
    error: str | None = None


def control_plane_contract() -> ControlPlaneContract:
    return ControlPlaneContract(
        build_revision=(
            os.getenv("NETSEC_BUILD_REVISION")
            or os.getenv("GIT_COMMIT")
            or os.getenv("SOURCE_VERSION")
            or "development"
        ).strip()
        or "development"
    )


def database_runtime_status(
    database_url: str | None,
    *,
    engine: Engine | None = None,
    embedding_enabled: bool = False,
    pgvector_retrieval_enabled: bool = False,
    pgvector_retrieval_backend: str = "",
) -> DatabaseRuntimeStatus:
    if not database_url:
        return DatabaseRuntimeStatus(
            mode="in_memory",
            configured=False,
            persistent=False,
            connected=True,
            vector_retrieval_backend="disabled" if not embedding_enabled else "python_json_cosine",
        )

    try:
        url = make_url(database_url)
    except Exception as exc:
        return DatabaseRuntimeStatus(
            mode="connection_failed",
            configured=True,
            persistent=False,
            connected=False,
            error=f"invalid_database_url: {type(exc).__name__}",
        )

    dialect = url.get_backend_name().lower()
    driver = url.get_driver_name().lower()
    location = _database_location(url)
    if dialect == "sqlite":
        mode = "sqlite"
    elif dialect in {"postgresql", "postgres"}:
        mode = "postgresql"
    else:
        mode = "unsupported"
    persistent_backend = mode in {"sqlite", "postgresql"}

    connected = engine is not None
    error: str | None = None
    pgvector_available = False
    pgvector_version: str | None = None
    if engine is not None:
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
                connected = True
                if dialect in {"postgresql", "postgres"}:
                    row = connection.execute(
                        text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
                    ).scalar_one_or_none()
                    if row:
                        pgvector_available = True
                        pgvector_version = str(row)
                        mode = "postgresql_pgvector"
        except Exception as exc:
            connected = False
            mode = "connection_failed"
            error = f"database_probe_failed: {type(exc).__name__}: {exc}"

    vector_backend: Literal["disabled", "python_json_cosine", "pgvector_exact", "pgvector_ann"]
    if not embedding_enabled:
        vector_backend = "disabled"
    elif pgvector_available and pgvector_retrieval_backend in {"pgvector_ann", "pgvector_exact"}:
        vector_backend = pgvector_retrieval_backend
    elif pgvector_retrieval_enabled and pgvector_available:
        vector_backend = "pgvector_ann"
    else:
        vector_backend = "python_json_cosine"

    return DatabaseRuntimeStatus(
        mode=mode,
        configured=True,
        persistent=persistent_backend,
        connected=connected,
        dialect=dialect,
        driver=driver,
        location=location,
        pgvector_available=pgvector_available,
        pgvector_version=pgvector_version,
        vector_retrieval_backend=vector_backend,
        error=error,
    )


def _database_location(url: Any) -> str:
    backend = str(url.get_backend_name()).lower()
    if backend == "sqlite":
        return str(url.database or ":memory:")
    host = str(url.host or "")
    port = f":{url.port}" if url.port else ""
    database = f"/{url.database}" if url.database else ""
    return f"{host}{port}{database}" or backend
