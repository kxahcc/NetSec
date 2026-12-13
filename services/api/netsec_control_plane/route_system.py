from __future__ import annotations

import asyncio
import gc
import json
import logging
import sys
import tracemalloc
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any
from pathlib import Path
import anyio
from fastapi import Query
from netsec_skill_service import SkillStatus
from netsec_knowledge_service import (
    KnowledgeQuery,
    KnowledgeStatus,
)
from netsec_web_intel_agent import (
    LocalPassiveCommandRunner,
    LocalWebSurfaceCommandRunner,
)
from .conversation_memory import (
    ConversationMemoryQuery,
    build_conversation_memory_snapshot,
)
from .context_planner import _required_tool_ids
from .model_config import (
    model_provider_capability,
)
from .runtime_status import (
    build_runtime_metadata,
    control_plane_contract,
    database_runtime_status,
)
from .tool_capabilities import (
    build_agent_tool_catalog,
    build_platform_tool_inventory,
)
from .app_helpers import (
    _agent_runtime_cache,
    _agent_runtime_cache_lock,
    _build_agent_context_response,
    _install_hint_for_system_tool,
    _langgraph_checkpoint_uri,
    _live_report_cache,
    _mission_projection_cache,
    _mission_projection_cache_lock,
    _redacted_checkpoint_location,
    _search_agent_knowledge,
    _system_status_recommended_actions,
    _websocket_transport_supported,
)
from .app_models import (
    AgentContextRequest,
)

_LOGGER = logging.getLogger("netsec_control_plane.system_status")


def _timed_stage(label: str, call: Any) -> Any:
    """Run one projection stage and log it when it is slow.

    ``/system/status`` reads the knowledge catalog, the MCP configuration, the
    Kali tool inventory, the Skill registry and the database.  Without stage
    timings a slow deployment gives no clue which of them dominated, so the
    number is recorded here instead of being re-derived from a profiler.
    """

    started = time.perf_counter()
    try:
        return call()
    finally:
        elapsed = time.perf_counter() - started
        if elapsed >= 1.0:
            _LOGGER.warning("system/status stage %s took %.2fs", label, elapsed)


def _make_stage_cache() -> Any:
    """App-scoped short-TTL cache for the expensive /system/status stages.

    The endpoint itself is a 5s-TTL projection, but several of its stages cost
    seconds each (knowledge catalog enumeration, MCP status aggregation, the
    runtime configuration snapshot).  Recomputing all of them every five
    seconds kept a core busy continuously, which then slowed every other
    request -- the projection was feeding its own contention.  Each stage now
    has its own TTL, so a refresh usually re-reads cached parts.  The cache is
    created per app instance: a module-level cache would leak between the
    independently constructed apps used by tests and embedded daemons.
    """

    entries: dict[str, tuple[float, Any]] = {}
    build_locks: dict[str, threading.Lock] = {}
    lock = threading.Lock()
    refresh_semaphore = threading.Semaphore(1)

    def _build(label: str, max_age_seconds: float, call: Any, label_lock: Any) -> None:
        with label_lock:
            with lock:
                entry = entries.get(label)
                if entry is not None and time.monotonic() - entry[0] <= max_age_seconds:
                    return
            value = _timed_stage(label, call)
            with lock:
                entries[label] = (time.monotonic(), value)

    def _refresh(label: str, max_age_seconds: float, call: Any) -> None:
        try:
            # Stage refreshes are filesystem/database heavy. Starting all of
            # them at once made /system/status compete with the active Host
            # worker for the whole core; serial refreshes preserve the stale
            # response while bounding background load.
            with refresh_semaphore:
                with lock:
                    label_lock = build_locks.setdefault(label, threading.Lock())
                _build(label, max_age_seconds, call, label_lock)
        except Exception:  # noqa: BLE001 - a background refresh must never be fatal
            _LOGGER.warning("system/status stage %s background refresh failed", label, exc_info=True)

    def cached(label: str, max_age_seconds: float, call: Any) -> Any:
        now = time.monotonic()
        with lock:
            entry = entries.get(label)
            if entry is not None and now - entry[0] <= max_age_seconds:
                return entry[1]
            stale = entry[1] if entry is not None else None
        if stale is None:
            # Nothing to serve yet: build inline (this is the startup path, and
            # it is single-flight per stage so concurrent callers share it).
            with lock:
                label_lock = build_locks.setdefault(label, threading.Lock())
            _build(label, max_age_seconds, call, label_lock)
            with lock:
                return entries[label][1]
        # Stale-while-revalidate.  These stages are a status projection whose
        # rebuilds are seconds long under console load (measured 3-9s each
        # while a burst of reconnected tabs polls), so making the request wait
        # for the refresh is what turned a warm endpoint into a 20s+ answer.
        # Serve the last value and refresh behind the request instead.
        threading.Thread(
            target=_refresh,
            args=(label, max_age_seconds, call),
            name=f"system-status-refresh-{label}",
            daemon=True,
        ).start()
        return stale

    return cached


def register_system_routes(
    app: Any,
    *,
    _agent_worker_status_snapshot: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_store: Any,
    active_model_config_store: Any,
    active_settings: Any,
    active_skill_draft_store: Any,
    active_skill_registry: Any,
    active_store: Any,
    runtime_config_snapshot: Any,
    runtime: Any,
) -> None:
    # First-run status is a projection over the whole deployment: knowledge
    # catalog enumeration, MCP connector status, the Kali tool inventory and a
    # database round-trip.  It is read by the Agent worker daemon on every poll
    # and by the Web console, so recomputing it on every request kept a core
    # busy for no operator-visible gain.  A short TTL keeps it honest while
    # making repeats free; ``?refresh=true`` bypasses this result cache and
    # re-assembles from the stage caches (stages keep their own TTLs, so it is
    # not a full cold rebuild, which measured ~47s and would hang the caller).
    system_status_cache: dict[str, tuple[float, dict[str, Any]]] = {}
    system_status_cache_lock = threading.Lock()
    # The projection costs seconds (knowledge catalog enumeration, MCP status,
    # tool inventory, database round-trips).  A TTL shorter than the build time
    # made the endpoint rebuild continuously, which is what kept a core busy and
    # slowed every other request.  Twenty seconds of staleness on a status page
    # (and on the worker daemon's readiness read) is invisible to operators.
    system_status_cache_max_age_seconds = 20.0
    system_status_build_gate = asyncio.Lock()
    # Held (non-blocking claim) while a background refresh of the assembled
    # payload runs, so a burst of reconnecting tabs cannot start several.
    system_status_refresh_lock = threading.Lock()
    _cached_stage = _make_stage_cache()
    system_status_cache_path = (
        Path(active_settings.system_config_path).parent.parent
        / "state"
        / "system-status-cache.json"
    )

    def _load_persisted_system_status() -> dict[str, Any] | None:
        try:
            payload = json.loads(system_status_cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return None
        if (
            not isinstance(payload, dict)
            or payload.get("schema_version") != "netsec.system_status/2"
        ):
            return None
        return payload

    def _persist_system_status(payload: dict[str, Any]) -> None:
        if not model_cache_matches_settings:
            return
        try:
            system_status_cache_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = system_status_cache_path.with_suffix(".tmp")
            temporary.write_text(
                json.dumps(payload, ensure_ascii=False, sort_keys=True),
                encoding="utf-8",
            )
            temporary.chmod(0o600)
            temporary.replace(system_status_cache_path)
        except OSError:
            _LOGGER.warning("system/status disk cache write failed", exc_info=True)

    try:
        model_cache_matches_settings = (
            Path(active_model_config_store.config_path).resolve()
            == Path(active_settings.model_config_path).resolve()
        )
    except (AttributeError, OSError, TypeError):
        model_cache_matches_settings = False
    persisted_status = (
        _load_persisted_system_status()
        if model_cache_matches_settings
        else None
    )
    if persisted_status is not None:
        # A status card may tolerate one refresh cycle of staleness; it must not
        # make the first request after a control-plane restart scan the full
        # knowledge/tool/MCP corpus. Serve the last durable reading immediately
        # and let the existing stale-while-revalidate path refresh it.
        with system_status_cache_lock:
            system_status_cache["system-status"] = (
                time.monotonic() - system_status_cache_max_age_seconds - 1.0,
                persisted_status,
            )

    def _refresh_system_status() -> None:
        try:
            payload = _build_system_status()
        except Exception:  # noqa: BLE001 - a background refresh must never be fatal
            _LOGGER.warning("system/status background refresh failed", exc_info=True)
        else:
            _persist_system_status(payload)
            with system_status_cache_lock:
                system_status_cache["system-status"] = (time.monotonic(), payload)
        finally:
            system_status_refresh_lock.release()

    def _build_system_status() -> dict[str, Any]:
        """Global first-run status before an engagement exists.

        Engagement readiness remains the source of truth for a concrete run.
        This endpoint is intentionally engagement-free so the Web product can
        guide first-time operators through API, model, Knowledge, embedding,
        MCP and native Kali Tool Runtime setup before they create a task.
        """

        model_provider_status = active_model_config_store.get_status()
        model_capability = model_provider_capability(model_provider_status)
        role_statuses = active_model_config_store.list_role_statuses()
        knowledge_entries = _cached_stage(
            "knowledge_catalog",
            60.0,
            lambda: active_knowledge_catalog_store.list_catalog(
                statuses=tuple(KnowledgeStatus),
                include_expired=True,
            ),
        )
        try:
            skill_draft_count = len(active_skill_draft_store.list_draft_records())
            skill_draft_error = None
        except Exception as exc:
            skill_draft_count = 0
            skill_draft_error = str(exc)
        passive_tools = _cached_stage("passive_tools", 300.0, lambda: LocalPassiveCommandRunner().inspect_tools())
        web_tools = _cached_stage("web_tools", 300.0, lambda: LocalWebSurfaceCommandRunner().inspect_tools())
        mcp_status = _cached_stage("mcp_connectors", 60.0, active_mcp_connector_store.response)
        tool_inventory = _cached_stage(
            "tool_inventory",
            300.0,
            lambda: build_platform_tool_inventory(
                tools_path=active_settings.tools_path,
                mcp_servers_path=active_mcp_connector_store.catalog_path(),
                mcp_runtime_store_path=str(active_mcp_connector_store.config_path),
            ),
        )
        embedding_config = active_settings.knowledge_embedding
        knowledge_schema = (
            _cached_stage("knowledge_schema", 120.0, active_knowledge_sql_store.schema_status)
            if active_knowledge_sql_store is not None
            else None
        )
        database_status = _cached_stage(
            "database_runtime_status",
            30.0,
            lambda: database_runtime_status(
                active_settings.database_url,
                engine=getattr(active_store, "engine", None),
                embedding_enabled=embedding_config.provider != "disabled",
                pgvector_retrieval_enabled=bool(
                    knowledge_schema and knowledge_schema.get("retrieval_backend") == "pgvector_ann"
                ),
            ),
        )
        litellm_missing = not model_capability.litellm_available
        auto_litellm_fallback = (
            model_provider_status.backend in {"", "auto"}
            and model_provider_status.resolved_backend != "litellm"
            and litellm_missing
        )
        selected_backend_unavailable = model_provider_status.resolved_backend == "litellm" and litellm_missing
        backend_status = (
            "fallback"
            if auto_litellm_fallback
            else ("unavailable" if selected_backend_unavailable else "ready")
        )
        role_configured_count = sum(1 for item in role_statuses if item.configured)
        missing_tool_count = int(tool_inventory.metrics.get("missing_dependency_count") or 0)
        blockers: list[str] = []
        warnings: list[str] = []
        if not model_provider_status.configured:
            blockers.append("model_provider_not_configured")
        if not database_status.persistent:
            warnings.append("database_not_persistent")
        if not database_status.connected:
            blockers.append("database_connection_failed")
        if database_status.mode == "postgresql" and not database_status.pgvector_available:
            warnings.append("pgvector_extension_missing")
        if embedding_config.provider == "disabled":
            warnings.append("knowledge_embedding_disabled")
        if missing_tool_count:
            warnings.append("native_kali_tools_missing")
        if skill_draft_error:
            warnings.append("skill_draft_store_has_invalid_entries")
        agent_worker_status = _timed_stage("agent_worker_status", _agent_worker_status_snapshot)
        skills_approved = _cached_stage(
            "skill_registry",
            60.0,
            lambda: active_skill_registry.list_skills(statuses=(SkillStatus.APPROVED,)),
        )
        configuration_snapshot = _cached_stage("configuration", 120.0, runtime_config_snapshot)
        return {
            "schema_version": "netsec.system_status/2",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "api": {
                "schema_version": "netsec.control_plane_health/2",
                **control_plane_contract().model_dump(mode="json"),
                "build": build_runtime_metadata(),
                "status": "ok",
                "host": active_settings.host,
                "port": active_settings.port,
                "auth_enabled": active_settings.auth_enabled,
                "websocket_supported": _websocket_transport_supported(),
                "sse_supported": True,
            },
            "runtime": {
                "runtime_config_path": active_settings.runtime_config_path,
                "tools_path": active_settings.tools_path,
                "database_mode": database_status.mode,
                "database_configured": database_status.configured,
                "database_persistent": database_status.persistent,
                "database_connected": database_status.connected,
                "database_dialect": database_status.dialect,
                "database_driver": database_status.driver,
                "database_location": database_status.location,
                "database_error": database_status.error,
                "pgvector_available": database_status.pgvector_available,
                "pgvector_version": database_status.pgvector_version,
                "vector_retrieval_backend": database_status.vector_retrieval_backend,
                "langgraph_checkpoint_uri": _redacted_checkpoint_location(_langgraph_checkpoint_uri(active_settings)),
                "runtime_v3": {
                    "status": "active",
                    "execution_owner": "runtime_v3_run_manager",
                    "database_path": active_settings.runtime_v3_database_path,
                    "memory_enabled": active_settings.runtime_v3_memory_enabled,
                    "model_secret_path": agent_worker_status.get("model_secret_path", ""),
                    "model_secret_configured": bool(
                        agent_worker_status.get("model_secret_configured", False)
                    ),
                },
                "legacy_compatibility": {
                    "agent_worker": agent_worker_status,
                    "authority": "read_only_retired_probe",
                },
                "agent_execution": {
                    "primary_runtime": "runtime_v3_agent_kernel",
                    "graph_runtime": "runtime_v3_event_sourced",
                    "normal_task_owner": "runtime_v3_run_manager",
                    "maintenance_dispatcher": "runtime_v3_run_manager",
                    "worker_pool_role": "retired",
                    "production_fallbacks": [],
                },
                "configuration": configuration_snapshot,
            },
            "model": {
                "configured": model_provider_status.configured,
                "provider": model_provider_status.provider,
                "model": model_provider_status.model,
                "backend": model_provider_status.backend,
                "resolved_backend": model_provider_status.resolved_backend,
                "litellm_available": model_capability.litellm_available,
                "backend_available": not selected_backend_unavailable,
                "backend_status": backend_status,
                "fallback_active": auto_litellm_fallback,
                "fallback_reason": (
                    "litellm_dependency_unavailable_using_compatible_backend"
                    if auto_litellm_fallback
                    else ("litellm_dependency_unavailable" if selected_backend_unavailable else None)
                ),
                "capability_warnings": list(model_capability.warnings),
                "role_count": len(role_statuses),
                "role_configured_count": role_configured_count,
            },
            "knowledge": {
                "source_count": len(knowledge_entries),
                "active_source_count": sum(1 for item in knowledge_entries if item.source.status == KnowledgeStatus.ACTIVE),
                "embedding_provider": embedding_config.provider,
                "embedding_model": embedding_config.model,
                "embedding_configured": embedding_config.provider != "disabled",
                "vector_retrieval_backend": database_status.vector_retrieval_backend,
                "pgvector_available": database_status.pgvector_available,
                "sql_schema": (
                    knowledge_schema
                ),
            },
            "skills": {
                "approved_count": len(skills_approved),
                "draft_count": skill_draft_count,
                "draft_error": skill_draft_error,
            },
            "mcp": {
                "connector_count": mcp_status.metrics.get("connector_count", 0),
                "enabled_count": mcp_status.metrics.get("enabled_count", 0),
                "approved_server_count": mcp_status.metrics.get("approved_server_count", 0),
                "available_tool_count": mcp_status.metrics.get("available_tool_count", 0),
                "source": mcp_status.source,
            },
            "tools": {
                "registry_path": tool_inventory.registry_path,
                "inventory_schema_version": tool_inventory.schema_version,
                "builtin_total": int(tool_inventory.metrics.get("builtin_total") or 0),
                "builtin_callable": int(tool_inventory.metrics.get("builtin_callable") or 0),
                "adapter_total": int(tool_inventory.metrics.get("adapter_total") or 0),
                "adapter_callable": int(tool_inventory.metrics.get("adapter_callable") or 0),
                "kali_known": int(tool_inventory.metrics.get("kali_known") or 0),
                "kali_detected": int(tool_inventory.metrics.get("kali_detected") or 0),
                "kali_registered": int(tool_inventory.metrics.get("kali_registered") or 0),
                "kali_callable": int(tool_inventory.metrics.get("kali_callable") or 0),
                # The tool catalog is the Kali binaries *plus* the local service
                # integrations (ZAP/Burp/Metasploit RPC); the console's summary
                # lines must count both or they disagree with the tools page.
                "system_integration_total": int(
                    tool_inventory.metrics.get("system_integration_total") or 0
                ),
                "system_integration_callable": int(
                    tool_inventory.metrics.get("system_integration_callable") or 0
                ),
                "external_mcp_total": int(tool_inventory.metrics.get("external_mcp_total") or 0),
                "external_mcp_callable": int(tool_inventory.metrics.get("external_mcp_callable") or 0),
                "passive_total": len(passive_tools),
                "passive_available": sum(1 for item in passive_tools if item.available),
                "web_total": len(web_tools),
                "web_available": sum(1 for item in web_tools if item.available),
                "missing_count": missing_tool_count,
                "missing": [
                    {
                        "name": item.item_id,
                        "binary": item.binary,
                        "install_hint": item.repair_hint or _install_hint_for_system_tool(item.binary),
                        "stage": "native_tool_runtime",
                    }
                    for item in tool_inventory.items
                    if item.layer == "native_adapter" and item.availability == "missing"
                ][:32],
            },
            "blockers": blockers,
            "warnings": warnings,
            "recommended_actions": _system_status_recommended_actions(
                model_configured=model_provider_status.configured,
                database_configured=database_status.persistent and database_status.connected,
                embedding_configured=embedding_config.provider != "disabled",
                missing_tool_count=missing_tool_count,
            ),
        }

    @app.get("/system/status")
    async def system_status(refresh: bool = Query(default=False)) -> dict[str, Any]:
        cache_key = "system-status"

        def _fresh() -> dict[str, Any] | None:
            if refresh:
                return None
            with system_status_cache_lock:
                cached = system_status_cache.get(cache_key)
                if cached is not None and time.monotonic() - cached[0] <= system_status_cache_max_age_seconds:
                    return cached[1]
            return None

        hit = _fresh()
        if hit is not None:
            return hit
        if not refresh:
            with system_status_cache_lock:
                stale = system_status_cache.get(cache_key)
            if stale is not None:
                # Stale-while-revalidate for the assembled projection too.  A
                # burst of console tabs polls this route, and one rebuild is
                # ~0.5s of work: making every tab await the same gate is what
                # left a warm endpoint answering in half a second.  One caller
                # refreshes behind the request; everybody gets the last payload
                # immediately.  Failures are logged and keep the last value.
                if system_status_refresh_lock.acquire(blocking=False):
                    threading.Thread(
                        target=_refresh_system_status,
                        name="system-status-refresh",
                        daemon=True,
                    ).start()
                return stale[1]
        # Single-flight, and an *async* wait: when a burst of console tabs all
        # ask at once (every tab polls this route), the waiters must not each
        # occupy an AnyIO worker thread and a database connection while one
        # build runs.  Only the builder does work; everybody else awaits here
        # and then reads the same cached answer.
        async with system_status_build_gate:
            hit = _fresh()
            if hit is not None:
                return hit
            payload = await anyio.to_thread.run_sync(_build_system_status)
        with system_status_cache_lock:
            _persist_system_status(payload)
            system_status_cache[cache_key] = (time.monotonic(), payload)
        return payload

    def _current_rss_kb() -> int:
        try:
            for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
        except (OSError, ValueError, IndexError):
            return 0
        return 0

    def _cache_counts() -> dict[str, int]:
        with _agent_runtime_cache_lock:
            agent_runtime_count = len(_agent_runtime_cache)
        with _mission_projection_cache_lock:
            mission_projection_count = len(_mission_projection_cache)
        with runtime.task_execution_envelope_cache_lock:
            envelope_count = len(runtime.task_execution_envelope_cache)
        with runtime.model_stream_lock:
            stream_key_count = len(runtime.model_stream_store)
            stream_entry_count = sum(len(entries) for entries in runtime.model_stream_store.values())
        return {
            "agent_runtime_cache": agent_runtime_count,
            "live_report_cache": len(_live_report_cache),
            "mission_projection_cache": mission_projection_count,
            "task_execution_envelope_cache": envelope_count,
            "model_stream_keys": stream_key_count,
            "model_stream_entries": stream_entry_count,
        }

    def _gc_type_readings() -> list[dict[str, int]]:
        counts: Counter[str] = Counter()
        sizes: Counter[str] = Counter()
        for obj in gc.get_objects():
            type_name = type(obj).__name__
            counts[type_name] += 1
            sizes[type_name] += sys.getsizeof(obj)
        return [
            {"type": type_name, "count": counts[type_name], "shallow_bytes": sizes[type_name]}
            for type_name, _ in sizes.most_common(20)
        ]

    def _tracemalloc_readings() -> list[dict[str, int | str]]:
        if not tracemalloc.is_tracing():
            return []
        snapshot = tracemalloc.take_snapshot()
        return [
            {
                "size_bytes": stat.size,
                "count": stat.count,
                "location": str(stat.traceback[-1]),
            }
            for stat in snapshot.statistics("lineno")[:20]
        ]

    @app.get("/system/memory")
    def system_memory(refresh_gc: bool = Query(default=True)) -> dict[str, Any]:
        return {
            "schema_version": "netsec.system_memory/1",
            "rss_kb": _current_rss_kb(),
            "gc_counts": {
                "generation_0": gc.get_count()[0],
                "generation_1": gc.get_count()[1],
                "generation_2": gc.get_count()[2],
            },
            "gc_objects": len(gc.get_objects()) if refresh_gc else None,
            "gc_types": _gc_type_readings() if refresh_gc else [],
            "caches": _cache_counts(),
            "tracemalloc_enabled": tracemalloc.is_tracing(),
            "tracemalloc_top": _tracemalloc_readings(),
        }

    @app.post("/system/memory:trim")
    def trim_system_memory() -> dict[str, Any]:
        before_kb = _current_rss_kb()
        collected = gc.collect()
        returned = 0
        try:
            import ctypes

            libc = ctypes.CDLL("libc.so.6")
            malloc_trim = libc.malloc_trim
            malloc_trim.argtypes = [ctypes.c_size_t]
            malloc_trim.restype = ctypes.c_int
            returned = int(malloc_trim(0))
        except (AttributeError, OSError):
            returned = -1
        return {
            "schema_version": "netsec.system_memory_trim/1",
            "collected_objects": collected,
            "malloc_trim_returned": returned,
            "rss_kb_before": before_kb,
            "rss_kb_after": _current_rss_kb(),
        }

    # Startup warm-up: the first console request after a restart otherwise pays
    # for every stage cache being cold at once (knowledge catalog, MCP status,
    # tool inventory, skills), which is what made the first /system/status slow.
    app.state.system_status_warm = lambda: _build_system_status()

    @app.get("/system/perf:context-assembly")
    def perf_context_assembly() -> dict[str, Any]:
        engagements = active_store.list_engagements()
        if not engagements:
            return {"status": "skipped", "reason": "no_engagement", "duration_ms": 0}
        engagement_id = engagements[-1].engagement_id
        started = time.perf_counter()
        try:
            _build_agent_context_response(
                engagement_id,
                AgentContextRequest(
                    agent_role="supervisor",
                    explicit_goal="context assembly performance benchmark",
                    max_knowledge_hits=1,
                    include_untrusted_knowledge=False,
                ),
                store=active_store,
                model_config_store=active_model_config_store,
                skill_registry=active_skill_registry,
                knowledge_registry=active_knowledge_registry,
                knowledge_sql_store=active_knowledge_sql_store,
                knowledge_embedding_provider=active_knowledge_embedding_provider,
                knowledge_catalog_store=active_knowledge_catalog_store,
                tools_path=active_settings.tools_path,
                mcp_servers_path=active_mcp_connector_store.catalog_path(),
            )
            duration_ms = round((time.perf_counter() - started) * 1000, 1)
        except Exception as exc:  # noqa: BLE001 - benchmark failures are diagnostic.
            duration_ms = round((time.perf_counter() - started) * 1000, 1)
            return {"status": "failed", "error": str(exc)[:300], "duration_ms": duration_ms}
        return {"status": "ok", "engagement_id": engagement_id, "duration_ms": duration_ms}
    @app.get("/system/perf:context-assembly:breakdown")
    def perf_context_assembly_breakdown() -> dict[str, Any]:
        engagements = active_store.list_engagements()
        if not engagements:
            return {"status": "skipped", "reason": "no_engagement"}
        engagement_id = engagements[-1].engagement_id
        events = active_store.list_events(engagement_id)
        breakdown: dict[str, Any] = {"engagement_id": engagement_id, "event_count": len(events)}

        def timed(name: str, callback: Any) -> None:
            started = time.perf_counter()
            try:
                callback()
                breakdown[name] = round((time.perf_counter() - started) * 1000, 1)
            except Exception as exc:  # noqa: BLE001 - breakdown is diagnostic.
                breakdown[name] = {
                    "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                    "error": str(exc)[:200],
                }

        def skills_step() -> None:
            active_skill_registry.list_skills(statuses=(SkillStatus.APPROVED,))

        def tool_catalog_step() -> None:
            build_agent_tool_catalog(
                agent_role="supervisor",
                current_phase="web_surface_assessment",
                tools_path=active_settings.tools_path,
                mcp_servers_path=active_mcp_connector_store.catalog_path(),
                include_hidden=False,
                include_unregistered=True,
                required_tool_ids=_required_tool_ids("supervisor", "web_surface_assessment"),
            )

        def memory_step() -> None:
            build_conversation_memory_snapshot(
                engagement_id=engagement_id,
                events=events,
                query=ConversationMemoryQuery(max_items=40, include_deferred=True),
                embedding_provider=active_knowledge_embedding_provider,
            )

        def knowledge_step() -> None:
            _search_agent_knowledge(
                KnowledgeQuery(query="login sql injection", max_results=4),
                knowledge_registry=active_knowledge_registry,
                knowledge_sql_store=active_knowledge_sql_store,
                knowledge_embedding_provider=active_knowledge_embedding_provider,
                knowledge_catalog_store=active_knowledge_catalog_store,
            )

        def assessment_step() -> None:
            active_store.get_web_assessment(engagement_id)

        def host_runs_step() -> None:
            active_store.list_host_runs(engagement_id)

        timed("skills", skills_step)
        timed("tool_catalog", tool_catalog_step)
        timed("conversation_memory", memory_step)
        timed("knowledge_search", knowledge_step)
        timed("web_assessment", assessment_step)
        timed("host_runs", host_runs_step)
        return {"status": "ok", "breakdown": breakdown}
