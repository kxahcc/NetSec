from __future__ import annotations

import contextlib
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from typing import Any, Callable


@dataclass(frozen=True)
class AppLifecycleCallbacks:
    deferred_knowledge_reindex_loop: Callable[..., Any]
    reconcile_interrupted_report_writer_tasks: Callable[..., Any]


def build_app_lifespan(
    runtime_getter: Callable[[], Any],
    callbacks: AppLifecycleCallbacks,
) -> Callable[[Any], Any]:
    @contextlib.asynccontextmanager
    async def lifespan(app: Any):
        runtime = runtime_getter()
        if runtime.interaction_server is not None:
            runtime.interaction_server.start()
        if runtime.ldap_interaction_server is not None:
            runtime.ldap_interaction_server.start()
        if runtime.dns_interaction_server is not None:
            runtime.dns_interaction_server.start()
        if runtime.knowledge_maintenance_daemon is not None:
            runtime.knowledge_maintenance_daemon.start()

        knowledge_reindex_thread = threading.Thread(
            target=partial(
                callbacks.deferred_knowledge_reindex_loop,
                active_knowledge_catalog_store=(
                    runtime.active_knowledge_catalog_store
                ),
                knowledge_reindex_lock=runtime.knowledge_reindex_lock,
                knowledge_reindex_pending=runtime.knowledge_reindex_pending,
            ),
            name="knowledge-deferred-reindex",
            daemon=True,
        )
        knowledge_reindex_thread.start()

        # The stage caches are single-flight. Start their warm-up in the
        # background, then yield the port before expensive projections build.
        warm_cold_start = getattr(app.state, "warm_cold_start", None)
        if callable(warm_cold_start):
            threading.Thread(
                target=warm_cold_start,
                name="control-plane-cold-start-warm",
                daemon=True,
            ).start()
            # Give the warm-up a chance to claim the first cache build before
            # the first user request races it for the same single-flight work.
            time.sleep(0.1)

        report_writer_reconcile_cutoff = datetime.now(timezone.utc)
        threading.Thread(
            target=partial(
                callbacks.reconcile_interrupted_report_writer_tasks,
                runtime=runtime,
                created_before=report_writer_reconcile_cutoff,
            ),
            name="report-writer-startup-reconcile",
            daemon=True,
        ).start()
        try:
            yield
        finally:
            runtime.knowledge_reindex_pending.set()
            knowledge_reindex_thread.join(timeout=2.0)
            runtime.control_plane_worker_stop.set()
            runtime.graph_continuation_executor.shutdown(
                wait=False,
                cancel_futures=True,
            )
            for server_name in (
                "dns_interaction_server",
                "ldap_interaction_server",
                "interaction_server",
            ):
                server = getattr(runtime, server_name, None)
                if server is not None:
                    server.stop()
            if runtime.knowledge_maintenance_daemon is not None:
                runtime.knowledge_maintenance_daemon.stop()

    return lifespan
