from __future__ import annotations

import asyncio
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app_lifespan import (  # noqa: E402
    AppLifecycleCallbacks,
    build_app_lifespan,
)


class _Server:
    def __init__(self) -> None:
        self.started = False
        self.stopped = False

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True


class _Executor:
    def __init__(self) -> None:
        self.shutdown_args = None

    def shutdown(self, **kwargs) -> None:
        self.shutdown_args = kwargs


def test_lifespan_owns_background_start_and_shutdown_order() -> None:
    interaction = _Server()
    ldap = _Server()
    dns = _Server()
    maintenance = _Server()
    executor = _Executor()
    reindex_pending = threading.Event()
    worker_stop = threading.Event()
    reconcile_started = threading.Event()
    warm_started = threading.Event()
    runtime = SimpleNamespace(
        interaction_server=interaction,
        ldap_interaction_server=ldap,
        dns_interaction_server=dns,
        knowledge_maintenance_daemon=maintenance,
        active_knowledge_catalog_store=SimpleNamespace(reindex=lambda: None),
        knowledge_reindex_lock=threading.RLock(),
        knowledge_reindex_pending=reindex_pending,
        control_plane_worker_stop=worker_stop,
        graph_continuation_executor=executor,
    )
    app = SimpleNamespace(
        state=SimpleNamespace(warm_cold_start=warm_started.set)
    )

    def reindex_loop(*, knowledge_reindex_pending, **_: object) -> None:
        knowledge_reindex_pending.wait()

    def reconcile(*, runtime: object, created_before: object) -> None:
        reconcile_started.set()

    lifespan = build_app_lifespan(
        lambda: runtime,
        AppLifecycleCallbacks(
            deferred_knowledge_reindex_loop=reindex_loop,
            reconcile_interrupted_report_writer_tasks=reconcile,
        ),
    )

    async def exercise() -> None:
        async with lifespan(app):
            assert interaction.started
            assert ldap.started
            assert dns.started
            assert maintenance.started
            assert warm_started.wait(timeout=1.0)
            assert reconcile_started.wait(timeout=1.0)

    asyncio.run(exercise())

    assert reindex_pending.is_set()
    assert worker_stop.is_set()
    assert executor.shutdown_args == {"wait": False, "cancel_futures": True}
    assert interaction.stopped
    assert ldap.stopped
    assert dns.stopped
    assert maintenance.stopped
