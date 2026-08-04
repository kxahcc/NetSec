from __future__ import annotations

import asyncio
import faulthandler
import socket
import sys
import time
from contextlib import contextmanager

import pytest


if sys.platform == "win32":
    # Windows ProactorEventLoop creation calls socket.socketpair() which can
    # block forever after many event loops are created (TestClient creates a
    # fresh loop per request).  SelectorEventLoop avoids the flaky self-pipe
    # path and keeps the full API suite runnable on Windows dev machines.
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    except Exception:
        pass

    # asyncio event-loop creation on Windows calls socket.socketpair(), whose
    # fallback accept() can block forever (randomly, even on the first call).
    # Replace it with a bounded localhost TCP pair + retries so a flaky
    # self-pipe can never hang the whole test session.
    def _bounded_socketpair(*args: object, **kwargs: object) -> tuple[socket.socket, socket.socket]:
        last_exc: Exception | None = None
        for _attempt in range(6):
            listener: socket.socket | None = None
            peer: socket.socket | None = None
            try:
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(3.0)
                peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                peer.settimeout(3.0)
                peer.connect(listener.getsockname())
                left, _address = listener.accept()
                left.settimeout(None)
                peer.settimeout(None)
                return left, peer
            except Exception as exc:  # noqa: BLE001 - retry transient socketpair failures.
                last_exc = exc
                for handle in (listener, peer):
                    if handle is not None:
                        try:
                            handle.close()
                        except Exception:
                            pass
                time.sleep(0.1)
        raise last_exc or OSError("socketpair failed after retries")

    socket.socketpair = _bounded_socketpair  # type: ignore[assignment]


# Starlette TestClient instances that are never used as context managers leak
# an anyio blocking portal (one worker thread each).  After ~40 leaked portals
# the anyio thread limiter is exhausted and every later TestClient request
# blocks forever waiting for a portal thread.  Track every instance and close
# it after each test so the full API suite stays runnable.
_original_testclient_init = None
_created_test_clients: set[object] = set()
_GLOBAL_PORTAL_CM = None
_GLOBAL_PORTAL = None


def _track_test_client_init(self: object, *args: object, **kwargs: object) -> None:
    _original_testclient_init(self, *args, **kwargs)
    _created_test_clients.add(self)


@contextmanager
def _persistent_portal_factory(self: object) -> object:
    """Share one session-global blocking portal across TestClient instances.

    Starlette creates a fresh asyncio event loop per request when a TestClient
    is not used as a context manager.  On Windows each loop creation calls
    socket.socketpair(), which eventually blocks forever after only a handful
    of loops.  One global portal keeps the loop count near zero and makes the
    full API suite runnable on Windows.
    """

    yield _session_global_portal()


def _session_global_portal() -> object:
    global _GLOBAL_PORTAL, _GLOBAL_PORTAL_CM
    if _GLOBAL_PORTAL is None:
        from anyio.from_thread import start_blocking_portal

        _GLOBAL_PORTAL_CM = start_blocking_portal(backend="asyncio")
        _GLOBAL_PORTAL = _GLOBAL_PORTAL_CM.__enter__()
    return _GLOBAL_PORTAL


def pytest_configure() -> None:
    global _original_testclient_init
    from starlette.testclient import TestClient

    if _original_testclient_init is None:
        _original_testclient_init = TestClient.__init__
        TestClient.__init__ = _track_test_client_init  # type: ignore[misc]
    TestClient._portal_factory = _persistent_portal_factory  # type: ignore[attr-defined]


def pytest_sessionfinish() -> None:
    global _GLOBAL_PORTAL, _GLOBAL_PORTAL_CM
    if _GLOBAL_PORTAL_CM is not None:
        try:
            _GLOBAL_PORTAL_CM.__exit__(None, None, None)
        except Exception:
            pass
        _GLOBAL_PORTAL = None
        _GLOBAL_PORTAL_CM = None


@pytest.fixture(autouse=True)
def _close_leaked_test_clients() -> None:
    faulthandler.dump_traceback_later(110, exit=False, file=sys.stderr)
    yield
    faulthandler.cancel_dump_traceback_later()
    clients = list(_created_test_clients)
    _created_test_clients.clear()
    for client in clients:
        try:
            client.close()
        except Exception:
            pass
