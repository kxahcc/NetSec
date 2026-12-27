from __future__ import annotations

import asyncio
import faulthandler
import os
import socket
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest


_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)
for _relative in (
    "packages/contracts",
    "services/control_plane",
    "services/execution",
    "services/web_intel",
    "services/knowledge",
    "services/skills",
    "services/cli",
):
    _path = str(Path(_REPO_ROOT) / _relative)
    if _path not in sys.path:
        sys.path.insert(0, _path)


os.environ.setdefault("NETSEC_RUNTIME_V3_AUTO_RECOVER", "0")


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
    try:
        from starlette.testclient import TestClient
    except ModuleNotFoundError:
        # Documentation-only CI intentionally installs only pytest. Product
        # tests still import their real dependencies and fail normally when
        # those extras are absent.
        return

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
def _suite_does_not_use_a_model_provider(request, monkeypatch) -> None:
    """F8: no test reaches a model provider unless it says so.

    Measured 2026-09-17: five tests walked far enough to reach the report writer, which
    asks the model for the report body -- so they made a real outbound call, waited for
    its timeout, and would have behaved differently with a reachable provider.  A suite
    whose result depends on the network is not a suite.

    The narrative switch goes off (a supported product switch, see
    ``_with_report_narrative``: it means "do not ask the model"), so the drafts those tests
    touch are persisted with no body -- the platform does not write one for them.  The
    provider factories become tripwires.  A test that genuinely wants a provider either
    patches its own fake (that patch runs after this fixture and wins) or marks itself
    ``allow_model_provider``.
    """

    if request.node.get_closest_marker("documentation_only") is not None:
        yield
        return
    if "allow_model_provider" in request.keywords:
        # The marker is the documented escape hatch; a generator fixture has to yield
        # even on the branch that installs no tripwire, or the test errors instead of
        # running (measured 2026-09-20: the hatch had never been used).
        yield
        return
    monkeypatch.setenv("NETSEC_REPORT_NARRATIVE", "0")

    def _forbid_provider(*_args, **_kwargs):
        raise AssertionError(
            "the test suite must not call a model provider (F8); patch a fake "
            "provider or mark the test with @pytest.mark.allow_model_provider"
        )

    for target in (
        "agent.providers.llm.factory.build_provider",
    ):
        monkeypatch.setattr(target, _forbid_provider, raising=False)
    yield


@pytest.fixture(autouse=True)
def _stable_host_capacity_for_unit_tests(request, monkeypatch) -> None:
    """Keep admission tests independent of transient workstation memory pressure.

    Production admission still probes the live VM/container. Tests that exercise
    capacity blocking pass their own ``HostResourceSnapshot`` directly, while the
    remaining API tests need a stable non-full host so they can verify product
    behavior instead of the developer machine's current memory pressure.
    """

    if request.node.get_closest_marker("documentation_only") is not None:
        yield
        return

    from netsec_control_plane import runtime_v3_admission, runtime_v3_host_resources

    snapshot = runtime_v3_host_resources.HostResourceSnapshot(
        cpu_cores=16.0,
        load_average_1m=0.0,
        memory_total_mb=65_536,
        memory_available_mb=49_152,
        disk_total_mb=1_024_000,
        disk_free_mb=512_000,
        source="test_stable_capacity",
        available=True,
    )
    monkeypatch.setattr(
        runtime_v3_host_resources,
        "probe_host_resources",
        lambda _workspace: snapshot,
    )
    monkeypatch.setattr(
        runtime_v3_admission,
        "probe_host_resources",
        lambda _workspace: snapshot,
    )
    yield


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


# --------------------------------------------------------------------------
# The real runtime configuration must survive a test session.
#
# Incident (2026-09-13): running the suite inside the repository made a test
# construct the *default* runtime stores and save them, which rewrote
# ``runtime/config/system.json`` back to its product defaults (database ->
# sqlite, embedding -> disabled).  The live control plane then started on an
# empty SQLite store and the Web console looked as if the whole environment had
# been wiped.  The operator's real data was never at risk (it lives in
# PostgreSQL), but the configuration had to be restored by hand.
#
# This fixture fingerprints the real files around the session and puts them back
# if anything wrote to them, with a loud warning naming the offender's paths, so
# a future test run cannot silently reset the deployment again.
# --------------------------------------------------------------------------

_PROTECTED_RUNTIME_FILES = (
    "runtime/config/system.json",
    "runtime/config/model-provider.json",
    "runtime/config/mcp-connectors.yaml",
    "runtime/secrets/system.env",
    "runtime/secrets/model-provider.env",
    "runtime/secrets/mcp-connectors.env",
)


def _protected_snapshot() -> dict[str, bytes]:
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[1]
    snapshot: dict[str, bytes] = {}
    for relative in _PROTECTED_RUNTIME_FILES:
        path = root / relative
        try:
            snapshot[relative] = path.read_bytes()
        except OSError:
            continue
    return snapshot


@pytest.fixture(scope="session", autouse=True)
def _protect_live_runtime_configuration():
    before = _protected_snapshot()
    yield
    after = _protected_snapshot()
    changed = sorted(
        relative
        for relative in set(before) | set(after)
        if before.get(relative) != after.get(relative)
    )
    if not changed:
        return
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[1]
    for relative in changed:
        original = before.get(relative)
        if original is None:
            continue
        (root / relative).write_bytes(original)
    print(
        "\n[conftest] a test wrote the LIVE runtime configuration; it was restored:\n  "
        + "\n  ".join(changed)
        + "\n  Make the test use a temporary workspace instead of the repository paths."
    )
