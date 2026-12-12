from __future__ import annotations

import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.interactions import (  # noqa: E402
    InteractionRecord,
    InteractionServer,
    InteractionStore,
)
from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    AgentWorkerRunnerConfig,
    _TaskToolRuntime,
)


def test_interaction_store_start_poll_and_record() -> None:
    store = InteractionStore()
    token, callback_url, expires_at = store.start(purpose="ssrf probe", ttl_seconds=600)
    assert token in callback_url
    assert expires_at > datetime.now(timezone.utc)

    entry, records = store.poll(token)
    assert entry is not None and records == []

    now = datetime.now(timezone.utc)
    assert store.record(
        token,
        InteractionRecord(
            token=token,
            method="GET",
            path=f"/{token}",
            query="sid=1",
            source_ip="203.0.113.9",
            created_at=now,
        ),
    )
    entry, records = store.poll(token)
    assert len(records) == 1
    assert records[0].query == "sid=1"
    assert records[0].source_ip == "203.0.113.9"

    entry, records = store.poll(token, after=now + timedelta(seconds=1))
    assert records == []


def test_interaction_server_records_real_http_callback() -> None:
    store = InteractionStore()
    server = InteractionServer(store, host="127.0.0.1", port=0)
    server.start()
    try:
        token, callback_url, _ = store.start(purpose="blind xss")
        assert server.port not in {0, 19090}
        assert token in callback_url

        # Probe listener readiness with an invalid token. This request is not
        # recorded; retrying the real callback could audit the same delivery
        # twice if the server records it before the client sees a response.
        deadline = time.monotonic() + 5
        while True:
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{server.port}/__ready",
                    timeout=2,
                ) as response:
                    assert response.status == 200
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)

        with urllib.request.urlopen(
            f"http://127.0.0.1:{server.port}/{token}?sid=abc",
            timeout=5,
        ) as response:
            assert response.status == 200

        entry, records = store.poll(token)
        assert entry is not None
        assert len(records) == 1
        assert records[0].method == "GET"
        assert records[0].query == "sid=abc"
        assert records[0].source_ip == "127.0.0.1"
    finally:
        server.stop()


def test_agent_runner_dispatches_interaction_tools_via_control_plane() -> None:
    class _FakeClient:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict[str, object]]] = []

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            self.posts.append((path, payload))
            return {
                "token": "t0k3n",
                "callback_url": "http://127.0.0.1:19090/t0k3n",
                "expires_at": "2026-01-01T00:00:00+00:00",
                "records": [],
            }

        def get_json(self, path: str) -> dict[str, object]:
            return {}

    client = _FakeClient()
    runtime = _TaskToolRuntime(
        client=client,
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://control-plane.test",
            engagement_id="eng-test",
            actor_id="test",
        ),
        task={
            "task_id": "task.web",
            "metadata": {},
            "agent_role": "web_asset_intelligence",
            "worker_kind": "safe_validation",
        },
        envelope={"risk_mode": "safe_mode"},
    )

    runtime._call_tool_runtime(
        "interaction_start",
        {"reason": "create an authorized callback", "purpose": "ssrf probe", "ttl_seconds": 600},
    )
    assert client.posts[0][0] == "/interactions:start"
    assert client.posts[0][1]["purpose"] == "ssrf probe"


def test_agent_runner_dispatches_interaction_tools_via_nested_tool_call() -> None:
    class _FakeClient:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict[str, object]]] = []

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            self.posts.append((path, payload))
            return {
                "token": "t0k3n",
                "callback_url": "http://127.0.0.1:19090/t0k3n",
                "expires_at": "2026-01-01T00:00:00+00:00",
                "records": [],
            }

        def get_json(self, path: str) -> dict[str, object]:
            return {}

    client = _FakeClient()
    runtime = _TaskToolRuntime(
        client=client,
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://control-plane.test",
            engagement_id="eng-test",
            actor_id="test",
        ),
        task={
            "task_id": "task.web",
            "metadata": {},
            "agent_role": "web_asset_intelligence",
            "worker_kind": "safe_validation",
        },
        envelope={"risk_mode": "safe_mode"},
    )

    runtime._call_tool_runtime(
        "tool_call",
        {
            "tool_id": "interaction_poll",
            "arguments": {"reason": "poll the authorized callback", "token": "t0k3n"},
        },
    )
    assert client.posts[0][0] == "/interactions:poll"
