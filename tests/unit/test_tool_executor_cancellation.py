from __future__ import annotations

import sys
import json
import time
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import agent.core.executor as executor_module  # noqa: E402
from agent.core.executor import ToolExecutor  # noqa: E402
from agent.core.models import Decision, PolicyDecision, ToolCall, ToolSpec  # noqa: E402
from agent.storage.evidence import EvidenceStore  # noqa: E402


class CancelAfter:
    def __init__(self, delay_seconds: float) -> None:
        self.deadline = time.monotonic() + delay_seconds

    @property
    def cancelled(self) -> bool:
        return time.monotonic() >= self.deadline

    @property
    def reason(self) -> str:
        return "operator_cancelled_during_native_tool"


class _DelayedHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self._delayed_response()

    def do_POST(self) -> None:
        self._delayed_response()

    def _delayed_response(self) -> None:
        try:
            time.sleep(2)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")
        except Exception:
            pass

    def log_message(self, *_args: object) -> None:
        pass


def test_native_tool_executor_terminates_process_on_cancellation(
    tmp_path: Path,
    monkeypatch,
) -> None:
    python_name = Path(sys.executable).name
    tool = ToolSpec(
        id="sleep_test",
        binary=python_name,
        category="test",
        phases=("validation",),
        risk_level="low",
        timeout_seconds=5,
        policy={
            "command_template": [
                sys.executable,
                "-c",
                "import time; time.sleep(5)",
            ]
        },
    )
    monkeypatch.setattr(executor_module, "resolve_binary_path", lambda _value: sys.executable)
    executor = ToolExecutor(
        EvidenceStore(tmp_path),
        dry_run=False,
        cancellation=CancelAfter(0.15),
    )
    started = time.monotonic()

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {}, reason="test cancellation"),
        ),
    )

    assert output.status == "cancelled"
    assert "operator_cancelled_during_native_tool" in output.stderr
    assert time.monotonic() - started < 3


def test_poc_sandbox_executor_terminates_process_on_cancellation(
    tmp_path: Path,
) -> None:
    tool = ToolSpec(
        id="poc_sandbox_run",
        binary="internal",
        category="poc_validation",
        phases=("validation",),
        risk_level="medium",
        timeout_seconds=5,
    )
    executor = ToolExecutor(
        EvidenceStore(tmp_path),
        dry_run=False,
        cancellation=CancelAfter(0.15),
    )
    started = time.monotonic()

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {"name": "sleep", "script": "import time; time.sleep(5)"},
                reason="test sandbox cancellation",
            ),
        ),
    )

    assert output.status == "cancelled"
    payload = json.loads(output.stdout)
    assert payload["status"] == "cancelled"
    assert "operator_cancelled_during_native_tool" in payload["stderr_preview"]
    assert time.monotonic() - started < 3


def test_burp_http_request_is_cancelled_in_flight(tmp_path: Path, monkeypatch) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DelayedHTTPHandler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    monkeypatch.setenv("NETSEC_BURP_ENABLED", "true")
    monkeypatch.setenv("NETSEC_BURP_BASE_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("NETSEC_BURP_REQUEST_TIMEOUT", "5")
    tool = ToolSpec(
        id="burp_status",
        binary="internal",
        category="integration",
        phases=("validation",),
        risk_level="low",
        timeout_seconds=5,
    )
    executor = ToolExecutor(
        EvidenceStore(tmp_path),
        dry_run=False,
        cancellation=CancelAfter(0.15),
    )
    started = time.monotonic()

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {}, reason="test Burp cancellation"),
        ),
    )

    assert output.status == "cancelled"
    assert "operator_cancelled_during_native_tool" in output.stderr
    assert time.monotonic() - started < 1.5
    server.shutdown()
    server.server_close()
    server_thread.join(timeout=1)


def test_metasploit_rpc_request_is_cancelled_in_flight(tmp_path: Path, monkeypatch) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DelayedHTTPHandler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    monkeypatch.setenv("MSF_RPC_HOST", "127.0.0.1")
    monkeypatch.setenv("MSF_RPC_PORT", str(server.server_port))
    monkeypatch.setenv("MSF_RPC_SSL", "")
    monkeypatch.setenv("MSF_RPC_URI", "/api/")
    monkeypatch.setenv("MSF_RPC_PASS", "test-password")
    tool = ToolSpec(
        id="metasploit_workspace_state",
        binary="internal",
        category="exploitation",
        phases=("validation",),
        risk_level="medium",
        timeout_seconds=5,
    )
    executor = ToolExecutor(
        EvidenceStore(tmp_path),
        dry_run=False,
        cancellation=CancelAfter(0.15),
    )
    started = time.monotonic()

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {}, reason="test Metasploit RPC cancellation"),
        ),
    )

    assert output.status == "cancelled"
    assert "operator_cancelled_during_native_tool" in output.stderr
    assert time.monotonic() - started < 1.5
    server.shutdown()
    server.server_close()
    server_thread.join(timeout=1)


def test_control_plane_http_client_is_cancelled_in_flight() -> None:
    sys.path.insert(0, str(ROOT / "services" / "control_plane"))
    from agent.integrations.cancellable_http import CancellableHTTPCancelled
    from netsec_legacy_v2_runtime.worker_pool_runner import UrlLibJsonHttpClient

    server = ThreadingHTTPServer(("127.0.0.1", 0), _DelayedHTTPHandler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    client = UrlLibJsonHttpClient(
        f"http://127.0.0.1:{server.server_port}",
        timeout_seconds=5,
        cancellation=CancelAfter(0.15),
    )
    started = time.monotonic()

    with pytest.raises(CancellableHTTPCancelled):
        client.get_json("/delayed")

    assert time.monotonic() - started < 1.5
    server.shutdown()
    server.server_close()
    server_thread.join(timeout=1)
