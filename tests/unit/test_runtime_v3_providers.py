from __future__ import annotations

import sys
from email.message import Message
from pathlib import Path
from typing import Any, Mapping

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

import netsec_agent_framework.runtime_v3.providers as providers_module  # noqa: E402
from netsec_agent_framework.runtime_v3.errors import ToolTimeoutError  # noqa: E402
from netsec_agent_framework.runtime_v3.providers import (  # noqa: E402
    BrowserAdapter,
    HttpAdapter,
    LocalProcessRunner,
    McpBridge,
    PersistentProcessSession,
    PersistentShellSession,
    PlaywrightBrowserDriver,
    SshProcessRunner,
)


def test_local_process_runner_returns_bounded_process_result() -> None:
    result = LocalProcessRunner(timeout_seconds=2).run(
        [sys.executable, "-c", "print('local-ok')"]
    )

    assert result.exit_code == 0
    assert "local-ok" in result.stdout
    assert result.timed_out is False


def test_local_process_runner_honors_timeout() -> None:
    with pytest.raises(ToolTimeoutError):
        LocalProcessRunner(timeout_seconds=0.1).run(
            [sys.executable, "-c", "import time; time.sleep(2)"]
        )


def test_persistent_process_keeps_state_between_commands() -> None:
    script = (
        "import sys\n"
        "value = 0\n"
        "for line in sys.stdin:\n"
        "    text = line.strip()\n"
        "    if text.startswith('__NVS_DONE_'):\n"
        "        print(text, flush=True)\n"
        "    else:\n"
        "        value += 1\n"
        "        print(f'value={value}:{text}', flush=True)\n"
    )
    session = PersistentProcessSession(
        [sys.executable, "-u", "-c", script]
    ).start()
    try:
        assert session.run_line("first") == "value=1:first"
        assert session.run_line("second") == "value=2:second"
    finally:
        session.close()


def test_persistent_shell_runs_multiple_commands_without_restart() -> None:
    session = PersistentShellSession().start()
    try:
        first = session.run_line("echo one")
        second = session.run_line("echo two")
    finally:
        session.close()

    assert "one" in first
    assert "two" in second


def test_kill_tree_tolerates_a_process_exit_race(monkeypatch) -> None:
    class Process:
        pid = 12345

        @staticmethod
        def poll():
            return None

    def missing_group(pid, signal):
        del pid, signal
        raise ProcessLookupError

    monkeypatch.setattr(providers_module.os, "name", "posix")
    monkeypatch.setattr(providers_module.os, "killpg", missing_group, raising=False)

    LocalProcessRunner._kill_tree(Process())


def test_playwright_browser_session_preserves_page_state_between_calls() -> None:
    driver = PlaywrightBrowserDriver()
    try:
        try:
            created = driver.execute(
                "create",
                {
                    "session_id": "session-1",
                    "url": (
                        "data:text/html,<title>state</title>"
                        "<body><input id=value value=first></body>"
                    ),
                },
            )
        except Exception as exc:  # noqa: BLE001 - optional browser binary
            driver.close_all()
            pytest.skip(f"playwright browser unavailable: {type(exc).__name__}: {exc}")
        first = driver.execute(
            "evaluate",
            {
                "session_id": "session-1",
                "expression": 'document.querySelector("#value").value',
            },
        )
        driver.execute(
            "fill",
            {
                "session_id": "session-1",
                "selector": "#value",
                "value": "second",
            },
        )
        second = driver.execute(
            "evaluate",
            {
                "session_id": "session-1",
                "expression": 'document.querySelector("#value").value',
            },
        )
    finally:
        driver.close_all()

    assert created["session_id"] == "session-1"
    assert first["artifact_bytes"] == b"first"
    assert second["artifact_bytes"] == b"second"


def test_playwright_browser_missing_session_fails_closed_before_launch() -> None:
    driver = PlaywrightBrowserDriver()
    try:
        result = driver.execute(
            "evaluate",
            {
                "session_id": "lost-after-resume",
                "expression": "document.body.innerText",
            },
        )
    finally:
        driver.close_all()

    assert result["status"] == "error"
    assert result["payload"]["session_missing"] is True
    assert "recreate" in result["summary"]


def test_ssh_process_runner_uses_strict_host_and_argument_escaping() -> None:
    captured: list[tuple[list[str], str | None]] = []

    class Transport:
        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del env, input_text
            captured.append((list(argv), cwd))
            return pytest.importorskip("netsec_agent_framework.runtime_v3.providers").ProcessResult(
                exit_code=0,
                stdout="remote-ok",
                stderr="",
            )

    runner = SshProcessRunner(
        host="10.134.86.80",
        user="kali",
        port=22,
        known_hosts_file="/workspace/known_hosts",
        identity_file="/workspace/id_ed25519",
        runner=Transport(),
    )
    result = runner.run(
        ["bash", "-lc", "printf '%s' 'space value'"],
        cwd="/tmp/work dir",
    )

    assert result.stdout == "remote-ok"
    argv, cwd = captured[0]
    assert argv[0] == "ssh"
    assert "StrictHostKeyChecking=yes" in argv
    assert "BatchMode=yes" in argv
    assert "kali@10.134.86.80" in argv
    assert "cd " in argv[-1]
    assert "/tmp/work dir" in argv[-1]
    assert cwd is None


def test_http_adapter_treats_all_2xx_as_success_without_following_redirects() -> None:
    def transport(method: str, url: str, **kwargs: Any):
        return {
            "status": 206,
            "headers": {"content-type": "text/plain"},
            "body": b"partial",
            "url": url,
        }

    response = HttpAdapter(transport=transport).request(
        "GET", "https://target.test/file"
    )

    assert response.ok is True
    assert response.status == 206
    assert response.body == b"partial"


def test_response_header_normalization_preserves_multiple_set_cookie_values() -> None:
    headers = Message()
    headers.add_header("Set-Cookie", "a=1; Path=/")
    headers.add_header("Set-Cookie", "b=2; Path=/")

    normalized = providers_module._response_headers(headers)  # noqa: SLF001

    assert normalized["Set-Cookie"].splitlines() == [
        "a=1; Path=/",
        "b=2; Path=/",
    ]


class BrowserDriver:
    def execute(self, operation: str, arguments: Mapping[str, Any]):
        return {
            "status": "ok",
            "summary": f"{operation}:{arguments['url']}",
            "artifact": {
                "artifact_id": "browser-shot",
                "uri": "artifact://browser-shot",
                "media_type": "image/png",
                "summary": "screenshot",
                "size": 3,
            },
            "artifact_bytes": b"png",
        }


class McpClient:
    def call(self, tool_name: str, arguments: Mapping[str, Any], timeout: int):
        return {
            "status": "ok",
            "content": f"{tool_name}:{arguments['query']}",
        }


def test_browser_and_mcp_adapters_normalize_provider_output() -> None:
    browser = BrowserAdapter(BrowserDriver()).execute(
        "navigate", {"url": "https://target.test"}
    )
    mcp = McpBridge(McpClient()).call(
        "fixture_tool", {"query": "value"}, timeout=5
    )

    assert browser.summary == "navigate:https://target.test"
    assert browser.artifact is not None
    assert browser.artifact_bytes == b"png"
    assert mcp.summary == "fixture_tool:value"
    assert mcp.untrusted is True


def test_playwright_browser_driver_executes_a_real_page() -> None:
    result = PlaywrightBrowserDriver(headless=True, timeout_ms=15000).execute(
        "content",
        {
            "url": "data:text/html,<html><body>browser-marker</body></html>",
        },
    )

    assert result["status"] == "ok"
    assert b"browser-marker" in result["artifact_bytes"]
