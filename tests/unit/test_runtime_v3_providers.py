from __future__ import annotations

import sys
import os
import time
from email.message import Message
from pathlib import Path
from typing import Any, Mapping

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

import agent.providers.providers as providers_module  # noqa: E402
from agent.kernel.errors import ToolTimeoutError  # noqa: E402
from agent.kernel.execution_limits import (  # noqa: E402
    operation_deadline,
)
from agent.providers.providers import (  # noqa: E402
    BrowserAdapter,
    ContainerProcessRunner,
    HttpAdapter,
    InteractiveProcessSession,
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


def test_local_process_runner_bounds_output_while_streaming() -> None:
    result = LocalProcessRunner(timeout_seconds=5, output_limit=64).run(
        [sys.executable, "-c", "print('x' * 200000)"]
    )

    assert result.exit_code == 0
    assert len(result.stdout) <= 64
    assert result.stdout_truncated is True


def test_platform_deadline_caps_provider_timeout() -> None:
    with pytest.raises(ToolTimeoutError):
        with operation_deadline(0.15):
            LocalProcessRunner(timeout_seconds=5).run(
                [sys.executable, "-c", "import time; time.sleep(2)"]
            )


def test_local_process_does_not_inherit_platform_credentials(
    monkeypatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "platform-secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "cloud-secret")
    monkeypatch.setenv("SAFE_RUNTIME_MARKER", "visible")

    result = LocalProcessRunner(timeout_seconds=5).run(
        [
            sys.executable,
            "-c",
            (
                "import os; print('|'.join((os.environ.get('OPENAI_API_KEY',''), "
                "os.environ.get('AWS_SECRET_ACCESS_KEY',''), "
                "os.environ.get('SAFE_RUNTIME_MARKER',''))))"
            ),
        ]
    )

    assert result.stdout.strip() == "||visible"


def test_local_process_allows_only_explicit_task_environment_names(monkeypatch) -> None:
    monkeypatch.setenv("BENCHMARK_TOKEN", "benchmark-task-token")
    monkeypatch.setenv("OPENAI_API_KEY", "platform-secret")
    monkeypatch.setenv("SAFE_RUNTIME_MARKER", "visible")

    result = LocalProcessRunner(
        timeout_seconds=5,
        env_allowlist=("BENCHMARK_TOKEN",),
    ).run(
        [
            sys.executable,
            "-c",
            (
                "import os; print('|'.join((os.environ.get('BENCHMARK_TOKEN',''), "
                "os.environ.get('OPENAI_API_KEY',''), os.environ.get('SAFE_RUNTIME_MARKER',''))))"
            ),
        ]
    )

    assert result.stdout.strip() == "benchmark-task-token||visible"


def test_local_process_uses_explicit_env_values_without_mutating_process_env(
    monkeypatch,
) -> None:
    monkeypatch.delenv("BENCHMARK_TOKEN", raising=False)
    result = LocalProcessRunner(
        timeout_seconds=5,
        env_allowlist=("BENCHMARK_TOKEN",),
        env_values={"BENCHMARK_TOKEN": "file-only-token"},
    ).run(
        [
            sys.executable,
            "-c",
            "import os; print(os.environ.get('BENCHMARK_TOKEN',''))",
        ]
    )
    assert result.stdout.strip() == "file-only-token"
    assert "BENCHMARK_TOKEN" not in os.environ


def test_local_process_runner_honors_timeout() -> None:
    with pytest.raises(ToolTimeoutError):
        LocalProcessRunner(timeout_seconds=0.1).run(
            [sys.executable, "-c", "import time; time.sleep(2)"]
        )


def test_local_process_runner_preserves_partial_output_on_timeout() -> None:
    with pytest.raises(ToolTimeoutError) as raised:
        LocalProcessRunner(timeout_seconds=0.8, output_limit=128).run(
            [
                sys.executable,
                "-u",
                "-c",
                "import time; print('before-timeout', flush=True); time.sleep(5)",
            ]
        )

    assert raised.value.stdout == "before-timeout\n"
    assert raised.value.stderr == ""
    assert raised.value.stdout_truncated is False
    assert raised.value.stderr_truncated is False


def test_persistent_process_marks_bounded_output_truncated() -> None:
    script = (
        "import sys\n"
        "for line in sys.stdin:\n"
        "    text = line.strip()\n"
        "    if text.startswith('__NVS_DONE_'):\n"
        "        print(text, flush=True)\n"
        "    else:\n"
        "        print('x' * 500, flush=True)\n"
    )
    session = PersistentProcessSession(
        [sys.executable, "-u", "-c", script],
        output_limit=64,
        timeout_seconds=5,
    ).start()
    try:
        output = session.run_line("go")
        truncated = session.last_output_truncated
    finally:
        session.close()

    assert output == "x" * 64
    assert truncated is True


def test_container_process_runner_applies_a_least_privilege_boundary(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "challenge").mkdir(parents=True)

    class Recorder:
        def __init__(self) -> None:
            self.calls: list[list[str]] = []

        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del cwd, env, input_text
            self.calls.append(list(argv))
            return providers_module.ProcessResult(
                exit_code=0,
                stdout="container-ok",
                stderr="",
            )

    recorder = Recorder()
    runner = ContainerProcessRunner(
        engine="docker",
        image="netsec/portable:test",
        workspace=workspace,
        network_mode="none",
        env_allowlist=("SAFE_VALUE",),
        runner=recorder,
    )

    result = runner.run(
        ["sh", "-lc", "pwd"],
        cwd="challenge",
        env={"SAFE_VALUE": "allowed"},
    )

    assert result.stdout == "container-ok"
    command = recorder.calls[0]
    assert command[:2] == ["docker", "run"]
    assert "--read-only" in command
    assert command[command.index("--cap-drop") + 1] == "ALL"
    assert command[command.index("--security-opt") + 1] == "no-new-privileges"
    assert command[command.index("--network") + 1] == "none"
    assert command[command.index("--workdir") + 1] == "/workspace/challenge"
    assert f"type=bind,src={workspace.resolve()},dst=/workspace" in command
    assert "SAFE_VALUE=allowed" in command
    assert command[-4:] == ["netsec/portable:test", "sh", "-lc", "pwd"]


def test_container_process_runner_rejects_workspace_and_env_escape(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    runner = ContainerProcessRunner(
        engine="docker",
        image="netsec/portable:test",
        workspace=workspace,
        env_allowlist=(),
    )

    with pytest.raises(ValueError, match="outside"):
        runner.run(["true"], cwd="../escape")
    with pytest.raises(ValueError, match="not allowed"):
        runner.run(["true"], env={"HOST_TOKEN": "secret"})
    with pytest.raises(ValueError, match="host networking"):
        ContainerProcessRunner(
            engine="docker",
            image="netsec/portable:test",
            workspace=workspace,
            network_mode="host",
        )


def test_container_process_runner_joins_workspace_group_when_needed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    runner = ContainerProcessRunner(
        engine="docker",
        image="netsec/portable:test",
        workspace=workspace,
        user="65532:65532",
    )

    assert providers_module._workspace_supplementary_gid(
        workspace_mode=0o775,
        workspace_gid=1000,
        user="65532:65532",
    ) == 1000
    assert providers_module._workspace_supplementary_gid(
        workspace_mode=0o755,
        workspace_gid=1000,
        user="65532:65532",
    ) is None
    assert providers_module._workspace_supplementary_gid(
        workspace_mode=0o775,
        workspace_gid=65532,
        user="65532:65532",
    ) is None

    monkeypatch.setattr(runner, "_workspace_group_add", lambda: 1000)
    command = runner._container_command(["true"], cwd=None, env=None)
    assert command[command.index("--user") + 1] == "65532:65532"
    assert command[command.index("--group-add") + 1] == "1000"


def test_sandbox_image_pins_legacy_bytecode_tooling_and_consistent_user() -> None:
    dockerfile = (
        ROOT / "deploy" / "runtime-v3" / "sandbox" / "Dockerfile"
    ).read_text(encoding="utf-8")

    assert "uncompyle6==3.9.3" in dockerfile
    assert "groupadd --gid 65532 runtime-user" in dockerfile
    assert "useradd --uid 65532 --gid 65532" in dockerfile
    assert "HOME=/tmp" in dockerfile


def test_ssh_process_runner_maps_the_task_workspace_to_the_remote_path(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "source").mkdir(parents=True)

    class Recorder:
        def __init__(self) -> None:
            self.commands: list[list[str]] = []

        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del cwd, env, input_text
            self.commands.append(list(argv))
            return providers_module.ProcessResult(
                exit_code=0,
                stdout="",
                stderr="",
            )

    recorder = Recorder()
    runner = SshProcessRunner(
        host="target.test",
        known_hosts_file="/workspace/known_hosts",
        workspace=workspace,
        remote_workspace="/challenge",
        runner=recorder,
    )

    runner.run(["file", "sample.bin"], cwd=str(workspace / "source"))

    assert "cd -- /challenge/source && file sample.bin" in recorder.commands[0]
    with pytest.raises(ValueError, match="outside"):
        runner.run(["true"], cwd=str(tmp_path / "outside"))


def test_ssh_workspace_staging_isolates_run_and_verifies_archive(tmp_path: Path) -> None:
    workspace = tmp_path / "task-remote-run"
    workspace.mkdir()
    (workspace / "input.txt").write_text("run input\n", encoding="utf-8")

    class Stager:
        def __init__(self) -> None:
            self.commands: list[list[str]] = []

        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del cwd, env, input_text
            self.commands.append([str(item) for item in argv])
            return providers_module.ProcessResult(exit_code=0, stdout="", stderr="")

    recorder = Stager()
    runner = SshProcessRunner(
        host="target.test",
        user="kali",
        known_hosts_file="/workspace/known_hosts",
        workspace=workspace,
        remote_workspace="/challenge",
        runner=recorder,
        isolate_run_workspace=True,
    )
    assert runner.remote_workspace == "/challenge/task-remote-run"

    runner.stage_workspace()

    assert len(recorder.commands) == 2
    assert recorder.commands[0][0] == "scp"
    assert any("kali@target.test:/tmp/netsec-workspace-" in item for item in recorder.commands[0])
    remote_command = recorder.commands[1][-1]
    assert "mkdir -p -- /challenge/task-remote-run" in remote_command
    assert "sha256sum --" in remote_command
    assert "tar -xzf" in remote_command
    assert "rm -f --" in remote_command


def test_ssh_advanced_connection_options_apply_to_run_and_staging(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "advanced-run"
    workspace.mkdir()
    (workspace / "input.txt").write_text("advanced\n", encoding="utf-8")

    class Recorder:
        def __init__(self) -> None:
            self.commands: list[list[str]] = []

        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del cwd, env, input_text
            self.commands.append([str(item) for item in argv])
            return providers_module.ProcessResult(
                exit_code=0,
                stdout="",
                stderr="",
            )

    recorder = Recorder()
    runner = SshProcessRunner(
        host="target.test",
        user="competitor",
        known_hosts_file="/opt/netsec/known_hosts",
        identity_file="/opt/netsec/id_ed25519",
        certificate_file="/opt/netsec/id_ed25519-cert.pub",
        proxy_jump="operator@bastion.test:2222",
        identities_only=True,
        workspace=workspace,
        remote_workspace="/competition/workspace",
        runner=recorder,
    )
    runner.run(["true"])
    runner.stage_workspace()

    ssh_args = recorder.commands[0]
    assert "-J" in ssh_args
    assert ssh_args[ssh_args.index("-J") + 1] == "operator@bastion.test:2222"
    assert "CertificateFile=/opt/netsec/id_ed25519-cert.pub" in ssh_args
    assert "IdentitiesOnly=yes" in ssh_args
    scp_args = next(command for command in recorder.commands if command[0] == "scp")
    assert "-P" in scp_args
    assert scp_args[scp_args.index("-P") + 1] == "22"
    assert scp_args[scp_args.index("-J") + 1] == "operator@bastion.test:2222"
    assert "CertificateFile=/opt/netsec/id_ed25519-cert.pub" in scp_args
    assert "IdentitiesOnly=yes" in scp_args

    with pytest.raises(ValueError, match="proxy_jump"):
        SshProcessRunner(
            host="target.test",
            known_hosts_file="/opt/netsec/known_hosts",
            proxy_jump="bastion user@jump",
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


def test_interactive_process_exchanges_bytes_without_model_session_ids() -> None:
    script = (
        "import sys\n"
        "for line in sys.stdin.buffer:\n"
        "    sys.stdout.buffer.write(b'echo:' + line.strip() + b'\\n')\n"
        "    sys.stdout.buffer.flush()\n"
    )
    session = InteractiveProcessSession(
        [sys.executable, "-u", "-c", script],
        timeout_seconds=2,
    ).start()
    try:
        sent = session.send(b"first", newline=True)
        first = session.receive(2)
        session.send(b"second", newline=True)
        second = session.receive(2)
        alive = session.alive
    finally:
        session.close()

    assert sent == 6
    assert b"echo:first" in first
    assert b"echo:second" in second
    assert alive is True


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group cleanup contract")
def test_interactive_session_close_kills_descendant_process_group() -> None:
    script = (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "print(child.pid, flush=True)\n"
        "time.sleep(60)\n"
    )
    session = InteractiveProcessSession(
        [sys.executable, "-u", "-c", script],
        timeout_seconds=60,
    ).start()
    try:
        child_pid = int(session.receive(5).decode("ascii").strip())
    finally:
        session.close()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    pytest.fail(f"descendant process {child_pid} survived interactive cleanup")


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


def test_browser_adapter_never_projects_internal_session_handles() -> None:
    driver = PlaywrightBrowserDriver()
    adapter = BrowserAdapter(driver)
    try:
        missing = adapter.execute(
            "evaluate",
            {
                "session_id": "task-secret-handle",
                "expression": "document.body.innerText",
            },
        )
        listing = adapter.execute("list", {"session_id": "task-secret-handle"})
        closed = adapter.execute("close", {"session_id": "task-secret-handle"})
    finally:
        driver.close_all()

    for result in (missing, listing, closed):
        assert "task-secret-handle" not in result.summary
        assert "session_id" not in result.payload
    assert "sessions" not in listing.payload
    assert listing.payload == {"session_count": 0}


def test_http_response_reader_requires_bounded_read_support() -> None:
    class Unbounded:
        def read(self):  # pragma: no cover - must never be called without a limit
            raise AssertionError("unbounded read was invoked")

    with pytest.raises(ValueError, match="bounded reads"):
        providers_module._read_bounded_response(Unbounded())  # noqa: SLF001


def test_browser_request_guard_closes_out_of_scope_websocket_routes() -> None:
    class Route:
        def __init__(self, url: str) -> None:
            self.url = url
            self.connected = False
            self.closed: tuple[int | None, str | None] = (None, None)

        def connect_to_server(self) -> None:
            self.connected = True

        def close(self, *, code=None, reason=None) -> None:
            self.closed = (code, reason)

    driver = PlaywrightBrowserDriver(
        request_guard=lambda url: url.startswith("wss://allowed.test/")
    )
    try:
        allowed = Route("wss://allowed.test/socket")
        denied = Route("wss://evil.test/socket")
        driver._route_web_socket(allowed)  # noqa: SLF001
        driver._route_web_socket(denied)  # noqa: SLF001
    finally:
        driver.close_all()

    assert allowed.connected is True
    assert allowed.closed == (None, None)
    assert denied.connected is False
    assert denied.closed == (1008, "blocked by scope")


def test_ssh_process_runner_uses_strict_host_and_argument_escaping() -> None:
    captured: list[tuple[list[str], str | None]] = []

    class Transport:
        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del env, input_text
            captured.append((list(argv), cwd))
            return pytest.importorskip("agent.providers.providers").ProcessResult(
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
