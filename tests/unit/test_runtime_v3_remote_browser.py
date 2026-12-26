from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/execution",
):
    path = str(ROOT / relative)
    if path not in sys.path:
        sys.path.insert(0, path)

from agent.providers.providers import ProcessResult, SshProcessRunner  # noqa: E402
from agent.providers.remote_browser import (  # noqa: E402
    LocalProcessBrowserChannel,
    RemotePlaywrightBrowserDriver,
)
from agent.providers.remote_browser_worker import (  # noqa: E402
    RemoteBrowserWorkerProcessor,
)
from agent.providers.value_transport import encode_transport_value  # noqa: E402
from agent.runtime import build_domain_pack_registry  # noqa: E402
from agent.runtime.scope import ScopeEnvelope  # noqa: E402
from netsec_control_plane.runtime_v3_environment_readiness import (  # noqa: E402
    build_environment_readiness,
)
from netsec_execution_service import (  # noqa: E402
    create_browser_driver,
    validate_runtime_v3_environment_profile,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityPreflightItem,
    CapabilityProviderKind,
    TaskSpec,
)


def _remote_raw(*, browser_worker: bool = True) -> dict[str, Any]:
    remote_shell: dict[str, Any] = {
        "host": "kali.test",
        "user": "kali",
        "known_hosts_file": "/workspace/known_hosts",
        "remote_workspace": "/home/kali/netsec",
        "capability_worker": True,
        "python_binary": "/home/kali/netsec/.venv/bin/python",
    }
    if browser_worker:
        remote_shell["browser_worker"] = True
    return {
        "kind": "hybrid",
        "environment_id": "runtime-v3-remote-browser-fixture",
        "supports_shell": True,
        "supports_browser": True,
        "supports_binary_execution": True,
        "supports_long_running_process": True,
        "supports_persistent_workspace": True,
        "available_providers": ["internal_service", "python_runtime", "native_process"],
        "limits": {"remote_shell": remote_shell},
    }


def _ssh_runner(tmp_path: Path) -> SshProcessRunner:
    class Transport:
        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del argv, cwd, env, input_text
            return ProcessResult(exit_code=0, stdout="", stderr="")

    return SshProcessRunner(
        host="kali.test",
        user="kali",
        known_hosts_file=str(tmp_path / "known_hosts"),
        workspace=tmp_path / "workspace",
        remote_workspace="/home/kali/netsec",
        runner=Transport(),
    )


def test_scope_export_is_canonical_and_round_trips_authority() -> None:
    scope = ScopeEnvelope(
        (
            "https://allowed.test/base?token=fixture-secret",
            "*.example.test",
            "10.20.0.0/16",
        )
    )

    exported = scope.export_targets()
    restored = ScopeEnvelope(exported)

    assert any("token=[REDACTED]" in item for item in exported)
    assert "fixture-secret" not in " ".join(exported)
    assert restored.authorize("https://allowed.test/base/page").allowed is True
    assert restored.authorize("https://allowed.test/private").allowed is False
    assert restored.authorize("https://api.example.test/path").allowed is True
    assert restored.authorize("https://example.test/path").allowed is False
    assert restored.authorize("https://10.20.3.4/path").allowed is True


def test_remote_browser_channel_keeps_one_worker_protocol_across_requests() -> None:
    script = (
        "import json, sys\n"
        "print('worker diagnostic noise', flush=True)\n"
        "for line in sys.stdin:\n"
        " request=json.loads(line)\n"
        " response={'ok': True, 'result': {'echo': request.get('op')}}\n"
        " print('NETSEC_REMOTE_BROWSER_RESULT='+json.dumps(response), flush=True)\n"
        " if request.get('op') == 'shutdown': break\n"
    )
    channel = LocalProcessBrowserChannel(
        [sys.executable, "-u", "-c", script]
    )
    try:
        first = channel.request({"op": "configure"}, timeout_seconds=5)
        second = channel.request({"op": "shutdown"}, timeout_seconds=5)
    finally:
        channel.close()

    assert first["result"]["echo"] == "configure"
    assert second["result"]["echo"] == "shutdown"


def test_remote_browser_profile_requires_explicit_worker_and_never_uses_host_browser(
    tmp_path: Path,
) -> None:
    with pytest.raises(ValueError, match="browser_worker=true"):
        validate_runtime_v3_environment_profile(
            _remote_raw(browser_worker=False),
            profile_name="missing-browser-worker",
        )
    missing_provider = _remote_raw(browser_worker=True)
    missing_provider["available_providers"] = ["internal_service", "native_process"]
    with pytest.raises(ValueError, match="python_runtime"):
        validate_runtime_v3_environment_profile(
            missing_provider,
            profile_name="missing-browser-provider",
        )

    environment = validate_runtime_v3_environment_profile(
        _remote_raw(browser_worker=True),
        profile_name="remote-browser",
    )
    driver = create_browser_driver(
        environment,
        process_runner=_ssh_runner(tmp_path),
    )

    assert isinstance(driver, RemotePlaywrightBrowserDriver)
    assert driver.scope_targets is None
    driver.close_all()

    invalid_local = {
        **_remote_raw(browser_worker=False),
        "kind": "local_vm",
        "supports_browser": True,
        "limits": {"browser_executable": "-malicious-option"},
    }
    with pytest.raises(ValueError, match="plain executable path"):
        validate_runtime_v3_environment_profile(invalid_local)


def test_remote_browser_driver_reuses_one_worker_and_round_trips_binary_results() -> None:
    class Channel:
        def __init__(self) -> None:
            self.requests: list[dict[str, Any]] = []
            self.closed = False

        def request(self, payload, *, timeout_seconds):
            del timeout_seconds
            request = dict(payload)
            self.requests.append(request)
            operation = request["op"]
            if operation == "configure":
                return {"ok": True, "result": {"configured": True}}
            if operation == "execute":
                return {
                    "ok": True,
                    "result": encode_transport_value(
                        {
                            "status": "ok",
                            "summary": "browser navigate: https://allowed.test/base",
                            "target": "https://allowed.test/base",
                            "artifact_bytes": b"<html>ok</html>",
                            "payload": {"cookie_names": ["sid"]},
                        }
                    ),
                }
            if operation == "cookies_for_url":
                return {"ok": True, "result": {"sid": "fixture-cookie"}}
            if operation == "probe":
                return {
                    "ok": True,
                    "result": {
                        "status": "available",
                        "provider": "playwright_local",
                        "detail": "fixture browser launched",
                    },
                }
            if operation == "shutdown":
                return {"ok": True, "result": {"closed": True}}
            raise AssertionError(operation)

        def close(self) -> None:
            self.closed = True

    channel = Channel()
    factory_calls = 0

    def factory() -> Channel:
        nonlocal factory_calls
        factory_calls += 1
        return channel

    driver = RemotePlaywrightBrowserDriver(
        runner=object(),
        channel_factory=factory,
        executable_path="/usr/bin/chromium",
        scope_targets=ScopeEnvelope(("https://allowed.test/base",)).export_targets(),
    )

    result = driver.execute(
        "navigate",
        {"_task_id": "task-1", "url": "https://allowed.test/base", "password": "secret"},
    )
    cookies = driver.cookies_for_url("task-1", "https://allowed.test/base")
    probe = driver.probe()
    driver.close_all()

    assert factory_calls == 1
    assert result["artifact_bytes"] == b"<html>ok</html>"
    assert result["target"] == "https://allowed.test/base"
    assert cookies == {"sid": "fixture-cookie"}
    assert probe["status"] == "available"
    assert channel.requests[0]["scope_guard"] is True
    assert channel.requests[0]["scope_targets"] == ["https://allowed.test/base"]
    assert channel.requests[0]["executable_path"] == "/usr/bin/chromium"
    assert [item["op"] for item in channel.requests] == [
        "configure",
        "execute",
        "cookies_for_url",
        "probe",
        "shutdown",
    ]
    assert channel.closed is True


def test_remote_browser_preflight_is_unverified_without_worker_and_unavailable_without_driver(
    tmp_path: Path,
) -> None:
    environment = validate_runtime_v3_environment_profile(
        _remote_raw(browser_worker=True),
        profile_name="remote-browser",
    )
    runner = _ssh_runner(tmp_path)
    task = TaskSpec(
        task_id="remote-browser-preflight",
        objective="Verify browser provider readiness.",
        task_type="general",
        capability_ids=("web.browser.inspect",),
    )

    class Channel:
        def request(self, payload, *, timeout_seconds):
            raise AssertionError("preflight must not start the browser worker")

        def close(self):
            return None

    driver = RemotePlaywrightBrowserDriver(
        runner=runner,
        channel_factory=lambda: Channel(),
    )
    registry = build_domain_pack_registry(
        workspace=tmp_path / "workspace",
        process_runner=runner,
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        browser_driver=driver,
        workspace_runtime_local=False,
    )
    item = next(
        entry
        for entry in registry.preflight(task, environment)
        if entry.capability_id == "web.browser.inspect"
    )
    assert item.status == "unverified"
    assert any(
        dependency.kind == "remote_provider"
        and dependency.name == "remote_browser_worker"
        for dependency in item.dependencies
    )

    unavailable_registry = build_domain_pack_registry(
        workspace=tmp_path / "workspace",
        process_runner=runner,
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        browser_driver=None,
        workspace_runtime_local=False,
    )
    unavailable = next(
        entry
        for entry in unavailable_registry.preflight(task, environment)
        if entry.capability_id == "web.browser.inspect"
    )
    assert unavailable.status == "unavailable"


def test_remote_browser_worker_keeps_sessions_and_enforces_transported_scope() -> None:
    created: list[dict[str, Any]] = []

    class Driver:
        def __init__(self, **kwargs):
            created.append(kwargs)
            self.closed = False
            self.calls: list[tuple[str, Any]] = []

        def execute(self, operation, arguments):
            self.calls.append((operation, dict(arguments)))
            return {
                "status": "ok",
                "summary": "fixture execute",
                "target": arguments.get("url", ""),
                "artifact_bytes": b"fixture",
                "payload": {"operation": operation},
            }

        def cookies_for_url(self, session_id, url):
            self.calls.append(("cookies", (session_id, url)))
            return {"sid": "value"}

        def close_all(self):
            self.closed = True

    def factory(**kwargs):
        return Driver(**kwargs)

    processor = RemoteBrowserWorkerProcessor(
        driver_factory=factory,
        probe_factory=lambda **kwargs: {
            "status": "available",
            "provider": "fixture",
            "detail": str(kwargs),
        },
    )
    configured = processor.handle(
        {
            "schema_version": "netsec.runtime_v3_remote_browser/1",
            "op": "configure",
            "headless": True,
            "timeout_ms": 5000,
            "executable_path": "/usr/bin/chromium",
            "scope_guard": True,
            "scope_targets": ["https://allowed.test/base"],
        }
    )
    assert configured["ok"] is True
    executed = processor.handle(
        {
            "schema_version": "netsec.runtime_v3_remote_browser/1",
            "op": "execute",
            "operation": "navigate",
            "arguments": encode_transport_value(
                {"_task_id": "task-1", "url": "https://allowed.test/base"}
            ),
        }
    )
    cookies = processor.handle(
        {
            "schema_version": "netsec.runtime_v3_remote_browser/1",
            "op": "cookies_for_url",
            "session_id": "task-1",
            "url": "https://allowed.test/base",
        }
    )
    shutdown = processor.handle(
        {
            "schema_version": "netsec.runtime_v3_remote_browser/1",
            "op": "shutdown",
        }
    )

    assert executed["ok"] is True
    assert cookies["result"] == {"sid": "value"}
    assert shutdown["ok"] is True
    assert created[0]["headless"] is True
    assert created[0]["executable_path"] == "/usr/bin/chromium"
    guard = created[0]["request_guard"]
    assert guard("https://allowed.test/base/page") is True
    assert guard("https://evil.test/base") is False
    assert guard("about:blank") is True
    assert processor.should_exit is True


def test_environment_readiness_separates_configured_probe_and_capability_state(
    tmp_path: Path,
) -> None:
    environment = validate_runtime_v3_environment_profile(
        _remote_raw(browser_worker=True),
        profile_name="remote-browser",
    )
    runner = _ssh_runner(tmp_path)
    probes: list[str] = []

    class Browser:
        def probe(self):
            probes.append("probe")
            return {
                "status": "available",
                "provider": "playwright_remote_worker",
                "detail": "remote Chromium launched",
            }

        def close_all(self):
            return None

    preflight = (
        CapabilityPreflightItem(
            capability_id="web.browser.inspect",
            status="available",
            selected_provider=CapabilityProviderKind.PYTHON_RUNTIME,
        ),
    )

    configured = build_environment_readiness(
        profile_id="remote-browser",
        environment=environment,
        preflight_items=preflight,
        probe=False,
        runner_factory=lambda _environment: runner,
        browser_factory=lambda _environment, **_kwargs: Browser(),
    )
    probed = build_environment_readiness(
        profile_id="remote-browser",
        environment=environment,
        preflight_items=preflight,
        probe=True,
        runner_factory=lambda _environment: runner,
        browser_factory=lambda _environment, **_kwargs: Browser(),
    )

    assert configured.status == "unverified"
    assert {item.status for item in configured.checks if item.required} == {"unverified"}
    assert probed.status == "ready"
    assert probes
    assert {item.status for item in probed.checks if item.required} == {"available"}
    assert probed.capability_counts == {"available": 1, "unverified": 0, "unavailable": 0}


def test_environment_readiness_blocks_when_required_browser_is_missing(
    tmp_path: Path,
) -> None:
    environment = validate_runtime_v3_environment_profile(
        _remote_raw(browser_worker=True),
        profile_name="remote-browser",
    )
    response = build_environment_readiness(
        profile_id="remote-browser",
        environment=environment,
        probe=False,
        runner_factory=lambda _environment: _ssh_runner(tmp_path),
        browser_factory=lambda _environment, **_kwargs: None,
    )

    browser = next(item for item in response.checks if item.category == "browser")
    assert browser.status == "unavailable"
    assert browser.required is True
    assert response.status == "blocked"


def test_local_vm_readiness_uses_implicit_local_process_runner() -> None:
    environment = validate_runtime_v3_environment_profile(
        {
            "kind": "local_vm",
            "environment_id": "readiness-local",
            "supports_shell": True,
            "supports_browser": False,
            "supports_binary_execution": True,
        }
    )
    response = build_environment_readiness(
        profile_id="local-readiness",
        environment=environment,
        runner_factory=lambda _environment: None,
        browser_factory=lambda _environment, **_kwargs: None,
    )

    process = next(item for item in response.checks if item.category == "process")
    assert process.status == "available"
    assert process.provider == "local_process"
    assert response.status == "ready"
