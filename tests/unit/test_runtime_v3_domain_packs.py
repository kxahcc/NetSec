from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    InMemoryApprovalGate,
    McpToolAdapter,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
)
from agent.providers.providers import ProcessResult  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    EffectClass,
    ModelVisibleContext,
    Observation,
    RunStatus,
    TaskSpec,
    VerificationResult,
)


class DiscoveryModel:
    def __init__(self, query: str, capability_id: str, arguments: Mapping[str, Any]) -> None:
        self.query = query
        self.capability_id = capability_id
        self.arguments = dict(arguments)
        self.phase = 0

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        active = {item.capability_id for item in capabilities}
        if self.phase == 0:
            assert {"capability.search", "artifact.read"} <= active
            self.phase = 1
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id="capability.search",
                arguments={"query": self.query},
            )
        if self.phase == 1:
            assert self.capability_id in active
            self.phase = 2
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id=self.capability_id,
                arguments=self.arguments,
            )
        return AgentAction(kind=ActionKind.FINISH, finish_reason="domain result verified")


class AcceptedVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        return VerificationResult(status="accepted")


def _task(query: str) -> TaskSpec:
    return TaskSpec(
        task_id=f"task-{query.replace(' ', '-')}",
        objective=query,
        task_type="general",
        target="https://target.test",
    )


def _run(
    tmp_path: Path,
    *,
    query: str,
    capability_id: str,
    arguments: Mapping[str, Any],
    http_transport=None,
    directory_query=None,
):
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    registry = build_domain_pack_registry(
        workspace=workspace,
        http_transport=http_transport,
        directory_query=directory_query,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_shell=True,
            supports_persistent_workspace=True,
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("https://target.test",)),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = _task(query)
    result = AgentKernel(
        model=DiscoveryModel(query, capability_id, arguments),
        tools=ToolRuntimeAdapter(runtime),
        capabilities=registry.capabilities_for_task(task),
        verifier=AcceptedVerifier(),
        max_steps=3,
    ).run(task, run_id=f"run-{query.replace(' ', '-')}")
    return result, registry


def test_web_pack_uses_same_kernel(tmp_path: Path) -> None:
    def transport(method: str, url: str, **kwargs: Any):
        return {"status": 200, "headers": {}, "body": b"web-ok", "url": url}

    result, registry = _run(
        tmp_path,
        query="web HTTP api request",
        capability_id="web.http.request",
        arguments={"url": "https://target.test/"},
        http_transport=transport,
    )

    assert result.status == RunStatus.SUCCEEDED
    assert registry.active_pack_ids == ("web-api",)


def test_http_session_preserves_cookies_and_is_cleared_on_cleanup(
    tmp_path: Path,
) -> None:
    seen_cookies: list[str] = []

    def transport(method: str, url: str, **kwargs: Any):
        headers = dict(kwargs.get("headers") or {})
        cookie = str(headers.get("Cookie") or "")
        seen_cookies.append(cookie)
        response_headers = (
            {"Set-Cookie": "PHPSESSID=abc123; Path=/"}
            if method == "POST"
            else {}
        )
        return {
            "status": 200,
            "headers": response_headers,
            "body": b"session-ok",
            "url": url,
        }

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(
        workspace=workspace,
        http_transport=transport,
    )
    task = TaskSpec(
        task_id="task-http-session",
        objective="Preserve an authenticated HTTP session.",
        task_type="web",
        target="https://target.test",
        capability_packs=("web-api",),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
    )
    login = registry.execute(
        run_id="run-http-session",
        step=0,
        task=task,
        environment=environment,
        capability_id="web.http.request",
        arguments={
            "url": "https://target.test/login",
            "method": "POST",
            "body": "user=admin",
        },
    )
    authenticated = registry.execute(
        run_id="run-http-session",
        step=1,
        task=task,
        environment=environment,
        capability_id="web.http.request",
        arguments={
            "url": "https://target.test/private",
            "method": "GET",
        },
    )
    cross_origin = registry.execute(
        run_id="run-http-session",
        step=2,
        task=task,
        environment=environment,
        capability_id="web.http.request",
        arguments={
            "url": "https://other.test/private",
            "method": "GET",
        },
    )
    registry.cleanup_runtime()
    reset = registry.execute(
        run_id="run-http-session",
        step=3,
        task=task,
        environment=environment,
        capability_id="web.http.request",
        arguments={
            "url": "https://target.test/private",
            "method": "GET",
        },
    )

    assert login.payload["cookie_names"] == ["PHPSESSID"]
    assert authenticated.status == "ok"
    assert cross_origin.payload["cookie_names"] == []
    assert reset.status == "ok"
    assert reset.payload["cookie_names"] == []
    assert "session_id" not in login.payload
    assert seen_cookies == ["", "PHPSESSID=abc123", "", ""]


def test_api_pack_uses_same_kernel(tmp_path: Path) -> None:
    def transport(method: str, url: str, **kwargs: Any):
        return {"status": 204, "headers": {}, "body": b"", "url": url}

    result, registry = _run(
        tmp_path,
        query="api endpoint request",
        capability_id="api.http.request",
        arguments={"method": "GET", "url": "https://target.test/api"},
        http_transport=transport,
    )

    assert result.status == RunStatus.SUCCEEDED
    assert registry.active_pack_ids == ("web-api",)


def test_whitebox_pack_reads_workspace_source(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    source = workspace / "app.py"
    source.write_text("print('source')\n", encoding="utf-8")

    result, registry = _run(
        tmp_path,
        query="whitebox source file audit",
        capability_id="whitebox.file.read",
        arguments={"path": str(source)},
    )

    assert result.status == RunStatus.SUCCEEDED
    assert registry.active_pack_ids == ("exec-whitebox",)
    assert result.observations[1].evidence_refs


def test_whitebox_missing_file_is_a_normal_observation_not_a_crash(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_persistent_workspace=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-missing-source",
        objective="Inspect source files.",
        task_type="whitebox",
        target=str(workspace),
        capability_packs=("exec-whitebox",),
    )

    observation = runtime.execute(
        run_id="run-missing-source",
        step=0,
        task=task,
        capability_id="whitebox.file.read",
        arguments={"path": str(workspace / "missing.py")},
    )

    assert observation.status == "ok"
    assert observation.error_code is None
    assert observation.payload["exists"] is False
    assert "does not exist" in observation.summary


def test_whitebox_directory_is_a_structured_observation_not_transport_error(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    bundle = workspace / "inputs" / "host_baseline"
    bundle.mkdir(parents=True)
    registry = build_domain_pack_registry(workspace=workspace)
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_persistent_workspace=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-directory-source",
        objective="Inspect a directory-backed project material.",
        task_type="host",
        capability_packs=("exec-whitebox",),
    )

    observation = runtime.execute(
        run_id="run-directory-source",
        step=0,
        task=task,
        capability_id="whitebox.file.read",
        arguments={"path": "inputs/host_baseline"},
    )

    assert observation.kind == "source_file"
    assert observation.status == "error"
    assert observation.error_code is None
    assert observation.payload["is_directory"] is True
    assert "directory" in observation.summary
    assert "directory-aware capability" in observation.summary


def test_whitebox_source_read_resolves_task_workspace_paths(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    source_dir = workspace / "inputs" / "svc"
    source_dir.mkdir(parents=True)
    source = source_dir / "app.py"
    source.write_text("print('source')\n", encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_persistent_workspace=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-relative-source",
        objective="Inspect uploaded source files.",
        task_type="whitebox",
        target=str(workspace),
        capability_packs=("exec-whitebox",),
    )

    for step, path in enumerate(
        (
            "inputs/svc/app.py",
            "/workspace/inputs/svc/app.py",
            str(source),
        )
    ):
        observation = runtime.execute(
            run_id="run-relative-source",
            step=step,
            task=task,
            capability_id="whitebox.file.read",
            arguments={"path": path},
        )

        assert observation.status == "ok", observation.summary
        assert observation.error_code is None
        assert observation.summary == "read app.py"


def test_whitebox_source_read_rejects_paths_outside_workspace(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("print('secret')\n", encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_persistent_workspace=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-outside-source",
        objective="Inspect uploaded source files.",
        task_type="whitebox",
        target=str(workspace),
        capability_packs=("exec-whitebox",),
    )

    for step, path in enumerate(("../outside.py", str(outside))):
        observation = runtime.execute(
            run_id="run-outside-source",
            step=step,
            task=task,
            capability_id="whitebox.file.read",
            arguments={"path": path},
        )

        assert observation.status == "blocked"
        assert observation.error_code == ActionErrorCode.SCOPE_DENIED
        assert "outside the workspace" in observation.summary


def test_http_host_header_cannot_rebind_the_authorized_authority(tmp_path: Path) -> None:
    transport_calls: list[str] = []

    def transport(method: str, url: str, **kwargs: Any):
        transport_calls.append(url)
        return {"status": 200, "headers": {}, "body": b"ok", "url": url}

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(
        workspace=workspace,
        http_transport=transport,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_browser=True,
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("https://allowed.test",)),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-host-authority",
        objective="Use only the authorized HTTP authority.",
        task_type="web",
        target="https://allowed.test",
        capability_packs=("web-api",),
    )

    rebound = runtime.execute(
        run_id="run-host-authority",
        step=0,
        task=task,
        capability_id="web.http.request",
        arguments={
            "url": "https://allowed.test/",
            "method": "GET",
            "headers": {"Host": "admin.internal"},
        },
    )
    allowed = runtime.execute(
        run_id="run-host-authority",
        step=1,
        task=task,
        capability_id="web.http.request",
        arguments={
            "url": "https://allowed.test/",
            "method": "GET",
            "headers": {"Host": "ALLOWED.test:443"},
        },
    )

    assert rebound.error_code == ActionErrorCode.INVALID_ARGUMENT
    assert "Host header" in rebound.summary
    assert allowed.status == "ok"
    assert transport_calls == ["https://allowed.test/"]


def test_crypto_pack_decodes_toy_value(tmp_path: Path) -> None:
    encoded = base64.b64encode(b"flag{toy}").decode("ascii")
    result, registry = _run(
        tmp_path,
        query="crypto base64 decode",
        capability_id="crypto.transform",
        arguments={"operation": "base64_decode", "data": encoded},
    )

    assert result.status == RunStatus.SUCCEEDED
    assert registry.active_pack_ids == ("crypto",)


def test_binary_pack_identifies_toy_elf(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    binary = workspace / "sample.bin"
    binary.write_bytes(b"\x7fELF" + b"\x00" * 20 + b"hello-binary")

    result, registry = _run(
        tmp_path,
        query="binary reverse strings",
        capability_id="binary.inspect",
        arguments={"path": str(binary)},
    )

    assert result.status == RunStatus.SUCCEEDED
    assert registry.active_pack_ids == ("binary-re",)
    assert result.observations[1].payload["format"] == "elf"


def test_forensics_pack_identifies_toy_png(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    artifact = workspace / "evidence.png"
    artifact.write_bytes(b"\x89PNG\r\n\x1a\n" + b"payload")

    result, registry = _run(
        tmp_path,
        query="forensics artifact evidence",
        capability_id="forensics.inspect",
        arguments={"path": str(artifact)},
    )

    assert result.status == RunStatus.SUCCEEDED
    assert registry.active_pack_ids == ("forensics",)
    assert result.observations[1].payload["media_type"] == "png"


def test_workspace_file_capabilities_return_actionable_directory_errors(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    directory = workspace / "bundle"
    directory.mkdir(parents=True)

    for query, capability_id, arguments in (
        ("ctf archive list", "ctf.archive.list", {"path": str(directory)}),
        ("binary reverse strings inspect", "binary.inspect", {"path": str(directory)}),
        ("forensics artifact evidence", "forensics.inspect", {"path": str(directory)}),
    ):
        result, _registry = _run(
            tmp_path,
            query=query,
            capability_id=capability_id,
            arguments=arguments,
        )
        observation = next(
            item
            for item in result.observations
            if item.error_code == ActionErrorCode.INVALID_ARGUMENT
        )
        assert observation.error_code == ActionErrorCode.INVALID_ARGUMENT
        assert "directory" in observation.summary.lower()
        assert "discovery.source.index" in observation.summary


def test_host_ad_pack_queries_toy_directory(tmp_path: Path) -> None:
    def directory_query(arguments: Mapping[str, Any]):
        return {"query": arguments["query"], "entries": ["user1", "user2"]}

    result, registry = _run(
        tmp_path,
        query="active directory host query",
        capability_id="ad.directory.lookup",
        arguments={"query": "(&(objectClass=user))"},
        directory_query=directory_query,
    )

    assert result.status == RunStatus.SUCCEEDED
    assert registry.active_pack_ids == ("host-ad",)


def test_exec_pack_routes_to_process_handler(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    task = TaskSpec(
        task_id="task-exec",
        objective="run process",
        task_type="general",
        capability_packs=("exec-whitebox",),
    )
    observation = registry.execute(
        run_id="run-exec",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="exec.process.run",
        arguments={"argv": [sys.executable, "-c", "print('exec-ok')"]},
    )

    assert observation.status == "ok"
    assert "exec-ok" in observation.payload["stdout"]


def test_process_and_python_handlers_honor_per_call_timeout_and_error_code(
    tmp_path: Path,
) -> None:
    class CaptureRunner:
        def __init__(self) -> None:
            self.timeouts: list[float | None] = []

        def run(self, argv, *, cwd=None, timeout_seconds=None):
            del argv, cwd
            self.timeouts.append(timeout_seconds)
            return ProcessResult(exit_code=1, stdout="", stderr="failed")

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    runner = CaptureRunner()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
    )
    task = TaskSpec(
        task_id="task-process-timeout",
        objective="Honor bounded per-call process timeouts.",
        task_type="general",
        capability_packs=("exec-whitebox",),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
    )
    process = registry.execute(
        run_id="run-process-timeout",
        step=0,
        task=task,
        environment=environment,
        capability_id="exec.process.run",
        arguments={"argv": ["fixture"], "timeout": 3.5},
    )
    python = registry.execute(
        run_id="run-process-timeout",
        step=1,
        task=task,
        environment=environment,
        capability_id="python.execute",
        arguments={"script": "print('never')", "timeout": 2.25},
    )

    assert runner.timeouts == [3.5, 2.25]
    assert process.status == "error"
    assert process.error_code == ActionErrorCode.TOOL_CRASHED
    assert python.status == "error"
    assert python.error_code == ActionErrorCode.TOOL_CRASHED


def test_shell_exec_runs_model_commands_without_session_dsl(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    task = TaskSpec(
        task_id="task-shell-exec",
        objective="Run a raw shell command.",
        task_type="general",
        capability_packs=("exec-whitebox",),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
    )
    first = registry.execute(
        run_id="run-shell-exec",
        step=0,
        task=task,
        environment=environment,
        capability_id="shell.exec",
        arguments={"command": "echo shell-first"},
    )
    second = registry.execute(
        run_id="run-shell-exec",
        step=1,
        task=task,
        environment=environment,
        capability_id="shell.exec",
        arguments={"command": "echo shell-second"},
    )

    assert first.status == "ok"
    assert second.status == "ok"
    assert "shell-first" in first.payload["stdout"]
    assert "shell-second" in second.payload["stdout"]


def test_shell_exec_surfaces_nonzero_exit_without_losing_output(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    task = TaskSpec(
        task_id="task-shell-exit",
        objective="Observe a failed shell command.",
        task_type="general",
        capability_packs=("exec-whitebox",),
    )
    command = (
        r"cd Z:\definitely-not-a-real-path"
        if os.name == "nt"
        else "ls /definitely-not-a-real-path"
    )
    observation = registry.execute(
        run_id="run-shell-exit",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="shell.exec",
        arguments={"command": command},
    )

    assert observation.status == "error"
    assert observation.payload["exit_code"] != 0
    assert observation.payload["stdout"]
    registry.cleanup_runtime()


def test_model_capability_schemas_and_catalog_are_dsl_free(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    task = TaskSpec(
        task_id="task-catalog",
        objective="Use professional tools.",
        task_type="general",
        capability_packs=("web-api", "exec-whitebox"),
    )
    capabilities = {
        item.capability_id: item
        for item in registry.capabilities_for_task(task)
    }
    shell = capabilities["shell.exec"]

    assert "nmap" in {
        str(item["name"]) for item in shell.metadata["tool_catalog"]
    }
    assert {"aws", "kubectl", "semgrep", "ghidra", "volatility3"} <= {
        str(item["name"]) for item in shell.metadata["tool_catalog"]
    }
    assert shell.effect_class.value == "external_side_effect"
    assert shell.risk == "high"
    for capability in capabilities.values():
        keys = {str(key).casefold() for key in capability.input_schema}
        assert not keys & {
            "session_id",
            "session",
            "cleanup_for",
            "mutation_id",
            "obligation_id",
            "claim_repair",
            "settlement",
        }
    assert "web.http.session.create" not in capabilities
    assert "exec.session.create" not in capabilities


def test_exec_pack_honors_the_injected_execution_environment_runner(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    class RemoteRunner:
        def __init__(self) -> None:
            self.calls: list[tuple[list[str], str | None]] = []

        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del env, input_text
            self.calls.append((list(argv), cwd))
            return ProcessResult(
                exit_code=0,
                stdout="remote-environment-ok",
                stderr="",
            )

    runner = RemoteRunner()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
    )
    task = TaskSpec(
        task_id="task-remote-exec",
        objective="Run through the configured environment.",
        task_type="general",
        capability_packs=("exec-whitebox",),
    )
    observation = registry.execute(
        run_id="run-remote-exec",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="remote-kali",
            kind=ExecutionEnvironmentKind.HYBRID,
        ),
        capability_id="exec.process.run",
        arguments={"argv": ["nmap", "-sV", "10.0.0.1"]},
    )

    assert observation.status == "ok"
    assert observation.payload["stdout"] == "remote-environment-ok"
    assert runner.calls == [
        (
            ["nmap", "-sV", "10.0.0.1"],
            str(workspace.resolve()),
        )
    ]


def test_shell_exec_honors_the_injected_container_runner(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    class ContainerRunner:
        def __init__(self) -> None:
            self.calls: list[tuple[list[str], str | None]] = []

        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del env, input_text
            self.calls.append((list(argv), cwd))
            return ProcessResult(exit_code=0, stdout="container-shell-ok", stderr="")

    runner = ContainerRunner()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
        process_provider=CapabilityProviderKind.CONTAINER_PROCESS,
    )
    task = TaskSpec(
        task_id="task-container-shell",
        objective="Run inside the declared container.",
        task_type="general",
        capability_packs=("exec-whitebox",),
    )
    observation = registry.execute(
        run_id="run-container-shell",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="container",
            kind=ExecutionEnvironmentKind.CONTAINER,
            network_policy="container_policy",
            limits={"available_providers": ["container_process"]},
        ),
        capability_id="shell.exec",
        arguments={"command": "id"},
    )

    assert observation.status == "ok"
    assert observation.payload["stdout"] == "container-shell-ok"
    assert runner.calls == [(["/bin/sh", "-lc", "id"], str(workspace))]
    registry.cleanup_runtime()


def test_container_shell_without_a_runner_never_falls_back_to_the_host(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_provider=CapabilityProviderKind.CONTAINER_PROCESS,
    )
    task = TaskSpec(
        task_id="task-container-missing-runner",
        objective="Fail closed without a container runtime.",
        task_type="general",
        capability_packs=("exec-whitebox",),
    )
    observation = registry.execute(
        run_id="run-container-missing-runner",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="container",
            kind=ExecutionEnvironmentKind.CONTAINER,
            network_policy="container_policy",
            limits={"available_providers": ["container_process"]},
        ),
        capability_id="shell.exec",
        arguments={"command": "echo must-not-run"},
    )

    assert observation.status == "blocked"
    assert observation.error_code.value == "capability_unavailable"
    assert "must-not-run" not in observation.summary


def test_shell_exec_preserves_state_without_a_model_visible_session(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    task = TaskSpec(
        task_id="task-session",
        objective="Keep shell state across steps.",
        task_type="general",
        capability_packs=("exec-whitebox",),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
    )
    set_command = "set NVS_RUNTIME=ok" if os.name == "nt" else "export NVS_RUNTIME=ok"
    read_command = "echo %NVS_RUNTIME%" if os.name == "nt" else "echo $NVS_RUNTIME"
    registry.execute(
        run_id="run-session",
        step=0,
        task=task,
        environment=environment,
        capability_id="shell.exec",
        arguments={"command": set_command},
    )
    observed = registry.execute(
        run_id="run-session",
        step=1,
        task=task,
        environment=environment,
        capability_id="shell.exec",
        arguments={"command": read_command},
    )

    assert observed.status == "ok"
    assert "ok" in observed.payload["stdout"]
    assert "session_id" not in observed.payload
    registry.cleanup_runtime()
    after_cleanup = registry.execute(
        run_id="run-session",
        step=2,
        task=task,
        environment=environment,
        capability_id="shell.exec",
        arguments={"command": read_command},
    )
    assert after_cleanup.status == "ok"
    assert "ok" not in after_cleanup.payload["stdout"]
    registry.cleanup_runtime()


def test_browser_capability_routes_to_browser_handler(tmp_path: Path) -> None:
    calls: list[str] = []

    class Driver:
        def execute(self, operation, arguments):
            calls.append(operation)
            return {
                "status": "ok",
                "summary": "browser inspected",
                "target": arguments.get("url") or "https://target.test",
                "artifact_bytes": b"png",
            }

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(
        workspace=workspace,
        browser_driver=Driver(),
    )
    task = TaskSpec(
        task_id="task-browser",
        objective="inspect page",
        task_type="web",
        capability_packs=("web-api",),
    )
    observation = registry.execute(
        run_id="run-browser",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="web.browser.inspect",
        arguments={
            "operation": "navigate",
            "url": "https://target.test",
        },
    )
    blocked = registry.execute(
        run_id="run-browser",
        step=1,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="web.browser.inspect",
        arguments={
            "operation": "evaluate",
        },
    )
    evaluated = registry.execute(
        run_id="run-browser",
        step=2,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="web.browser.evaluate",
        arguments={"expression": "document.title"},
    )

    assert observation.status == "ok"
    assert observation.summary == "browser inspected"
    assert blocked.status == "error"
    assert "not allowed" in blocked.summary
    assert evaluated.status == "ok"
    assert "session_id" not in observation.payload
    assert "session_id" not in evaluated.payload
    assert calls == ["navigate", "evaluate"]


def test_web_session_login_discovers_form_and_persists_without_cleanup_debt(
    tmp_path: Path,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    http_headers: list[dict[str, str]] = []

    def http_transport(method, url, **kwargs):
        del method
        http_headers.append(dict(kwargs.get("headers") or {}))
        return {"status": 200, "headers": {}, "body": b"authenticated", "url": url}

    class LoginDriver:
        def cookies_for_url(self, session_id, url):
            del session_id, url
            return {"PHPSESSID": "session-value", "security": "low"}

        def execute(self, operation, arguments):
            calls.append((operation, dict(arguments)))
            if operation == "evaluate" and "form_found" in str(
                arguments.get("expression") or ""
            ):
                payload = {
                    "form_found": True,
                    "username": {"name": "username", "id": "", "tag": "input"},
                    "password": {"name": "password", "id": "", "tag": "input"},
                    "submit": {"name": "Login", "id": "", "tag": "input"},
                }
                return {
                    "status": "ok",
                    "summary": "form discovery",
                    "artifact_bytes": json.dumps(payload).encode(),
                    "payload": {},
                }
            if operation == "evaluate":
                probe = {
                    "href": "https://target.test/dashboard",
                    "title": "Dashboard",
                    "login_form_present": False,
                    "body_text": "Welcome admin; submitted secret-password",
                    "html_excerpt": "<h1>Dashboard</h1>secret-password",
                }
                return {
                    "status": "ok",
                    "summary": "probe",
                    "artifact_bytes": json.dumps(probe).encode(),
                    "payload": {"cookie_names": ["PHPSESSID", "security"]},
                }
            return {
                "status": "ok",
                "summary": f"browser {operation}",
                "target": arguments.get("url") or "https://target.test/dashboard",
                "artifact_bytes": b"",
                "payload": {},
            }

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(
        workspace=workspace,
        browser_driver=LoginDriver(),
        http_transport=http_transport,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_browser=True,
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("https://target.test",)),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-login",
        objective="Authenticate to the authorized web application.",
        task_type="web",
        target="https://target.test",
        capability_packs=("web-api",),
    )

    observation = runtime.execute(
        run_id="run-login",
        step=0,
        task=task,
        capability_id="web.session.login",
        arguments={
            "url": "https://target.test/login",
            "username": "admin",
            "password": "secret-password",
        },
    )

    assert observation.status == "ok"
    assert observation.cleanup_required is False
    assert observation.payload["login_form_present"] is False
    assert observation.payload["url"] == "https://target.test/dashboard"
    assert observation.payload["cookie_names"] == ["PHPSESSID", "security"]
    assert "secret-password" not in str(observation.payload)
    assert "session-value" not in str(observation)
    assert [operation for operation, _ in calls] == [
        "navigate",
        "evaluate",
        "fill",
        "fill",
        "click",
        "wait",
        "evaluate",
    ]
    http_observation = runtime.execute(
        run_id="run-login",
        step=1,
        task=task,
        capability_id="web.http.request",
        arguments={"method": "GET", "url": "https://target.test/dashboard"},
    )
    assert http_observation.status == "ok"
    assert "PHPSESSID=session-value" in (http_headers[-1].get("Cookie") or "")
    assert "security=low" in (http_headers[-1].get("Cookie") or "")


def test_remote_mcp_tool_is_data_driven_and_runs_in_mcp_only_environment(
    tmp_path: Path,
) -> None:
    invocations: list[dict[str, Any]] = []

    def invoke(arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        invocations.append(dict(arguments))
        return {
            "status": "ok",
            "content": "remote tool observed the marker",
            "payload": {"marker": "remote-ok"},
        }

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(
        workspace=workspace,
        mcp_tools=(
            McpToolAdapter(
                capability_id="mcp.fixture.inspect",
                tool_name="fixture_inspect",
                description="Inspect the supplied challenge through remote MCP.",
                input_schema={"query": {"type": "string", "required": True}},
                invoke=invoke,
            ),
        ),
    )
    task = TaskSpec(
        task_id="task-mcp",
        objective="Use a remote MCP capability.",
        task_type="general",
        capability_packs=("mcp",),
    )
    observation = registry.execute(
        run_id="run-mcp",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="mcp-only",
            kind=ExecutionEnvironmentKind.REMOTE_MCP,
            limits={"available_providers": ["remote_mcp"]},
        ),
        capability_id="mcp.fixture.inspect",
        arguments={"query": "marker"},
    )

    assert observation.status == "ok"
    assert observation.summary == "remote tool observed the marker"
    assert observation.payload["marker"] == "remote-ok"
    assert invocations == [{"query": "marker"}]


def test_every_domain_capability_exposes_an_executable_input_schema(
    tmp_path: Path,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    task = TaskSpec(
        task_id="task-schemas",
        objective="Load all domain packs.",
        task_type="general",
        capability_packs=(
            "web-api",
            "exec-whitebox",
            "crypto",
            "binary-re",
            "forensics",
            "host-ad",
        ),
    )

    capabilities = registry.capabilities_for_task(task)

    assert capabilities
    assert all(item.input_schema for item in capabilities)


def test_quickjs_runtime_provider_executes_through_the_domain_pack(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from agent.runtime import capabilities as capability_module

    monkeypatch.setattr(
        capability_module.shutil,
        "which",
        lambda name: "/usr/bin/qjs" if name == "qjs" else None,
    )
    calls: list[tuple[list[str], str | None]] = []

    class Runner:
        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del env, input_text
            calls.append((list(argv), cwd))
            return ProcessResult(exit_code=0, stdout="42", stderr="")

    registry = build_domain_pack_registry(
        workspace=tmp_path,
        process_runner=Runner(),
    )
    task = TaskSpec(
        task_id="quickjs-task",
        objective="Execute JavaScript.",
        task_type="general",
        capability_packs=("exec-whitebox",),
    )
    observation = registry.execute(
        run_id="quickjs-run",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="quickjs-platform",
            kind=ExecutionEnvironmentKind.PLATFORM_SANDBOX,
            limits={"available_providers": ["quickjs_runtime"]},
        ),
        capability_id="quickjs.execute",
        arguments={"script": "6 * 7"},
    )

    assert observation.status == "ok"
    assert observation.payload["stdout"] == "42"
    assert calls == [(["qjs", "-e", "6 * 7"], str(tmp_path))]
    capability = next(
        item
        for item in registry.capabilities_for_task(task)
        if item.capability_id == "quickjs.execute"
    )
    assert capability.scope_type == "none"
    assert capability.requires_scope is False
    assert capability.effect_class is EffectClass.EXTERNAL_SIDE_EFFECT
    assert capability.metadata["raw_execution"] is True


def test_web_and_browser_sessions_isolate_subject_identities_in_one_task(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    requests: list[dict[str, str]] = []
    browser_namespaces: list[str] = []

    def transport(method, url, headers=None, body=None, timeout=30):
        del method, body, timeout
        request_headers = {str(k): str(v) for k, v in dict(headers or {}).items()}
        requests.append(request_headers)
        response_headers: dict[str, str] = {}
        if url.endswith("/login"):
            identity = request_headers.get("X-Identity", "anonymous")
            response_headers["Set-Cookie"] = f"sid={identity}; Path=/"
        return {
            "status": 200,
            "headers": response_headers,
            "body": b"ok",
            "url": url,
            "body_truncated": False,
        }

    class BrowserRecorder:
        def execute(self, operation, arguments):
            browser_namespaces.append(str(arguments.get("_task_id") or ""))
            return {"status": "ok", "summary": operation, "target": arguments.get("url", "")}

    registry = build_domain_pack_registry(
        workspace=workspace,
        http_transport=transport,
        browser_driver=BrowserRecorder(),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="identity-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_shell=True,
            supports_browser=True,
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("https://target.test",)),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-multi-identity",
        objective="Exercise multiple authorized web identities in one task.",
        task_type="pentesting",
        target="https://target.test",
        capability_packs=("web-api",),
    )
    for step, identity in enumerate(("alice", "bob")):
        runtime.execute(
            run_id="run-multi-identity",
            step=step,
            task=task,
            capability_id="web.http.request",
            arguments={
                "url": "https://target.test/login",
                "headers": {"X-Identity": identity},
                "session_identity": identity,
            },
        )
    alice = runtime.execute(
        run_id="run-multi-identity",
        step=2,
        task=task,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/whoami", "session_identity": "alice"},
    )
    bob = runtime.execute(
        run_id="run-multi-identity",
        step=3,
        task=task,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/whoami", "session_identity": "bob"},
    )
    default = runtime.execute(
        run_id="run-multi-identity",
        step=4,
        task=task,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/whoami"},
    )
    for step, identity in enumerate(("alice", "bob", ""), start=5):
        runtime.execute(
            run_id="run-multi-identity",
            step=step,
            task=task,
            capability_id="web.browser.inspect",
            arguments={
                "operation": "navigate",
                "url": "https://target.test/",
                **({"session_identity": identity} if identity else {}),
            },
        )

    assert alice.payload["session_identity"] == "alice"
    assert bob.payload["session_identity"] == "bob"
    assert default.payload["session_identity"] == "default"
    assert requests[2].get("Cookie") == "sid=alice"
    assert requests[3].get("Cookie") == "sid=bob"
    assert "Cookie" not in requests[4]
    assert len(set(browser_namespaces)) == 3
    assert browser_namespaces[0].endswith(":alice")
    assert browser_namespaces[1].endswith(":bob")
    invalid = runtime.execute(
        run_id="run-multi-identity",
        step=8,
        task=task,
        capability_id="web.http.request",
        arguments={
            "url": "https://target.test/whoami",
            "session_identity": "../escape",
        },
    )
    assert invalid.status == "error"


def test_transient_http_unavailable_retries_reads_but_not_mutations(
    tmp_path: Path,
) -> None:
    calls: list[str] = []

    def transport(method: str, url: str, **kwargs: Any):
        del url, kwargs
        calls.append(method)
        if method == "POST":
            return {
                "status": 503,
                "headers": {"Retry-After": "1"},
                "body": b'{"code":"resource_unavailable"}',
                "url": "https://target.test/challenge",
            }
        if len(calls) == 1:
            return {
                "status": 503,
                "headers": {"Retry-After": "1"},
                "body": b'{"code":"resource_unavailable"}',
                "url": "https://target.test/challenges",
            }
        return {
            "status": 200,
            "headers": {},
            "body": b'{"challenges":[]}',
            "url": "https://target.test/challenges",
        }

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(
        workspace=workspace,
        http_transport=transport,
    )
    task = TaskSpec(
        task_id="task-http-transient",
        objective="Reconcile a transient hosted target response.",
        task_type="web",
        target="https://target.test",
        capability_packs=("web-api",),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
    )

    read = registry.execute(
        run_id="run-http-transient",
        step=0,
        task=task,
        environment=environment,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/challenges", "method": "GET"},
    )
    assert read.status == "ok"
    assert read.payload["status"] == 200
    assert [item["status"] for item in read.payload["provider_attempts"]] == [
        "error",
        "ok",
    ]

    calls.clear()
    mutation = registry.execute(
        run_id="run-http-transient",
        step=1,
        task=task,
        environment=environment,
        capability_id="web.http.request",
        arguments={
            "url": "https://target.test/challenge",
            "method": "POST",
            "body": "action=start",
        },
    )
    assert calls == ["POST"]
    assert mutation.status == "error"
    assert mutation.retryable is True
    assert mutation.payload["status"] == 503
    assert mutation.payload["headers"]["Retry-After"] == "1"
