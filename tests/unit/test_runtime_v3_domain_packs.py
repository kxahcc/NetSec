from __future__ import annotations

import base64
import sys
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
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
            assert active == {"capability.search"}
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


def test_api_pack_uses_same_kernel(tmp_path: Path) -> None:
    def transport(method: str, url: str, **kwargs: Any):
        return {"status": 204, "headers": {}, "body": b"", "url": url}

    result, registry = _run(
        tmp_path,
        query="api endpoint request",
        capability_id="api.http.request",
        arguments={"method": "POST", "url": "https://target.test/api"},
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


def test_browser_capability_routes_to_browser_handler(tmp_path: Path) -> None:
    calls: list[str] = []

    class Driver:
        def execute(self, operation, arguments):
            calls.append(operation)
            return {
                "status": "ok",
                "summary": "browser inspected",
                "target": arguments["url"],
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
        arguments={"operation": "navigate", "url": "https://target.test"},
    )

    assert observation.status == "ok"
    assert observation.summary == "browser inspected"
    assert calls == ["navigate"]
