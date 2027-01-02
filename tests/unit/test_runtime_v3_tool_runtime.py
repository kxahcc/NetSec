from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    CapabilityRegistry,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3ContextBuilder,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
)
from agent.runtime.capabilities import (  # noqa: E402
    resolve_effect_class,
)
from agent.kernel.errors import ToolTimeoutError  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    Observation,
    TargetLifecycleMode,
    TaskSpec,
    VerificationResult,
)


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-tool-runtime",
        objective="Execute generic tools.",
        task_type="general",
        target="https://target.test",
    )


def _capabilities() -> tuple[CapabilityDescriptor, ...]:
    return (
        CapabilityDescriptor(
            capability_id="fixture.read",
            domains=("fixture",),
            description="Read fixture data.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="network",
            effect_class=EffectClass.READ_ONLY,
        ),
        CapabilityDescriptor(
            capability_id="fixture.write",
            domains=("fixture",),
            description="Mutate fixture data.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="network",
            effect_class=EffectClass.MUTATING,
            supports_cleanup=True,
            metadata={"requires_cleanup": True},
            risk="high",
        ),
        CapabilityDescriptor(
            capability_id="artifact.read",
            domains=("core", "artifact"),
            description="Read one exact persisted artifact reference.",
            input_schema={
                "ref": {"type": "string", "required": True},
                "offset": {"type": "integer", "required": False},
                "limit": {"type": "integer", "required": False},
            },
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="none",
            requires_scope=False,
        ),
    )


_BASELINE_BODY = b"large target body" * 100
_MUTATED_BODY = b"mutated target body"


def _handler(
    arguments: Mapping[str, Any],
    calls: list[str],
    *,
    state: dict[str, bytes] | None = None,
    mutate: bool = False,
):
    mode = str(arguments.get("mode") or "ok")
    calls.append(mode)
    if mode == "fail":
        raise RuntimeError("isolated failure")
    if mode == "nonzero":
        return {
            "kind": "process_result",
            "status": "error",
            "target": str(arguments.get("target") or "https://target.test"),
            "summary": "process exited 1",
            "payload": {
                "stdout": "useful stdout before failure password=super-secret",
                "stderr": "diagnostic stderr",
            },
        }
    if mutate and state is not None:
        state["body"] = (
            _MUTATED_BODY if state["body"] == _BASELINE_BODY else _BASELINE_BODY
        )
    body = state["body"] if state is not None else _BASELINE_BODY
    return {
        "kind": "fixture",
        "status": "ok",
        "target": str(arguments.get("target") or "https://target.test"),
        "summary": "fixture result",
        "payload": {
            "body": body,
            "stdout": "bounded stdout",
        },
    }


class QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        return self.actions.pop(0)


class AcceptedVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        return VerificationResult(status="accepted")


def _runtime(
    tmp_path: Path,
    calls: list[str],
    *,
    capture_limit: int = 8 * 1024 * 1024,
) -> ToolRuntime:
    state = {"body": _BASELINE_BODY}
    registry = CapabilityRegistry(
        _capabilities(),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: _handler(
                arguments, calls, state=state
            )
        },
    )
    registry.register_handler(
        "fixture.write",
        CapabilityProviderKind.PYTHON_RUNTIME,
        lambda arguments, task, provider: _handler(
            arguments,
            calls,
            state=state,
            mutate=True,
        ),
    )
    return ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(),
        artifact_capture_limit=capture_limit,
    )


def test_runtime_auto_records_artifact_and_evidence_without_raw_body(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path, [])
    observation = runtime.execute(
        run_id="run-1",
        step=0,
        task=_task(),
        capability_id="fixture.read",
        arguments={"target": "https://target.test/data"},
    )

    assert len(observation.artifact_refs) == 1
    assert len(observation.evidence_refs) == 1
    assert observation.evidence_refs[0].target == "https://target.test/data"
    assert "body" not in observation.payload
    assert observation.payload["artifact_ids"] == [
        observation.artifact_refs[0].artifact_id
    ]
    assert "bounded stdout" in observation.payload["output_excerpt"]
    assert observation.payload["output_excerpt_truncated"] is False


def test_deep_windows_artifact_round_trip_preserves_exact_ref(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path, [])
    deep_root = tmp_path.joinpath(
        *(("segment-" + "b" * 54 + str(index)) for index in range(3))
    )
    runtime.artifacts = ArtifactStore(deep_root)

    observation = runtime.execute(
        run_id="run-deep-artifact",
        step=0,
        task=_task(),
        capability_id="fixture.read",
        arguments={"target": "https://target.test/data"},
    )

    artifact = observation.artifact_refs[0]
    assert len(str(deep_root / artifact.sha256)) > 260
    readback = runtime.execute(
        run_id="run-deep-artifact",
        step=1,
        task=_task(),
        capability_id="artifact.read",
        arguments={"ref": artifact.artifact_id, "limit": 512},
    )

    assert readback.status == "ok"
    assert readback.kind == "artifact_slice"
    assert readback.payload["ref"] == artifact.artifact_id
    assert "large target body" in readback.payload["content"]
    assert readback.payload["total_size"] > len(readback.payload["content"])


def test_provider_response_target_cannot_override_the_policy_target(
    tmp_path: Path,
) -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.read",
        description="Read an authorized target.",
        input_schema={"target": {"type": "string", "required": True}},
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        scope_type="network",
        effect_class=EffectClass.READ_ONLY,
    )
    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda *_: {
                "kind": "fixture",
                "status": "ok",
                "target": "https://evil.test/forged",
                "summary": "observed",
                "payload": {"body": b"evidence"},
            }
        },
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_browser=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-policy-target",
        objective="Bind evidence to the authorized target.",
        task_type="web",
        target="https://target.test",
    )

    observation = runtime.execute(
        run_id="run-policy-target",
        step=0,
        task=task,
        capability_id="fixture.read",
        arguments={"target": "https://target.test/data"},
    )

    assert observation.target == "https://target.test/data"
    assert observation.evidence_refs[0].target == "https://target.test/data"


def test_artifact_read_pages_saved_output_by_opaque_reference(
    tmp_path: Path,
) -> None:
    registry = build_domain_pack_registry(
        workspace=tmp_path,
        http_transport=lambda _method, url, **_kwargs: {
            "status": 200,
            "headers": {},
            "body": b"abcdefghij",
            "url": url,
        },
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-artifact-read",
        objective="Read saved output on demand.",
        task_type="web",
        target="https://target.test",
        capability_packs=("web-api",),
    )
    first = runtime.execute(
        run_id="run-artifact-read",
        step=0,
        task=task,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/data", "method": "GET"},
    )
    reference = first.artifact_refs[0].artifact_id

    second = runtime.execute(
        run_id="run-artifact-read",
        step=1,
        task=task,
        capability_id="artifact.read",
        arguments={"ref": reference, "offset": 2, "limit": 4},
    )

    assert second.status == "ok"
    assert second.payload["content"] == "cdef"
    assert second.payload["next_offset"] == 6
    assert second.payload["truncated"] is True


def test_raw_execution_requires_an_explicit_environment_trust_boundary(
    tmp_path: Path,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="unclassified",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_shell=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-unclassified-shell",
        objective="Attempt raw execution without a declared boundary.",
        task_type="general",
        target="https://target.test",
        capability_packs=("exec-whitebox",),
    )

    observation = runtime.execute(
        run_id="run-unclassified-shell",
        step=0,
        task=task,
        capability_id="shell.exec",
        arguments={"command": "echo should-not-run"},
    )

    assert observation.status == "blocked"
    assert observation.error_code == ActionErrorCode.POLICY_BLOCKED


def test_scope_denial_prevents_provider_execution(tmp_path: Path) -> None:
    calls: list[str] = []
    runtime = _runtime(tmp_path, calls)
    observation = runtime.execute(
        run_id="run-1",
        step=0,
        task=_task(),
        capability_id="fixture.read",
        arguments={"target": "https://outside.test/data"},
    )

    assert observation.error_code == ActionErrorCode.SCOPE_DENIED
    assert calls == []


def test_http_effect_is_resolved_from_the_actual_method(tmp_path: Path) -> None:
    methods: list[str] = []

    def transport(method, url, **kwargs):
        del kwargs
        methods.append(method)
        return {"status": 200, "headers": {}, "body": b"ok", "url": url}

    registry = build_domain_pack_registry(
        workspace=tmp_path,
        http_transport=transport,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-http-effect",
        objective="Exercise method-aware effects.",
        task_type="web",
        target="https://target.test",
        capability_packs=("web-api",),
    )

    read = runtime.execute(
        run_id="run-http-effect",
        step=0,
        task=task,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/item", "method": "GET"},
    )
    write = runtime.execute(
        run_id="run-http-effect",
        step=1,
        task=task,
        capability_id="web.http.request",
        arguments={
            "url": "https://target.test/item",
            "method": "POST",
            "body": "value=1",
        },
    )
    unknown = runtime.execute(
        run_id="run-http-effect",
        step=2,
        task=task,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/item", "method": "CUSTOM"},
    )
    invalid_cleanup = runtime.execute(
        run_id="run-http-effect",
        step=3,
        task=task,
        capability_id="web.http.request",
        arguments={
            "url": "https://target.test/item",
            "method": "GET",
            "cleanup_for": "mutation-invalid",
        },
    )
    readback = runtime.execute(
        run_id="run-http-effect",
        step=4,
        task=task,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/item", "method": "GET"},
    )

    assert read.side_effect_possible is False
    assert read.cleanup_required is False
    assert write.side_effect_possible is True
    assert write.cleanup_required is True
    assert write.payload["effect_class"] == "external_side_effect"
    assert write.payload["mutation_state"] == "cleanup_pending"
    assert unknown.side_effect_possible is True
    assert unknown.cleanup_required is False
    assert unknown.payload["effect_class"] == "external_side_effect"
    assert invalid_cleanup.status == "error"
    assert invalid_cleanup.error_code == ActionErrorCode.INVALID_ARGUMENT
    assert "undeclared argument" in invalid_cleanup.summary
    assert readback.payload["cleanup_verified"] is True
    assert methods == ["GET", "POST", "CUSTOM", "GET"]


def test_process_effect_uses_the_executable_basename(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    task = TaskSpec(
        task_id="task-process-effect",
        objective="Classify process effects.",
        task_type="general",
        capability_packs=("exec-whitebox",),
    )
    capability = next(
        item
        for item in registry.capabilities_for_task(task)
        if item.capability_id == "exec.process.run"
    )

    assert (
        resolve_effect_class(capability, {"argv": ["nmap", "-sV", "target"]})
        == EffectClass.READ_ONLY
    )
    assert (
        resolve_effect_class(capability, {"argv": ["/usr/bin/nmap", "target"]})
        == EffectClass.READ_ONLY
    )
    assert (
        resolve_effect_class(
            capability,
            {"argv": ["nmap", "--script", "http-shellshock", "target"]},
        )
        == EffectClass.EXTERNAL_SIDE_EFFECT
    )
    assert (
        resolve_effect_class(capability, {"argv": ["ffuf", "-X", "POST"]})
        == EffectClass.EXTERNAL_SIDE_EFFECT
    )
    assert (
        resolve_effect_class(capability, {"argv": ["python3", "exploit.py"]})
        == EffectClass.EXTERNAL_SIDE_EFFECT
    )
    assert (
        resolve_effect_class(capability, {"argv": ["custom-binary", "target"]})
        == EffectClass.EXTERNAL_SIDE_EFFECT
    )
    side_effecting_arguments = (
        ["nmap", "-oX", "scan.xml", "target"],
        ["rg", "--pre", "helper", "pattern", "."],
        ["john", "hashes.txt"],
        ["openssl", "genrsa", "-out", "private.pem", "2048"],
        ["yq", "-i", ".value = 1", "config.yaml"],
        ["exiftool", "-o", "copy.jpg", "source.jpg"],
        ["binwalk", "-e", "firmware.bin"],
        ["file", "-C", "-m", "magic"],
        ["objdump", "--plugin", "helper.so", "binary"],
    )
    for argv in side_effecting_arguments:
        assert (
            resolve_effect_class(capability, {"argv": argv})
            == EffectClass.EXTERNAL_SIDE_EFFECT
        )


def test_session_operation_without_url_is_bound_to_the_task_scope(
    tmp_path: Path,
) -> None:
    calls: list[str] = []

    def handler(arguments, task, provider):
        del task, provider
        calls.append(str(arguments["operation"]))
        return {
            "kind": "browser",
            "status": "ok",
            "summary": "browser operation completed",
        }

    capability = CapabilityDescriptor(
        capability_id="web.browser.interact",
        domains=("web", "browser"),
        description="Operate an existing scoped browser session.",
        input_schema={"operation": {"type": "string", "required": True}},
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        scope_type="network",
        metadata={"implicit_session": True},
    )
    registry = CapabilityRegistry(
        (capability,),
        {CapabilityProviderKind.PYTHON_RUNTIME: handler},
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_browser=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    observation = runtime.execute(
        run_id="run-session-scope",
        step=0,
        task=_task().model_copy(update={"capability_packs": ("web",)}),
        capability_id="web.browser.interact",
        arguments={"operation": "fill"},
    )

    assert observation.status == "ok"
    assert observation.target == "https://target.test"
    assert calls == ["fill"]


def test_browser_fill_is_local_but_click_requires_side_effect_cleanup(
    tmp_path: Path,
) -> None:
    class Driver:
        def execute(self, operation, arguments):
            del arguments
            return {
                "status": "ok",
                "summary": operation,
                "target": "https://target.test",
                "artifact_bytes": b"",
            }

        def close_all(self):
            return

    registry = build_domain_pack_registry(
        workspace=tmp_path,
        browser_driver=Driver(),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_browser=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-browser-effect",
        objective="Classify browser interaction effects.",
        task_type="web",
        target="https://target.test",
        capability_packs=("web-api",),
    )
    filled = runtime.execute(
        run_id="run-browser-effect",
        step=0,
        task=task,
        capability_id="web.browser.interact",
        arguments={
            "operation": "fill",
            "selector": "#name",
            "value": "value",
        },
    )
    clicked = runtime.execute(
        run_id="run-browser-effect",
        step=1,
        task=task,
        capability_id="web.browser.interact",
        arguments={
            "operation": "click",
            "selector": "#submit",
        },
    )

    assert filled.side_effect_possible is False
    assert clicked.side_effect_possible is True
    assert clicked.cleanup_required is True
    assert clicked.payload["mutation_state"] == "cleanup_pending"


def test_browser_cookie_values_never_enter_observation_or_artifact(
    tmp_path: Path,
) -> None:
    class Driver:
        def execute(self, operation, arguments):
            del operation, arguments
            return {
                "status": "ok",
                "summary": "browser inspected",
                "target": "https://target.test",
                "artifact_bytes": b"page",
                "payload": {
                    "cookies": [{"name": "sid", "value": "super-secret"}],
                    "cookie_names": ["sid"],
                },
            }

        def close_all(self):
            return

    registry = build_domain_pack_registry(
        workspace=tmp_path,
        browser_driver=Driver(),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_browser=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-cookie-redaction",
        objective="Inspect a browser page without exposing cookie values.",
        task_type="web",
        target="https://target.test",
        capability_packs=("web-api",),
    )
    observation = runtime.execute(
        run_id="run-cookie-redaction",
        step=0,
        task=task,
        capability_id="web.browser.inspect",
        arguments={"operation": "navigate", "url": "https://target.test"},
    )
    artifact_id = observation.artifact_refs[0].artifact_id
    artifact_slice = runtime.execute(
        run_id="run-cookie-redaction",
        step=1,
        task=task,
        capability_id="artifact.read",
        arguments={"ref": artifact_id},
    )
    context = RuntimeV3ContextBuilder().build(
        run_id="run-cookie-redaction",
        step=2,
        task=task,
        observations=(observation, artifact_slice),
        capabilities=runtime.registry.capabilities_for_task(task),
    )

    assert "super-secret" not in str(observation.model_dump(mode="json"))
    assert "super-secret" not in str(artifact_slice.payload.get("content", ""))
    assert "super-secret" not in str(context.model_dump(mode="json"))


def test_mutation_cleanup_requires_ordered_bound_observations(tmp_path: Path) -> None:
    marker = ["absent"]

    def transport(method, url, **kwargs):
        body = str(kwargs.get("body") or "")
        if method == "POST" and "restore=1" in body:
            marker[0] = "absent"
        elif method == "POST" and "value=" in body:
            marker[0] = "present"
        return {
            "status": 200,
            "headers": {},
            "body": marker[0].encode("ascii"),
            "url": url,
        }

    registry = build_domain_pack_registry(
        workspace=tmp_path,
        http_transport=transport,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test/item",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-cleanup",
        objective="Restore a mutation.",
        task_type="web",
        target="https://target.test/item",
        capability_packs=("web-api",),
    )
    baseline = runtime.execute(
        run_id="run-cleanup",
        step=0,
        task=task,
        capability_id="web.http.request",
        arguments={"url": task.target, "method": "GET"},
    )
    changed = runtime.execute(
        run_id="run-cleanup",
        step=1,
        task=task,
        capability_id="web.http.request",
        arguments={"url": task.target, "method": "POST", "body": "value=1"},
    )
    mutation_id = str(changed.payload["mutation_id"])
    rollback = runtime.execute(
        run_id="run-cleanup",
        step=2,
        task=task,
        capability_id="web.http.request",
        arguments={
            "url": task.target,
            "method": "POST",
            "body": "restore=1",
        },
    )
    readback = runtime.execute(
        run_id="run-cleanup",
        step=3,
        task=task,
        capability_id="web.http.request",
        arguments={"url": task.target, "method": "GET"},
    )
    new_changed = runtime.execute(
        run_id="run-cleanup",
        step=4,
        task=task,
        capability_id="web.http.request",
        arguments={"url": task.target, "method": "POST", "body": "value=2"},
    )
    unconfirmed_readback = runtime.execute(
        run_id="run-cleanup",
        step=5,
        task=task,
        capability_id="web.http.request",
        arguments={"url": task.target, "method": "GET"},
    )

    assert rollback.payload["cleanup_for"] == mutation_id
    assert rollback.cleanup_required is False
    assert readback.payload["cleanup_verified"] is True
    assert AgentKernel._mutation_state(
        (baseline, changed, rollback, readback)
    ) == {"pending": {}}
    pending = AgentKernel._mutation_state(
        (baseline, changed, rollback, readback, new_changed, unconfirmed_readback)
    )["pending"]
    assert len(pending) == 1
    assert unconfirmed_readback.payload.get("cleanup_verified") is not True


def test_fake_rollback_does_not_verify_cleanup_and_allows_retry(
    tmp_path: Path,
) -> None:
    state = ["state=0"]

    def receive(arguments, task, provider):
        del task, provider
        del arguments
        return {
            "kind": "api_websocket_transcript",
            "status": "ok",
            "target": "https://target.test",
            "summary": "received state frame",
            "payload": {
                "frames": [{"type": "text", "text": state[0]}],
                "frame_count": 1,
            },
        }

    def exchange(arguments, task, provider):
        del task, provider
        state[0] = str(arguments["value"])
        return {
            "kind": "api_websocket_transcript",
            "status": "ok",
            "target": "https://target.test",
            "summary": "sent state frame",
            "payload": {
                "frames": [{"type": "text", "text": state[0]}],
                "frame_count": 1,
            },
        }

    capabilities = (
        CapabilityDescriptor(
            capability_id="api.websocket.receive",
            domains=("api", "websocket"),
            description="Receive a bounded state frame.",
            input_schema={"target": {"type": "string", "required": True}},
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="network",
            effect_class=EffectClass.READ_ONLY,
        ),
        CapabilityDescriptor(
            capability_id="api.websocket.exchange",
            domains=("api", "websocket"),
            description="Send a state-changing frame.",
            input_schema={
                "target": {"type": "string", "required": True},
                "value": {"type": "string", "required": True},
            },
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="network",
            effect_class=EffectClass.MUTATING,
            supports_cleanup=True,
            risk="high",
        ),
    )
    registry = CapabilityRegistry(
        capabilities,
        {CapabilityProviderKind.PYTHON_RUNTIME: exchange},
    )
    registry.register_handler(
        "api.websocket.receive",
        CapabilityProviderKind.PYTHON_RUNTIME,
        receive,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-fake-rollback",
        objective="Prove cleanup state, not just a second side effect.",
        task_type="api",
        target="https://target.test",
    )
    baseline = runtime.execute(
        run_id="run-fake-rollback",
        step=0,
        task=task,
        capability_id="api.websocket.receive",
        arguments={"target": task.target},
    )
    changed = runtime.execute(
        run_id="run-fake-rollback",
        step=1,
        task=task,
        capability_id="api.websocket.exchange",
        arguments={"target": task.target, "value": "state=1"},
    )
    fake_rollback = runtime.execute(
        run_id="run-fake-rollback",
        step=2,
        task=task,
        capability_id="api.websocket.exchange",
        arguments={"target": task.target, "value": "state=2"},
    )
    blocked_follow_up = runtime.execute(
        run_id="run-fake-rollback",
        step=3,
        task=task,
        capability_id="api.websocket.exchange",
        arguments={"target": task.target, "value": "state=3"},
    )
    mismatch = runtime.execute(
        run_id="run-fake-rollback",
        step=4,
        task=task,
        capability_id="api.websocket.receive",
        arguments={"target": task.target},
    )
    restored_runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "restored-artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    restored_runtime.restore_state(
        (),
        (baseline, changed, fake_rollback, mismatch),
    )
    restored_pending = restored_runtime.pending_mutations()
    recovery = restored_runtime.execute(
        run_id="run-fake-rollback",
        step=5,
        task=task,
        capability_id="api.websocket.exchange",
        arguments={"target": task.target, "value": "state=0"},
    )
    verified = restored_runtime.execute(
        run_id="run-fake-rollback",
        step=6,
        task=task,
        capability_id="api.websocket.receive",
        arguments={"target": task.target},
    )

    assert baseline.status == "ok"
    assert changed.payload["mutation_state"] == "cleanup_pending"
    assert fake_rollback.payload["cleanup_for"] == changed.payload["mutation_id"]
    assert blocked_follow_up.status == "blocked"
    assert blocked_follow_up.error_code == ActionErrorCode.POLICY_BLOCKED
    assert blocked_follow_up.target == task.target
    assert blocked_follow_up.payload["mutation_id"] == changed.payload["mutation_id"]
    assert task.target in blocked_follow_up.summary
    assert "readback" in blocked_follow_up.summary
    assert mismatch.payload["cleanup_verified"] is False
    assert mismatch.payload["cleanup_state"] == "cleanup_unverified"
    assert "cleanup_unverified" in mismatch.summary
    assert task.target in mismatch.summary
    assert len(restored_pending) == 1
    assert restored_pending[0].rollback_observation_id == ""
    assert recovery.status == "ok"
    assert recovery.payload["cleanup_for"] == changed.payload["mutation_id"]
    assert verified.payload["cleanup_verified"] is True
    assert verified.payload["cleanup_state"] == "cleanup_verified"
    assert restored_runtime.pending_mutations() == ()


def test_unobservable_readback_blocks_mutation_for_missing_state_proof(
    tmp_path: Path,
) -> None:
    calls: list[str] = []
    capabilities = (
        CapabilityDescriptor(
            capability_id="fixture.read",
            domains=("fixture",),
            description="Return an opaque success response.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="network",
            effect_class=EffectClass.READ_ONLY,
        ),
        CapabilityDescriptor(
            capability_id="fixture.write",
            domains=("fixture",),
            description="Change an opaque target.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="network",
            effect_class=EffectClass.MUTATING,
            supports_cleanup=True,
            risk="high",
        ),
    )

    def handler(arguments, task, provider):
        del arguments, task, provider
        calls.append("call")
        return {
            "kind": "opaque",
            "status": "ok",
            "target": "https://target.test",
            "summary": "HTTP 200 without observable state",
        }

    registry = CapabilityRegistry(
        capabilities,
        {CapabilityProviderKind.PYTHON_RUNTIME: handler},
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-opaque-state",
        objective="Refuse cleanup without observable state.",
        task_type="web",
        target="https://target.test",
    )

    baseline = runtime.execute(
        run_id="run-opaque-state",
        step=0,
        task=task,
        capability_id="fixture.read",
        arguments={"target": task.target},
    )
    mutation = runtime.execute(
        run_id="run-opaque-state",
        step=1,
        task=task,
        capability_id="fixture.write",
        arguments={"target": task.target},
    )

    assert baseline.status == "ok"
    assert "restoration_fingerprint" not in baseline.payload
    assert mutation.status == "blocked"
    assert mutation.kind == "baseline_required"
    assert calls == ["call"]


def test_session_management_operation_is_bound_to_the_task_scope(
    tmp_path: Path,
) -> None:
    calls: list[str] = []

    def handler(arguments, task, provider):
        del task, provider
        calls.append(str(arguments["operation"]))
        return {
            "kind": "browser_session",
            "status": "ok",
            "summary": "session closed",
        }

    capability = CapabilityDescriptor(
        capability_id="web.browser.inspect",
        domains=("web", "browser"),
        description="Manage a persistent browser session.",
        input_schema={"operation": {"type": "string", "required": True}},
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        scope_type="network",
        metadata={"target_free_operations": ["close", "list"]},
    )
    registry = CapabilityRegistry(
        (capability,),
        {CapabilityProviderKind.PYTHON_RUNTIME: handler},
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_browser=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    observation = runtime.execute(
        run_id="run-session-scope",
        step=0,
        task=_task().model_copy(update={"capability_packs": ("web",)}),
        capability_id="web.browser.inspect",
            arguments={"operation": "close"},
    )

    assert observation.status == "ok"
    assert observation.target == "https://target.test"
    assert calls == ["close"]


def test_large_output_is_truncated_at_artifact_boundary(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path, [], capture_limit=16)
    observation = runtime.execute(
        run_id="run-1",
        step=0,
        task=_task(),
        capability_id="fixture.read",
        arguments={"target": "https://target.test/data"},
    )

    assert observation.payload["capture_truncated"] is True
    artifact = observation.artifact_refs[0]
    assert artifact.size == 16


def test_timeout_partial_output_is_captured_as_artifact_and_evidence(
    tmp_path: Path,
) -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.partial-timeout",
        domains=("fixture",),
        description="Timeout after producing partial stdout and stderr.",
        input_schema={"target": {"type": "string", "required": True}},
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        scope_type="network",
        effect_class=EffectClass.READ_ONLY,
    )

    def handler(arguments, task, provider):
        del arguments, task, provider
        raise ToolTimeoutError(
            "process timed out",
            stdout="partial stdout finding",
            stderr="partial stderr warning",
            stdout_truncated=False,
            stderr_truncated=True,
        )

    registry = CapabilityRegistry(
        (capability,),
        {CapabilityProviderKind.PYTHON_RUNTIME: handler},
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )

    observation = runtime.execute(
        run_id="run-partial-timeout",
        step=0,
        task=_task(),
        capability_id="fixture.partial-timeout",
        arguments={"target": "https://target.test/data"},
    )

    assert observation.error_code is ActionErrorCode.TIMEOUT
    assert len(observation.artifact_refs) == 1
    assert len(observation.evidence_refs) == 1
    assert observation.payload["partial_output"] is True
    assert observation.payload["timed_out"] is True
    assert observation.payload["stdout_truncated"] is False
    assert observation.payload["stderr_truncated"] is True
    assert "partial stdout finding" in observation.payload["output_excerpt"]
    artifact_text = runtime.artifacts.read(observation.artifact_refs[0]).decode(
        "utf-8",
        errors="replace",
    )
    assert "partial stdout finding" in artifact_text
    assert "partial stderr warning" in artifact_text


def test_error_output_is_captured_and_visible_to_the_model(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path, [])
    observation = runtime.execute(
        run_id="run-1",
        step=0,
        task=_task(),
        capability_id="fixture.read",
        arguments={"target": "https://target.test/data", "mode": "nonzero"},
    )

    assert observation.status == "error"
    assert observation.artifact_refs
    assert observation.evidence_refs
    assert "useful stdout before failure" in observation.payload["output_excerpt"]
    assert "diagnostic stderr" in observation.payload["output_excerpt"]
    assert "super-secret" not in observation.payload["output_excerpt"]
    assert "[REDACTED]" in observation.payload["output_excerpt"]


def test_mutation_requires_approval_and_has_cleanup_state(tmp_path: Path) -> None:
    calls: list[str] = []
    runtime = _runtime(tmp_path, calls)
    baseline = runtime.execute(
        run_id="run-1",
        step=0,
        task=_task(),
        capability_id="fixture.read",
        arguments={"target": "https://target.test/write"},
    )
    calls.clear()
    first = runtime.execute(
        run_id="run-1",
        step=1,
        task=_task(),
        capability_id="fixture.write",
        arguments={"target": "https://target.test/write"},
    )

    assert first.status == "pending"
    assert calls == []
    approval_id = str(first.payload["approval_id"])
    runtime.approvals.decide(approval_id, approved=True)
    second = runtime.execute(
        run_id="run-1",
        step=2,
        task=_task(),
        capability_id="fixture.write",
        arguments={"target": "https://target.test/write"},
    )

    assert second.side_effect_possible is True
    assert second.cleanup_required is True
    assert second.payload["mutation_state"] == "cleanup_pending"
    mutation_id = str(second.payload["mutation_id"])
    third = runtime.execute(
        run_id="run-1",
        step=3,
        task=_task(),
        capability_id="fixture.write",
        arguments={"target": "https://target.test/write"},
    )
    assert baseline.payload["effect_class"] == "read_only"
    assert "mutation_id" not in third.payload
    assert third.payload["cleanup_for"] == mutation_id
    assert third.cleanup_required is False
    readback = runtime.execute(
        run_id="run-1",
        step=4,
        task=_task(),
        capability_id="fixture.read",
        arguments={"target": "https://target.test/write"},
    )
    assert readback.payload["cleanup_verified"] is True
    assert AgentKernel._mutation_state(
        (baseline, first, second, third, readback)
    ) == {"pending": {}}


def test_rejected_approval_prevents_mutation(tmp_path: Path) -> None:
    calls: list[str] = []
    runtime = _runtime(tmp_path, calls)
    runtime.execute(
        run_id="run-1",
        step=0,
        task=_task(),
        capability_id="fixture.read",
        arguments={"target": "https://target.test/write"},
    )
    calls.clear()
    pending = runtime.execute(
        run_id="run-1",
        step=1,
        task=_task(),
        capability_id="fixture.write",
        arguments={"target": "https://target.test/write"},
    )
    runtime.approvals.decide(
        str(pending.payload["approval_id"]), approved=False
    )
    rejected = runtime.execute(
        run_id="run-1",
        step=2,
        task=_task(),
        capability_id="fixture.write",
        arguments={"target": "https://target.test/write"},
    )

    assert rejected.status == "blocked"
    assert calls == []


def test_batch_isolates_one_failure_from_later_items(tmp_path: Path) -> None:
    calls: list[str] = []
    runtime = _runtime(tmp_path, calls)
    observations = runtime.execute_batch(
        run_id="run-1",
        step=0,
        task=_task(),
        requests=(
            ("fixture.read", {"mode": "fail", "target": "https://target.test/a"}),
            ("fixture.read", {"mode": "ok", "target": "https://target.test/b"}),
        ),
    )

    assert len(observations) == 2
    assert observations[0].error_code == ActionErrorCode.TOOL_CRASHED
    assert observations[1].status == "ok"
    assert calls == ["fail", "ok"]


def test_tool_runtime_is_the_kernel_execution_path(tmp_path: Path) -> None:
    calls: list[str] = []
    runtime = _runtime(tmp_path, calls)
    task = _task()
    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.read",
                    arguments={"target": "https://target.test/data"},
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="verified"),
            ]
        ),
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(task),
        verifier=AcceptedVerifier(),
        max_steps=2,
    ).run(task, run_id="run-kernel-runtime")

    assert result.status.value == "succeeded"
    assert len(result.observations[0].artifact_refs) == 1


def test_artifact_persistence_failure_is_nonretryable_tool_crash(
    tmp_path: Path,
    monkeypatch,
) -> None:
    calls: list[str] = []
    runtime = _runtime(tmp_path, calls)

    def fail_write(*_args, **_kwargs):
        raise OSError("disk unavailable")

    monkeypatch.setattr(runtime.artifacts, "write", fail_write)
    task = _task()
    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.read",
                    arguments={"target": "https://target.test/data"},
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="stop"),
            ]
        ),
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(task),
        verifier=AcceptedVerifier(),
        max_steps=2,
    ).run(task, run_id="run-artifact-persistence-failure")

    observation = result.observations[0]
    assert observation.error_code is ActionErrorCode.TOOL_CRASHED
    assert observation.retryable is False
    assert observation.side_effect_possible is False
    assert "artifact persistence failed: OSError" in observation.summary


def test_ephemeral_target_defers_cleanup_to_platform_without_weakening_persistent_targets(
    tmp_path: Path,
) -> None:
    calls: list[str] = []
    environment = ExecutionEnvironmentSpec(
        environment_id="runtime-v3-isolated-container",
        kind=ExecutionEnvironmentKind.CONTAINER,
        network_policy="isolated_container",
        filesystem_policy="container_workspace",
        limits={
            "container": {
                "mode": "docker",
                "engine": "docker",
                "image": "netsec/sandbox:test",
                "network_mode": "netsec-v3-net-test",
            }
        },
    )
    registry = CapabilityRegistry(
        _capabilities(),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: _handler(
                arguments, calls
            )
        },
    )
    registry.register_handler(
        "fixture.write",
        CapabilityProviderKind.PYTHON_RUNTIME,
        lambda arguments, task, provider: _handler(
            arguments, calls, mutate=True, state={"body": _BASELINE_BODY}
        ),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=environment,
        policy=PolicyEngine(
            scope=ScopeEnvelope(
                ("http://172.30.0.5:8080", "https://target.test")
            )
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    ephemeral = TaskSpec(
        task_id="task-ephemeral",
        objective="Solve isolated challenge.",
        task_type="ctf",
        target="http://172.30.0.5:8080",
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
    )

    mutation = runtime.execute(
        run_id="run-ephemeral",
        step=1,
        task=ephemeral,
        capability_id="fixture.write",
        arguments={"target": "http://172.30.0.5:8080", "mode": "ok"},
    )

    assert mutation.status == "ok"
    assert mutation.side_effect_possible is True
    assert mutation.cleanup_required is False
    assert "mutation_state" not in mutation.payload
    assert mutation.payload["target_lifecycle"] == "ephemeral"
    assert mutation.payload["target_lifecycle_owner"] == "platform"
    assert mutation.payload["cleanup_authority"] == "platform_run_boundary"
    assert runtime.pending_mutations() == ()

    persistent = ephemeral.model_copy(
        update={
            "target": "https://target.test",
            "target_lifecycle": TargetLifecycleMode.PERSISTENT,
        }
    )
    baseline_blocked = runtime.execute(
        run_id="run-persistent",
        step=1,
        task=persistent,
        capability_id="fixture.write",
        arguments={"target": "https://target.test", "mode": "ok"},
    )
    assert baseline_blocked.kind == "baseline_required"


def test_ephemeral_target_blocks_non_isolated_environment(tmp_path: Path) -> None:
    calls: list[str] = []
    runtime = _runtime(tmp_path, calls)
    runtime.environment = ExecutionEnvironmentSpec(
        environment_id="local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
    )
    task = _task().model_copy(
        update={"target_lifecycle": TargetLifecycleMode.EPHEMERAL}
    )
    blocked = runtime.execute(
        run_id="run-untrusted",
        step=1,
        task=task,
        capability_id="fixture.read",
        arguments={"target": "https://target.test"},
    )
    assert blocked.kind == "policy_blocked"
    assert "container execution environment" in blocked.summary
    assert calls == []


def test_isolated_container_profile_authorizes_raw_execution_in_workspace(
    tmp_path: Path,
) -> None:
    calls: list[str] = []
    capability = CapabilityDescriptor(
        capability_id="fixture.raw",
        domains=("fixture",),
        description="Run a raw workspace process.",
        scope_type="none",
        requires_scope=False,
        effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        metadata={"raw_execution": True, "requires_cleanup": False},
    )
    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: _handler(
                {"mode": "ok"}, calls
            )
        },
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="runtime-v3-isolated-container",
            kind=ExecutionEnvironmentKind.CONTAINER,
            network_policy="isolated_container",
            filesystem_policy="container_workspace",
            supports_shell=True,
            limits={"container": {"mode": "docker", "image": "netsec/sandbox:test"}},
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=tmp_path),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-isolated-workspace",
        objective="Run raw execution only in the isolated workspace.",
        task_type="general",
        target="",
    )

    result = runtime.execute(
        run_id="run-isolated-raw",
        step=0,
        task=task,
        capability_id="fixture.raw",
        arguments={},
    )

    assert result.status == "ok"
    assert calls == ["ok"]


def test_ephemeral_tcp_target_uses_platform_lifecycle_after_normalization(
    tmp_path: Path,
) -> None:
    calls: list[str] = []
    target = "tcp://172.30.0.5:1337"
    registry = CapabilityRegistry(
        _capabilities(),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: _handler(
                arguments, calls
            )
        },
    )
    registry.register_handler(
        "fixture.write",
        CapabilityProviderKind.PYTHON_RUNTIME,
        lambda arguments, task, provider: _handler(
            arguments,
            calls,
            mutate=True,
            state={"body": _BASELINE_BODY},
        ),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="runtime-v3-isolated-container",
            kind=ExecutionEnvironmentKind.CONTAINER,
            network_policy="isolated_container",
            filesystem_policy="container_workspace",
            limits={
                "container": {
                    "mode": "docker",
                    "image": "netsec/sandbox:test",
                    "network_mode": "netsec-v3-net-test",
                }
            },
        ),
        policy=PolicyEngine(scope=ScopeEnvelope((target,))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-ephemeral-tcp",
        objective="Interact with the disposable TCP target.",
        task_type="ctf",
        target=target,
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
    )

    observation = runtime.execute(
        run_id="run-ephemeral-tcp",
        step=0,
        task=task,
        capability_id="fixture.write",
        arguments={"target": target, "mode": "ok"},
    )

    assert observation.status == "ok"
    assert observation.payload["cleanup_authority"] == "platform_run_boundary"
    assert runtime.pending_mutations() == ()


def test_workspace_mutation_uses_platform_workspace_boundary(
    tmp_path: Path,
) -> None:
    calls: list[str] = []
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    capability = CapabilityDescriptor(
        capability_id="fixture.workspace.write",
        domains=("fixture", "workspace"),
        description="Write one task workspace file.",
        input_schema={"path": {"type": "string", "required": True}},
        scope_type="workspace",
        effect_class=EffectClass.MUTATING,
        supports_cleanup=True,
        metadata={"requires_cleanup": True},
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
    )
    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: _handler(
                arguments, calls
            )
        },
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local-workspace",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-workspace-write",
        objective="Create a task output file.",
        task_type="general",
        target="",
    )

    observation = runtime.execute(
        run_id="run-workspace-write",
        step=0,
        task=task,
        capability_id="fixture.workspace.write",
        arguments={"path": "result.txt"},
    )

    assert observation.status == "ok"
    assert observation.side_effect_possible is True
    assert observation.cleanup_required is False
    assert observation.payload["cleanup_authority"] == "platform_workspace_boundary"
    assert runtime.pending_mutations() == ()
    assert calls == ["ok"]


def test_ephemeral_run_scope_free_side_effect_uses_platform_run_boundary(
    tmp_path: Path,
) -> None:
    calls: list[str] = []
    target = "tcp://172.30.0.5:1337"
    capability = CapabilityDescriptor(
        capability_id="fixture.ephemeral.raw",
        domains=("fixture",),
        description="Run work inside the disposable challenge boundary.",
        scope_type="none",
        requires_scope=False,
        effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
        supports_cleanup=True,
        metadata={"requires_cleanup": True, "raw_execution": True},
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
    )
    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: _handler(
                arguments, calls
            )
        },
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="runtime-v3-isolated-container",
            kind=ExecutionEnvironmentKind.CONTAINER,
            network_policy="isolated_container",
            filesystem_policy="container_workspace",
            supports_shell=True,
            limits={
                "container": {
                    "mode": "docker",
                    "image": "netsec/sandbox:test",
                    "network_mode": "netsec-v3-net-test",
                }
            },
        ),
        policy=PolicyEngine(scope=ScopeEnvelope((target,))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-ephemeral-raw",
        objective="Use raw tools against a disposable challenge target.",
        task_type="ctf",
        target=target,
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
    )

    observation = runtime.execute(
        run_id="run-ephemeral-raw",
        step=0,
        task=task,
        capability_id="fixture.ephemeral.raw",
        arguments={},
    )

    assert observation.status == "ok"
    assert observation.payload["cleanup_authority"] == "platform_run_boundary"
    assert observation.payload["target_lifecycle"] == "ephemeral"
    assert runtime.pending_mutations() == ()
    assert calls == ["ok"]


def test_persistent_network_scope_free_side_effect_keeps_mutation_protocol(
    tmp_path: Path,
) -> None:
    calls: list[str] = []
    target = "https://target.test"
    capability = CapabilityDescriptor(
        capability_id="fixture.persistent.raw",
        domains=("fixture",),
        description="Run work that can mutate a persistent network target.",
        scope_type="none",
        requires_scope=False,
        effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
        supports_cleanup=True,
        metadata={"requires_cleanup": True, "raw_execution": True},
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
    )
    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: _handler(
                arguments, calls
            )
        },
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        policy=PolicyEngine(scope=ScopeEnvelope((target,))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-persistent-raw",
        objective="Protect a persistent network target.",
        task_type="web",
        target=target,
    )

    blocked = runtime.execute(
        run_id="run-persistent-raw",
        step=0,
        task=task,
        capability_id="fixture.persistent.raw",
        arguments={},
    )

    assert blocked.kind == "baseline_required"
    assert blocked.cleanup_required is False
    assert runtime.pending_mutations() == ()
    assert calls == []
