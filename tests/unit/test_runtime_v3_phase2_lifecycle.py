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
    EvidenceLedger,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
    EvaluatorFeedback,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    Observation,
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


class QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(self, context: ModelVisibleContext, capabilities: tuple[Any, ...]):
        del context, capabilities
        return self.actions.pop(0)


class AcceptedVerifier:
    def verify(self, task, action, observations):
        del task, action, observations
        return VerificationResult(status="accepted")


class CountingEvaluator:
    def __init__(self) -> None:
        self.calls = 0

    def submit(self, task, action, observations) -> EvaluatorFeedback:
        del task, action, observations
        self.calls += 1
        return EvaluatorFeedback(status="accepted", message="accepted")


def _runtime(tmp_path: Path, marker: list[str]) -> tuple[ToolRuntime, TaskSpec]:
    def transport(method: str, url: str, **kwargs: Mapping[str, Any]):
        body = str(kwargs.get("body") or "")
        if method == "POST" and "restore=1" in body:
            marker[0] = "present"
        elif method == "POST" and "value=1" in body:
            marker[0] = "changed"
        return {
            "status": 200,
            "headers": {},
            "body": marker[0].encode("ascii"),
            "url": url,
        }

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
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test/item",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-lifecycle-e2e",
        objective="Mutate and restore the authorized target.",
        task_type="web",
        target="https://target.test/item",
        capability_packs=("web-api",),
    )
    return runtime, task


def test_kernel_closes_side_effect_through_automatic_baseline_and_readback(
    tmp_path: Path,
) -> None:
    marker = ["present"]
    runtime, task = _runtime(tmp_path, marker)
    actions = [
        AgentAction(
            kind=ActionKind.TOOL,
            tool_id="web.http.request",
            arguments={"url": task.target, "method": "GET"},
        ),
        AgentAction(
            kind=ActionKind.TOOL,
            tool_id="web.http.request",
            arguments={"url": task.target, "method": "POST", "body": "value=1"},
        ),
        AgentAction(
            kind=ActionKind.TOOL,
            tool_id="web.http.request",
            arguments={"url": task.target, "method": "POST", "body": "restore=1"},
        ),
        AgentAction(
            kind=ActionKind.TOOL,
            tool_id="web.http.request",
            arguments={"url": task.target, "method": "GET"},
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="restored and read back"),
    ]
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    result = AgentKernel(
        model=QueueModel(actions),
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(task),
        verifier=AcceptedVerifier(),
        evidence_ledger=EvidenceLedger(),
        event_store=store,
        max_steps=5,
    ).run(task, run_id="run-lifecycle-e2e")

    assert result.status == RunStatus.SUCCEEDED
    assert marker == ["present"]
    assert all("cleanup_for" not in action.arguments for action in actions)
    event_types = [event.event_type for event in store.events("run-lifecycle-e2e")]
    assert RunEventType.MUTATION_STARTED in event_types
    assert RunEventType.MUTATION_CLEANED in event_types


def test_kernel_cannot_succeed_with_unresolved_side_effect(tmp_path: Path) -> None:
    marker = ["present"]
    runtime, task = _runtime(tmp_path, marker)
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="web.http.request",
                    arguments={"url": task.target, "method": "GET"},
                ),
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="web.http.request",
                    arguments={
                        "url": task.target,
                        "method": "POST",
                        "body": "value=1",
                    },
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
            ]
        ),
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(task),
        verifier=AcceptedVerifier(),
        evidence_ledger=EvidenceLedger(),
        event_store=store,
        max_steps=3,
    ).run(task, run_id="run-lifecycle-pending")

    assert result.status != RunStatus.SUCCEEDED
    assert marker == ["changed"]
    assert any(item.kind == "cleanup_required" for item in result.observations)


def test_ctf_submission_is_blocked_while_mutation_cleanup_is_pending(
    tmp_path: Path,
) -> None:
    marker = ["present"]
    runtime, _web_task = _runtime(tmp_path, marker)
    task = TaskSpec(
        task_id="task-ctf-cleanup",
        objective="Recover the flag only after restoring target state.",
        task_type="ctf",
        target="https://target.test/item",
        capability_packs=("web-api",),
    )
    evaluator = CountingEvaluator()
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")

    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="web.http.request",
                    arguments={"url": task.target, "method": "GET"},
                ),
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="web.http.request",
                    arguments={
                        "url": task.target,
                        "method": "POST",
                        "body": "value=1",
                    },
                ),
                AgentAction(
                    kind=ActionKind.SUBMIT_SOLUTION,
                    solution="flag{pending-cleanup}",
                ),
            ]
        ),
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(task),
        evaluator=evaluator,
        evidence_ledger=EvidenceLedger(),
        event_store=store,
        max_steps=3,
    ).run(task, run_id="run-ctf-cleanup")

    assert evaluator.calls == 0
    assert result.status != RunStatus.SUCCEEDED
    assert marker == ["changed"]
    assert any(item.kind == "cleanup_required" for item in result.observations)


def test_terminal_invariant_never_reports_success_with_unresolved_mutation(
    tmp_path: Path,
) -> None:
    marker = ["present"]
    runtime, web_task = _runtime(tmp_path, marker)
    task = TaskSpec(
        task_id="task-ctf-terminal",
        objective="Recover the flag.",
        task_type="ctf",
        target=web_task.target,
        capability_packs=("web-api",),
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run("run-terminal-mutation", task)
    kernel = AgentKernel(
        model=QueueModel([]),
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(task),
        event_store=store,
        max_steps=2,
    )
    pending = Observation(
        observation_id="obs-pending-mutation",
        run_id="run-terminal-mutation",
        step=0,
        kind="http_response",
        status="ok",
        side_effect_possible=True,
        cleanup_required=True,
        target=task.target,
        payload={"mutation_id": "mutation-terminal"},
    )

    result = kernel._terminal(  # noqa: SLF001 - terminal invariant regression
        task=task,
        run_id="run-terminal-mutation",
        status=RunStatus.SUCCEEDED,
        reason=TerminationReason.EVALUATOR_ACCEPTED,
        step=1,
        observations=(pending,),
    )

    assert result.status == RunStatus.PARTIAL
    assert result.reason == TerminationReason.CLEANUP_UNVERIFIED


def test_scope_free_workspace_mutation_uses_platform_workspace_boundary(
    tmp_path: Path,
) -> None:
    calls: list[str] = []
    state = ["baseline"]
    capabilities = (
        CapabilityDescriptor(
            capability_id="fixture.read",
            description="Read local fixture state.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="none",
            requires_scope=False,
            effect_class=EffectClass.READ_ONLY,
        ),
        CapabilityDescriptor(
            capability_id="fixture.write",
            description="Modify local fixture state.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="none",
            requires_scope=False,
            effect_class=EffectClass.MUTATING,
            supports_cleanup=True,
        ),
    )

    def handler(arguments, task, provider):
        del task, provider
        mode = str(arguments.get("mode") or "read")
        calls.append(mode)
        if mode == "change":
            state[0] = "changed"
        elif mode == "restore":
            state[0] = "baseline"
        return {
            "kind": "fixture",
            "status": "ok",
            "summary": "observed",
            "payload": {"state": state[0]},
        }

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = CapabilityRegistry(capabilities, {})
    registry.register_handler(
        "fixture.read",
        CapabilityProviderKind.PYTHON_RUNTIME,
        handler,
    )
    registry.register_handler(
        "fixture.write",
        CapabilityProviderKind.PYTHON_RUNTIME,
        handler,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="scope-free",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(()),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-scope-free",
        objective="Exercise a scope-free mutation lifecycle.",
        task_type="general",
        target="",
    )

    baseline = runtime.execute(
        run_id="run-scope-free",
        step=0,
        task=task,
        capability_id="fixture.read",
        arguments={"mode": "baseline"},
    )
    changed = runtime.execute(
        run_id="run-scope-free",
        step=1,
        task=task,
        capability_id="fixture.write",
        arguments={"mode": "change"},
    )
    restored = runtime.execute(
        run_id="run-scope-free",
        step=2,
        task=task,
        capability_id="fixture.write",
        arguments={"mode": "restore"},
    )
    readback = runtime.execute(
        run_id="run-scope-free",
        step=3,
        task=task,
        capability_id="fixture.read",
        arguments={"mode": "readback"},
    )

    assert baseline.target == changed.target == restored.target == readback.target
    assert baseline.target.startswith("workspace://")
    assert changed.cleanup_required is False
    assert changed.side_effect_possible is True
    assert changed.payload["cleanup_authority"] == "platform_execution_boundary"
    assert "mutation_id" not in changed.payload
    assert runtime.pending_mutations() == ()
    assert restored.status == "ok"
    assert readback.status == "ok"
    assert calls == ["baseline", "change", "restore", "readback"]
