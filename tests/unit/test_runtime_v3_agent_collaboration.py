from __future__ import annotations

import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    PolicyEngine,
    RuntimeV3AgentInstanceResolver,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
    default_runtime_v3_harness_registry,
)
from agent.runtime.capabilities import (  # noqa: E402
    execution_is_concurrency_safe,
)
from agent.runtime.session_scope import (  # noqa: E402
    session_scope_id,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityDescriptor,
    CapabilityProviderKind,
    DelegationBudget,
    DelegationRequest,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TargetContext,
    TargetLifecycleMode,
    TaskSpec,
)


def _environment(*, browser: bool = False) -> ExecutionEnvironmentSpec:
    return ExecutionEnvironmentSpec(
        environment_id="collaboration-fixture",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        network_policy="operator_trusted",
        supports_browser=browser,
    )


def _parent_and_child() -> tuple[TaskSpec, TaskSpec]:
    harness = default_runtime_v3_harness_registry()
    parent = harness.apply_task(
        TaskSpec(
            task_id="task-collaboration-parent",
            objective="Coordinate authorized target analysis.",
            task_type="web",
            target="https://target.test",
            capability_packs=("web-api",),
        ),
        agent_role="web_security_analyst",
        preset_id="assessment",
        target_context=TargetContext.LAB,
    )
    child = RuntimeV3AgentInstanceResolver(harness).resolve_child(
        parent_task=parent,
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Inspect the authenticated API surface.",
        ),
        run_id="run-collaboration",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=4, remaining_parent_steps=8),
    ).task
    return parent, child


def test_child_delegation_inherits_ephemeral_target_lifecycle_authority() -> None:
    harness = default_runtime_v3_harness_registry()
    parent = harness.apply_task(
        TaskSpec(
            task_id="task-ephemeral-parent",
            objective="Coordinate an isolated challenge.",
            task_type="ctf",
            target="tcp://172.30.0.5:1337",
            target_lifecycle=TargetLifecycleMode.EPHEMERAL,
            capability_packs=("pwn-core",),
        ),
        agent_role="ctf_solver",
        preset_id="ctf",
        target_context=TargetContext.LAB,
    )

    child = RuntimeV3AgentInstanceResolver(harness).resolve_child(
        parent_task=parent,
        request=DelegationRequest(
            role="binary_and_pwn_analyst",
            objective="Inspect the challenge binary.",
        ),
        run_id="run-ephemeral-delegation",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=4, remaining_parent_steps=8),
    ).task

    assert child.target_lifecycle is TargetLifecycleMode.EPHEMERAL
    assert child.target == parent.target


def test_parent_and_child_share_http_and_browser_subject_state_within_one_run(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    requests: list[dict[str, str]] = []

    def transport(method, url, headers=None, body=None, timeout=30):
        del method, body, timeout
        requests.append({str(k): str(v) for k, v in dict(headers or {}).items()})
        response_headers = {"Set-Cookie": "session=parent-session; Path=/"}
        return {
            "status": 200,
            "headers": response_headers,
            "body": b"ok",
            "url": url,
            "body_truncated": False,
        }

    browser_keys: list[str] = []

    class Browser:
        def execute(self, operation, arguments):
            del operation
            browser_keys.append(str(arguments.get("_task_id") or ""))
            return {"status": "ok", "summary": "browser ok", "target": arguments.get("url", "")}

    registry = build_domain_pack_registry(
        workspace=workspace,
        http_transport=transport,
        browser_driver=Browser(),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=_environment(browser=True),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("https://target.test",)),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    parent, child = _parent_and_child()
    other = TaskSpec(
        task_id="task-collaboration-other",
        objective="Independent run must not inherit session state.",
        task_type="web",
        target="https://target.test",
        capability_packs=("web-api",),
    )

    assert session_scope_id(parent) == session_scope_id(child)
    assert session_scope_id(other) != session_scope_id(parent)

    first = runtime.execute(
        run_id="run-collaboration",
        step=0,
        task=parent,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/login", "method": "GET"},
    )
    delegated = runtime.execute(
        run_id="run-collaboration",
        step=1,
        task=child,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/api/me", "method": "GET"},
    )
    isolated = runtime.execute(
        run_id="run-collaboration-other",
        step=0,
        task=other,
        capability_id="web.http.request",
        arguments={"url": "https://target.test/api/me", "method": "GET"},
    )
    assert first.status == "ok"
    assert delegated.status == "ok"
    assert isolated.status == "ok"
    assert "session=parent-session" in requests[1].get("Cookie", "")
    assert "Cookie" not in requests[2]

    parent_browser = runtime.execute(
        run_id="run-collaboration",
        step=2,
        task=parent,
        capability_id="web.browser.inspect",
        arguments={"operation": "create", "url": "https://target.test/"},
    )
    child_browser = runtime.execute(
        run_id="run-collaboration",
        step=3,
        task=child,
        capability_id="web.browser.inspect",
        arguments={"operation": "navigate", "url": "https://target.test/api"},
    )
    assert parent_browser.status == "ok"
    assert child_browser.status == "ok"
    assert browser_keys[0] == browser_keys[1]
    assert browser_keys[0] == session_scope_id(parent)


def test_pure_local_readonly_builtin_capability_runs_concurrently(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    task = TaskSpec(
        task_id="parallel-read",
        objective="Expand two authorized CIDR ranges independently.",
        task_type="recon",
        target="10.0.0.0/30",
        capability_packs=("recon",),
        metadata={"session_scope_id": "parallel-run"},
    )
    descriptor = next(
        item
        for item in registry.capabilities_for_task(task)
        if item.capability_id == "recon.network.expand"
    )
    assert execution_is_concurrency_safe(descriptor, EffectClass.READ_ONLY) is True
    barrier = threading.Barrier(2, timeout=3)

    def handler(arguments, task, provider):
        del arguments, task, provider
        barrier.wait()
        return {
            "kind": "network_expand",
            "status": "ok",
            "summary": "expanded concurrently",
            "payload": {},
        }

    registry.register_handler(
        "recon.network.expand",
        CapabilityProviderKind.PYTHON_RUNTIME,
        handler,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=_environment(),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("10.0.0.0/30",)),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    observations = []

    def run(slot: int) -> None:
        observations.append(
            runtime.execute(
                run_id=f"parallel-{slot}",
                step=slot,
                task=task,
                capability_id="recon.network.expand",
                arguments={"target": "10.0.0.0/30", "limit": 4},
            )
        )

    threads = [threading.Thread(target=run, args=(index,)) for index in (1, 2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
    assert len(observations) == 2
    assert {item.status for item in observations} == {"ok"}


def test_explicit_implicit_session_capability_stays_serialized() -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.session_read",
        domains=("fixture",),
        description="Shared-session read fixture.",
        effect_class=EffectClass.READ_ONLY,
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        metadata={"implicit_session": True},
    )
    assert execution_is_concurrency_safe(capability, EffectClass.READ_ONLY) is False
    shared_locked = CapabilityDescriptor(
        capability_id="fixture.read",
        domains=("fixture",),
        description="Pure local read fixture.",
        effect_class=EffectClass.READ_ONLY,
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
    )
    assert execution_is_concurrency_safe(shared_locked, EffectClass.READ_ONLY) is True


def test_http_cookie_jar_capability_is_not_classified_as_pure_local_read() -> None:
    task = TaskSpec(
        task_id="http-concurrency",
        objective="Exercise the persistent HTTP cookie jar.",
        task_type="web",
        target="https://target.test",
        capability_packs=("web-api",),
    )
    registry = build_domain_pack_registry(workspace=ROOT / "runtime" / "tmp")
    for capability_id in ("web.http.request", "api.http.request"):
        descriptor = next(
            item
            for item in registry.capabilities_for_task(task)
            if item.capability_id == capability_id
        )
        assert execution_is_concurrency_safe(descriptor, EffectClass.READ_ONLY) is False
