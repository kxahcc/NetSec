from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3ContextBuilder,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
    native_action_tools,
)
from agent.runtime.capabilities import (  # noqa: E402
    capabilities_after_preflight,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentProfileSpec,
    CapabilityAccessPolicy,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    RESIDENT_BASE_CAPABILITY_IDS,
    TaskSpec,
)


def _task(
    *,
    profile: AgentProfileSpec | None = None,
    capability_ids: tuple[str, ...] = (),
    capability_packs: tuple[str, ...] = (),
    target: str = "https://target.test",
) -> TaskSpec:
    return TaskSpec(
        task_id="task-base-tools",
        objective="Use the resident base tool surface.",
        task_type="general",
        target=target,
        capability_ids=capability_ids,
        capability_packs=capability_packs,
        agent_profile=profile,
    )


def _environment(
    *,
    shell: bool = True,
    workspace: bool = True,
    browser: bool = False,
) -> ExecutionEnvironmentSpec:
    return ExecutionEnvironmentSpec(
        environment_id="base-environment",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        network_policy="operator_trusted",
        supports_shell=shell,
        supports_browser=browser,
        supports_persistent_workspace=workspace,
    )


def _profile(policy: CapabilityAccessPolicy) -> AgentProfileSpec:
    return AgentProfileSpec(
        profile_id="base-profile",
        role="main_agent",
        tool_policy=policy,
    )


def test_resident_base_tools_are_registered_without_pack_activation(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    task = _task()

    capability_ids = {
        item.capability_id for item in registry.capabilities_for_task(task)
    }

    assert registry.active_pack_ids == ()
    assert RESIDENT_BASE_CAPABILITY_IDS <= capability_ids
    assert "python.execute" in capability_ids
    assert {
        "web.browser.inspect",
        "web.browser.evaluate",
        "web.browser.interact",
        "web.session.login",
    } <= capability_ids
    assert "crypto.transform" not in capability_ids


def test_resident_base_schema_stays_stable_when_a_specialized_pack_activates(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    environment = _environment()
    task = _task()

    before_capabilities = capabilities_after_preflight(
        registry.capabilities_for_task(task),
        registry.preflight(task, environment),
    )
    before_base = {
        item.capability_id: item.model_dump(mode="json")
        for item in before_capabilities
        if item.capability_id in RESIDENT_BASE_CAPABILITY_IDS
    }
    before_tools = native_action_tools(
        (ActionKind.TOOL,),
        before_capabilities,
    ).tools

    registry.activate_pack("crypto")
    after_capabilities = capabilities_after_preflight(
        registry.capabilities_for_task(task),
        registry.preflight(task, environment),
    )
    after_base = {
        item.capability_id: item.model_dump(mode="json")
        for item in after_capabilities
        if item.capability_id in RESIDENT_BASE_CAPABILITY_IDS
    }
    after_tools = native_action_tools(
        (ActionKind.TOOL,),
        after_capabilities,
    ).tools

    assert after_base == before_base
    assert after_tools[: len(before_tools)] == before_tools
    assert "crypto.transform" in {
        item.capability_id for item in after_capabilities
    }
    assert "crypto.transform" not in before_base


def test_environment_unsupported_is_model_visible_and_blocks_execution(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    environment = _environment(shell=False, workspace=False)
    policy = PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace)
    runtime = ToolRuntime(
        registry=registry,
        environment=environment,
        policy=policy,
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = _task(target="")
    all_capabilities = ToolRuntimeAdapter(runtime).capabilities_for_task(task)
    preflight = runtime.preflight(task)
    context = RuntimeV3ContextBuilder().build(
        run_id="run-base-environment",
        step=0,
        task=task,
        observations=(),
        capabilities=all_capabilities,
        capability_preflight=preflight,
    )

    shell_health = next(
        item for item in context.workboard.capability_health
        if item.capability_id == "shell.exec"
    )
    assert shell_health.status == "unavailable"
    assert shell_health.reason == "environment unsupported: supports_shell"
    assert "shell.exec" not in context.active_capabilities
    assert any(
        "shell.exec: unavailable (environment unsupported: supports_shell)" in text
        for text in context.workboard.capability_guidance
    )

    blocked = runtime.execute(
        run_id="run-base-environment",
        step=0,
        task=task,
        capability_id="shell.exec",
        arguments={"command": "echo must-not-run"},
    )
    assert blocked.status == "blocked"
    assert blocked.error_code == ActionErrorCode.CAPABILITY_UNAVAILABLE
    assert blocked.summary == "environment unsupported: supports_shell"
    resolution = registry.resolve("shell.exec", environment)
    assert resolution.available is False
    assert resolution.unavailable_reason == (
        "environment unsupported: supports_shell"
    )


def test_policy_cannot_hide_resident_tools_but_can_deny_execution(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    source = workspace / "source.txt"
    source.write_text("resident read works", encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)
    environment = _environment(workspace=True)
    runtime = ToolRuntime(
        registry=registry,
        environment=environment,
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )

    narrow_profile = _profile(
        CapabilityAccessPolicy(
            allow_all=False,
            allowed_domains=("web",),
        )
    )
    narrow_task = _task(profile=narrow_profile, target="")
    visible_ids = {
        item.capability_id
        for item in ToolRuntimeAdapter(runtime).capabilities_for_task(narrow_task)
    }
    assert "whitebox.file.read" in visible_ids
    allowed = runtime.execute(
        run_id="run-base-policy-allowed",
        step=0,
        task=narrow_task,
        capability_id="whitebox.file.read",
        arguments={"path": str(source)},
    )
    assert allowed.status == "ok"

    denied_profile = _profile(
        CapabilityAccessPolicy(
            allow_all=False,
            allowed_domains=("web",),
            denied_capability_ids=("whitebox.file.read",),
        )
    )
    denied_task = _task(profile=denied_profile, target="")
    assert "whitebox.file.read" in {
        item.capability_id
        for item in ToolRuntimeAdapter(runtime).capabilities_for_task(denied_task)
    }
    denied = runtime.execute(
        run_id="run-base-policy-denied",
        step=0,
        task=denied_task,
        capability_id="whitebox.file.read",
        arguments={"path": str(source)},
    )
    assert denied.status == "blocked"
    assert denied.error_code == ActionErrorCode.POLICY_BLOCKED
    assert denied.summary == "tool policy denied capability: whitebox.file.read"
    denied_artifact = runtime.execute(
        run_id="run-base-policy-denied",
        step=1,
        task=_task(
            profile=_profile(
                CapabilityAccessPolicy(
                    authorization_mode="open",
                    denied_capability_ids=("artifact.read",),
                )
            )
        ),
        capability_id="artifact.read",
        arguments={"ref": "artifact-not-read"},
    )
    assert denied_artifact.error_code == ActionErrorCode.POLICY_BLOCKED
    assert denied_artifact.summary == (
        "tool policy denied capability: artifact.read"
    )

    specialist_task = _task(
        profile=narrow_profile,
        capability_packs=("crypto",),
    )
    specialist = next(
        item
        for item in registry.capabilities_for_task(specialist_task)
        if item.capability_id == "crypto.transform"
    )
    assert narrow_profile.tool_policy.allows(specialist) is False
    assert CapabilityAccessPolicy(
        allow_all=False,
        allowed_domains=("web",),
        authorization_mode="open",
    ).allows(specialist) is True


def _http_runtime(
    tmp_path: Path,
    calls: list[tuple[str, str]],
) -> tuple[ToolRuntime, InMemoryApprovalGate]:
    def transport(method: str, url: str, **kwargs):
        del kwargs
        calls.append((method, url))
        return {"status": 200, "headers": {}, "body": b"ok", "url": url}

    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    registry = build_domain_pack_registry(
        workspace=workspace,
        http_transport=transport,
    )
    approvals = InMemoryApprovalGate()
    runtime = ToolRuntime(
        registry=registry,
        environment=_environment(workspace=True),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("https://target.test/resource",)),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=approvals,
    )
    return runtime, approvals


def test_open_authorization_auto_approves_resident_base_tool_only(
    tmp_path: Path,
) -> None:
    calls: list[tuple[str, str]] = []
    runtime, _ = _http_runtime(tmp_path, calls)
    open_profile = _profile(
        CapabilityAccessPolicy(
            allow_all=False,
            allowed_domains=("crypto",),
            authorization_mode="open",
        )
    )
    task = _task(profile=open_profile)
    url = "https://target.test/resource"
    baseline = runtime.execute(
        run_id="run-open-base",
        step=0,
        task=task,
        capability_id="web.http.request",
        arguments={"url": url, "method": "GET"},
    )
    assert baseline.status == "ok"

    mutation = runtime.execute(
        run_id="run-open-base",
        step=1,
        task=task,
        capability_id="web.http.request",
        arguments={"url": url, "method": "POST", "body": "a=1"},
    )

    assert mutation.status == "ok"
    assert mutation.payload["approval_status"] == "approved"
    assert mutation.payload["approval_source"] == "platform_policy"
    assert calls == [
        ("GET", url),
        ("POST", url),
    ]


def test_standard_authorization_still_requires_operator_approval(
    tmp_path: Path,
) -> None:
    calls: list[tuple[str, str]] = []
    runtime, _ = _http_runtime(tmp_path, calls)
    task = _task(
        profile=_profile(
            CapabilityAccessPolicy(
                allow_all=False,
                allowed_domains=("crypto",),
            )
        )
    )
    url = "https://target.test/resource"
    baseline = runtime.execute(
        run_id="run-standard-base",
        step=0,
        task=task,
        capability_id="web.http.request",
        arguments={"url": url, "method": "GET"},
    )
    assert baseline.status == "ok"

    pending = runtime.execute(
        run_id="run-standard-base",
        step=1,
        task=task,
        capability_id="web.http.request",
        arguments={"url": url, "method": "POST", "body": "a=1"},
    )

    assert pending.kind == "approval"
    assert pending.status == "pending"
    assert pending.payload["approval_source"] == "operator"
    assert calls == [("GET", url)]


def test_open_authorization_keeps_scope_deny_and_cleanup_boundaries(
    tmp_path: Path,
) -> None:
    calls: list[tuple[str, str]] = []
    runtime, _ = _http_runtime(tmp_path, calls)
    open_profile = _profile(
        CapabilityAccessPolicy(
            allow_all=False,
            allowed_domains=("crypto",),
            authorization_mode="open",
        )
    )
    task = _task(profile=open_profile)

    baseline_required = runtime.execute(
        run_id="run-open-boundary",
        step=0,
        task=task,
        capability_id="web.http.request",
        arguments={
            "url": "https://target.test/resource",
            "method": "POST",
            "body": "a=1",
        },
    )
    assert baseline_required.kind == "baseline_required"
    assert baseline_required.error_code == ActionErrorCode.POLICY_BLOCKED
    assert calls == []

    outside_scope = runtime.execute(
        run_id="run-open-boundary",
        step=1,
        task=task,
        capability_id="web.http.request",
        arguments={"url": "https://outside.test/resource"},
    )
    assert outside_scope.error_code == ActionErrorCode.SCOPE_DENIED

    denied_profile = _profile(
        CapabilityAccessPolicy(
            allow_all=False,
            authorization_mode="open",
            denied_capability_ids=("web.http.request",),
        )
    )
    denied = runtime.execute(
        run_id="run-open-boundary",
        step=2,
        task=_task(profile=denied_profile),
        capability_id="web.http.request",
        arguments={"url": "https://target.test/resource"},
    )
    assert denied.error_code == ActionErrorCode.POLICY_BLOCKED
    assert denied.summary == "tool policy denied capability: web.http.request"


def test_python_base_tool_runs_through_the_configured_execution_environment(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    observation = registry.execute(
        run_id="run-python-base",
        step=0,
        task=_task(target=""),
        environment=_environment(),
        capability_id="python.execute",
        arguments={"script": "print('python-base-ok')"},
    )

    assert observation.status == "ok"
    assert observation.kind == "python_result"
    assert "python-base-ok" in observation.payload["stdout"]


def test_raw_python_byte_output_is_summarized_for_evidence_not_dumped(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    script = (
        "print(repr(b'A' * 1200 + b'\\nfrom Crypto.Cipher import AES\\nprint(flag)'))"
    )
    observation = registry.execute(
        run_id="run-python-readable",
        step=0,
        task=_task(target=""),
        environment=_environment(),
        capability_id="python.execute",
        arguments={"script": script},
    )
    assert observation.status == "ok"
    assert len(observation.summary) <= 500
    assert "b'" not in observation.summary
    assert "A" * 300 not in observation.summary
    assert "from Crypto.Cipher import AES" in observation.summary
