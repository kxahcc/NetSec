from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/web_intel",
):
    sys.path.insert(0, str(ROOT / relative))

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    CapabilityRegistry,
    InMemoryApprovalGate,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    LiveContextPolicy,
    LiveMutationMode,
    LivePolicyStatus,
    LiveRawExecutionMode,
    TaskSpec,
)


def test_g52a_live_policy_negative_matrix_never_calls_handler(
    tmp_path: Path,
) -> None:
    calls: list[dict[str, Any]] = []

    def http_handler(arguments, task, provider):
        del task, provider
        calls.append(dict(arguments))
        return {
            "kind": "fixture_http",
            "status": "ok",
            "summary": "handler invoked",
            "payload": {"status": "ok"},
        }

    def raw_handler(arguments, task, provider):
        del arguments, task, provider
        calls.append({"raw": True})
        return {"kind": "fixture_raw", "status": "ok", "summary": "raw invoked"}

    http_descriptor = CapabilityDescriptor(
        capability_id="fixture.http",
        domains=("fixture",),
        description="Live-policy HTTP fixture.",
        input_schema={
            "url": {"type": "string", "required": True},
            "method": {"type": "string", "required": False},
            "headers": {"type": "object", "required": False},
        },
        scope_type="network",
        requires_scope=True,
        effect_class=EffectClass.READ_ONLY,
        risk="low",
        metadata={
            "effect_policy": {
                "argument": "method",
                "default_argument": "GET",
                "default_effect": "external_side_effect",
                "rules": [{"values": ["GET"], "effect_class": "read_only"}],
            }
        },
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
    )
    raw_descriptor = CapabilityDescriptor(
        capability_id="fixture.raw",
        domains=("fixture",),
        description="Raw execution fixture.",
        input_schema={"command": {"type": "string", "required": True}},
        scope_type="none",
        requires_scope=False,
        effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
        risk="high",
        metadata={"raw_execution": True},
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
    )
    registry = CapabilityRegistry((http_descriptor, raw_descriptor), {})
    registry.register_handler(
        "fixture.http",
        CapabilityProviderKind.PYTHON_RUNTIME,
        http_handler,
    )
    registry.register_handler(
        "fixture.raw",
        CapabilityProviderKind.PYTHON_RUNTIME,
        raw_handler,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="g52a-live",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    policy = LiveContextPolicy(
        policy_id="g52a-live-policy",
        project_id="project-g52a",
        status=LivePolicyStatus.ACTIVE,
        scope_targets=("https://target.test",),
        denied_patterns=(r"/admin",),
        allowed_http_methods=("GET",),
        mutation_mode=LiveMutationMode.READ_ONLY,
        raw_execution_mode=LiveRawExecutionMode.BLOCKED,
        destructive_max_score=4,
        allow_authenticated=False,
    )
    task = TaskSpec(
        task_id="task-g52a-live",
        objective="Verify live policy fail-closed boundaries.",
        task_type="web",
        target="https://target.test",
        live_context_policy=policy,
        metadata={"target_context": "live"},
    )

    denied_pattern = runtime.execute(
        run_id="run-g52a-live",
        step=0,
        task=task,
        capability_id="fixture.http",
        arguments={"url": "https://target.test/admin", "method": "GET"},
    )
    denied_auth = runtime.execute(
        run_id="run-g52a-live",
        step=1,
        task=task,
        capability_id="fixture.http",
        arguments={
            "url": "https://target.test/public",
            "method": "GET",
            "headers": {"Authorization": "Bearer live-secret"},
        },
    )
    denied_method = runtime.execute(
        run_id="run-g52a-live",
        step=2,
        task=task,
        capability_id="fixture.http",
        arguments={"url": "https://target.test/public", "method": "POST"},
    )
    denied_raw = runtime.execute(
        run_id="run-g52a-live",
        step=3,
        task=task,
        capability_id="fixture.raw",
        arguments={"command": "id"},
    )

    assert denied_pattern.status == "blocked"
    assert "denied live policy pattern" in denied_pattern.summary
    assert denied_auth.status == "blocked"
    assert "authenticated testing" in denied_auth.summary
    assert denied_method.status == "blocked"
    assert "HTTP method POST" in denied_method.summary
    assert denied_raw.status == "blocked"
    assert "raw execution" in denied_raw.summary
    assert calls == []

    allowed = runtime.execute(
        run_id="run-g52a-live",
        step=4,
        task=task,
        capability_id="fixture.http",
        arguments={
            "url": "https://target.test/public?token=live-target-secret&q=1",
            "method": "GET",
        },
    )
    assert allowed.status == "ok"
    assert len(calls) == 1
    assert "live-target-secret" not in allowed.target
    assert "token=[REDACTED]" in allowed.target


def test_g52a_scope_target_with_other_ip_version_is_denied_without_handler(
    tmp_path: Path,
) -> None:
    calls: list[dict[str, Any]] = []

    def handler(arguments, task, provider):
        del task, provider
        calls.append(dict(arguments))
        return {"kind": "fixture", "status": "ok", "summary": "handler invoked"}

    descriptor = CapabilityDescriptor(
        capability_id="fixture.network",
        domains=("fixture",),
        description="Network scope fixture.",
        input_schema={"target": {"type": "string", "required": True}},
        scope_type="network",
        requires_scope=True,
        effect_class=EffectClass.READ_ONLY,
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
    )
    registry = CapabilityRegistry((descriptor,), {})
    registry.register_handler(
        descriptor.capability_id,
        CapabilityProviderKind.PYTHON_RUNTIME,
        handler,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="g52a-cross-version-scope",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("192.0.2.0/24",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-g52a-cross-version-scope",
        objective="Reject the other address family without crashing.",
        task_type="recon",
        target="192.0.2.10",
    )

    observation = runtime.execute(
        run_id="run-g52a-cross-version-scope",
        step=0,
        task=task,
        capability_id=descriptor.capability_id,
        arguments={"target": "2001:db8::1"},
    )

    assert observation.status == "blocked"
    assert observation.error_code is ActionErrorCode.SCOPE_DENIED
    assert calls == []
