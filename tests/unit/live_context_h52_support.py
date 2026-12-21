from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    CapabilityRegistry,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    default_runtime_v3_harness_registry,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    ContinuityMode,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    LiveContextPolicy,
    LiveMutationMode,
    LiveRawExecutionMode,
    TargetContext,
    TaskSpec,
    VerificationResult,
)
def _capabilities() -> tuple[CapabilityDescriptor, ...]:
    provider = (CapabilityProviderKind.PYTHON_RUNTIME,)
    return (
        CapabilityDescriptor(
            capability_id="fixture.read",
            domains=("fixture",),
            description="Read the target baseline.",
            input_schema={"url": {"type": "string", "required": True}},
            effect_class=EffectClass.READ_ONLY,
            risk="low",
            provider_chain=provider,
        ),
        CapabilityDescriptor(
            capability_id="fixture.http",
            domains=("fixture", "web"),
            description="Structured HTTP fixture.",
            input_schema={
                "url": {"type": "string", "required": True},
                "method": {"type": "string", "required": False},
                "headers": {"type": "object", "required": False},
                "body": {"type": "string", "required": False},
            },
            effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
            risk="medium",
            supports_cleanup=True,
            provider_chain=provider,
            metadata={
                "effect_policy": {
                    "argument": "method",
                    "default_argument": "GET",
                    "default_effect": "external_side_effect",
                    "rules": [
                        {
                            "values": ["GET", "HEAD", "OPTIONS"],
                            "effect_class": "read_only",
                        }
                    ],
                }
            },
        ),
        CapabilityDescriptor(
            capability_id="fixture.write",
            domains=("fixture",),
            description="Apply a target mutation.",
            input_schema={"url": {"type": "string", "required": True}},
            effect_class=EffectClass.MUTATING,
            risk="high",
            supports_cleanup=True,
            provider_chain=provider,
        ),
        CapabilityDescriptor(
            capability_id="fixture.rollback",
            domains=("fixture",),
            description="Compensate a target mutation.",
            input_schema={"url": {"type": "string", "required": True}},
            effect_class=EffectClass.MUTATING,
            risk="high",
            supports_cleanup=True,
            provider_chain=provider,
        ),
        CapabilityDescriptor(
            capability_id="fixture.auth",
            domains=("fixture",),
            description="Perform an authenticated target action.",
            input_schema={
                "url": {"type": "string", "required": True},
                "username": {"type": "string", "required": True},
                "password": {"type": "string", "required": True},
            },
            effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
            risk="high",
            supports_cleanup=False,
            provider_chain=provider,
            metadata={
                "requires_authentication": True,
                "requires_cleanup": False,
            },
        ),
        CapabilityDescriptor(
            capability_id="fixture.raw",
            domains=("fixture", "exec"),
            description="Raw execution fixture.",
            input_schema={},
            scope_type="none",
            requires_scope=False,
            effect_class=EffectClass.READ_ONLY,
            risk="high",
            supports_cleanup=False,
            provider_chain=provider,
            metadata={"raw_execution": True},
        ),
        CapabilityDescriptor(
            capability_id="fixture.resource",
            domains=("fixture", "cloud"),
            description="Resource-scoped fixture.",
            input_schema={"resource": {"type": "string", "required": True}},
            scope_type="resource",
            effect_class=EffectClass.READ_ONLY,
            risk="low",
            supports_cleanup=False,
            provider_chain=provider,
        ),
    )


class CountingHandlers:
    def __init__(self) -> None:
        self.calls: dict[str, int] = {}
        self.state = "baseline"

    def handler(self, capability_id: str):
        def run(arguments, task, provider):
            del arguments, task, provider
            self.calls[capability_id] = self.calls.get(capability_id, 0) + 1
            if capability_id == "fixture.write":
                self.state = "changed"
            elif capability_id == "fixture.rollback":
                self.state = "baseline"
            return {
                "kind": "fixture_ok",
                "status": "ok",
                "summary": f"{capability_id} completed",
                "payload": {"state": self.state},
            }

        return run


def _runtime(
    tmp_path: Path,
    *,
    auto_approve: bool = False,
    target: str = "https://app.example.test",
    resource_scopes: tuple[str, ...] = (),
    handlers: CountingHandlers | None = None,
) -> tuple[ToolRuntime, CountingHandlers]:
    registry = CapabilityRegistry(_capabilities(), {})
    handlers = handlers or CountingHandlers()
    for capability in _capabilities():
        registry.register_handler(
            capability.capability_id,
            CapabilityProviderKind.PYTHON_RUNTIME,
            handlers.handler(capability.capability_id),
        )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="live-fixture",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope((target,)),
            resource_scopes=resource_scopes,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=auto_approve),
    )
    return runtime, handlers


def _live_task(
    policy: LiveContextPolicy | None,
    *,
    target: str = "https://app.example.test",
    continuity: ContinuityMode = ContinuityMode.SINGLE_RUN,
) -> TaskSpec:
    registry = default_runtime_v3_harness_registry()
    task = TaskSpec(
        task_id="task-live-h52",
        objective="Assess only the authorized live target.",
        task_type="web",
        target=target,
        metadata={"scope_targets": [target], "project_id": "proj-live"},
    )
    task = registry.apply_task(
        task,
        agent_role="web_security_analyst",
        preset_id="assessment",
        target_context=TargetContext.LIVE,
        continuity_mode=continuity,
    )
    return task.model_copy(update={"live_context_policy": policy})


def _policy(
    *,
    policy_id: str = "roe-live",
    mutation: LiveMutationMode = LiveMutationMode.APPROVAL_REQUIRED,
    raw: LiveRawExecutionMode = LiveRawExecutionMode.APPROVAL_REQUIRED,
    methods: tuple[str, ...] = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"),
    max_score: int = 4,
    allow_auth: bool = True,
    scope: tuple[str, ...] = ("https://app.example.test",),
    denied: tuple[str, ...] = (),
    start: datetime | None = None,
    end: datetime | None = None,
    notes: str = "authorized live window for https://app.example.test",
) -> LiveContextPolicy:
    return LiveContextPolicy(
        policy_id=policy_id,
        project_id="proj-live",
        scope_targets=scope,
        denied_patterns=denied,
        allowed_http_methods=methods,
        mutation_mode=mutation,
        raw_execution_mode=raw,
        destructive_max_score=max_score,
        allow_authenticated=allow_auth,
        time_window_start=start,
        time_window_end=end,
        notes=notes,
    )


class QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)
        self.contexts = []

    def decide(self, context, capabilities) -> AgentAction:
        del capabilities
        self.contexts.append(context)
        return self.actions.pop(0)


class AcceptedVerifier:
    def verify(self, task, action, observations):
        del task, action, observations
        return VerificationResult(status="accepted")


def _kernel(
    runtime: ToolRuntime,
    model: QueueModel,
    store: RuntimeV3SQLiteStore,
    *,
    task: TaskSpec,
) -> AgentKernel:
    return AgentKernel(
        model=model,
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(task),
        verifier=AcceptedVerifier(),
        event_store=store,
        max_steps=12,
    )


