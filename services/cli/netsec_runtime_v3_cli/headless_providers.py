"""Provider and tool-runtime composition for portable Runtime V3 headless Runs."""

from __future__ import annotations

import importlib
import re
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol


PROJECT_ROOT = Path(__file__).resolve().parents[3]
for _runtime_path in (
    PROJECT_ROOT / "packages" / "contracts",
    PROJECT_ROOT / "services" / "control_plane",
    PROJECT_ROOT / "services" / "execution",
):
    if str(_runtime_path) not in sys.path:
        sys.path.insert(0, str(_runtime_path))


from agent.runtime import (  # noqa: E402
    ArtifactStore,
    EvidenceLedger,
    InMemoryApprovalGate,
    InProcessDelegationPort,
    ModelProviderAdapter,
    RuntimeV3HarnessRegistry,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
    default_runtime_v3_domain_agents,
    default_runtime_v3_harness_registry,
)
from agent.kernel.errors import (  # noqa: E402
    DeadlineExceededError,
    ProviderUnavailableError,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    AgentAction,
    CapabilityDescriptor,
    EvaluatorFeedback,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    Observation,
    TargetLifecycleMode,
    TaskSpec,
    VerificationResult,
)
from netsec_execution_service import (  # noqa: E402
    create_browser_driver,
    create_process_runner,
    ephemeral_execution_boundary_reason,
    process_provider_kind,
    remote_python_runtime_binary,
    workspace_runtime_is_local,
)
from .portable_pricing import portable_cost_estimator  # noqa: E402
from . import headless_boundaries  # noqa: E402
from .headless_pack_policy import headless_allowed_pack_ids  # noqa: E402


@dataclass(frozen=True)
class ProviderBundle:
    model: Any
    tools: Any
    capabilities: tuple[CapabilityDescriptor, ...] = ()
    verifier: Any | None = None
    evaluator: Any | None = None
    judge: Any | None = None
    evidence_ledger: EvidenceLedger | None = None
    delegation_port: Any | None = None
    memory: Any | None = None


class ProviderFactory(Protocol):
    def __call__(
        self,
        config: Mapping[str, Any],
        *,
        task: TaskSpec,
        secrets: Mapping[str, str],
        mcp_tools: tuple[dict[str, Any], ...],
    ) -> ProviderBundle: ...


class NullTools:
    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        raise AssertionError("tool execution is not configured")


class ScriptedModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        del context, capabilities
        if not self.actions:
            raise ProviderUnavailableError("scripted action queue exhausted", retryable=False, failure_kind="scripted_exhausted")
        return self.actions.pop(0)


class DeadlineModel:
    def __init__(self, model: Any, *, deadline: float) -> None:
        self.model = model
        self.deadline = deadline
        self.last_usage: dict[str, int] = {}

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        if time.monotonic() >= self.deadline:
            raise DeadlineExceededError("headless wall-time limit exceeded")
        action = self.model.decide(context, capabilities)
        if time.monotonic() >= self.deadline:
            raise DeadlineExceededError("headless wall-time limit exceeded")
        self.last_usage = dict(getattr(self.model, "last_usage", {}) or {})
        return action


class ConstantVerifier:
    def __init__(self, status: str) -> None:
        self.status = status

    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status=self.status)


class NullEvaluator:
    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback:
        del task, action, observations
        return EvaluatorFeedback(status="unreachable", message="no evaluator configured")


class ConstantEvaluator:
    def __init__(self, status: str) -> None:
        self.status = status

    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback:
        del task, action, observations
        return EvaluatorFeedback(status=self.status, message=f"evaluator {self.status}")


def spec_safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value)[:120].strip("-") or "run"


def _scripted_bundle(
    config: Mapping[str, Any],
    *,
    task: TaskSpec,
    secrets: Mapping[str, str],
    mcp_tools: tuple[dict[str, Any], ...],
) -> ProviderBundle:
    del task, secrets, mcp_tools
    actions = [AgentAction.model_validate(item) for item in config.get("actions", [])]
    status = str(config.get("verification_status") or "accepted")
    return ProviderBundle(
        model=ScriptedModel(actions),
        tools=NullTools(),
        verifier=ConstantVerifier(status),
        evaluator=(
            ConstantEvaluator(str(config["evaluator_status"]))
            if config.get("evaluator_status")
            else None
        ),
        evidence_ledger=EvidenceLedger(),
    )


def _plugin_bundle(
    config: Mapping[str, Any],
    *,
    task: TaskSpec,
    secrets: Mapping[str, str],
    mcp_tools: tuple[dict[str, Any], ...],
) -> ProviderBundle:
    module_name = str(config.get("module") or "")
    attribute = str(config.get("attribute") or "build_provider")
    if not module_name:
        raise ValueError("provider.module is required")
    factory: ProviderFactory = getattr(importlib.import_module(module_name), attribute)
    return factory(
        config,
        task=task,
        secrets=secrets,
        mcp_tools=mcp_tools,
    )


def _openai_compatible_bundle(
    config: Mapping[str, Any],
    *,
    task: TaskSpec,
    secrets: Mapping[str, str],
    mcp_tools: tuple[dict[str, Any], ...],
) -> ProviderBundle:
    del mcp_tools
    from .portable_model import (
        PortableActionModel,
        PortableObjectiveVerifier,
        PortableOpenAIProvider,
    )
    from .benchmark_catalog import resolve_environment_placeholders

    base_url = str(config.get("base_url") or "").strip()
    model_name = str(config.get("model") or "").strip()
    if not base_url or not model_name:
        raise ValueError("openai_compatible provider requires base_url and model")
    provider_type = str(config.get("type") or "openai_compatible")
    provider_identity = str(
        config.get("provider_name")
        or ("openai" if provider_type == "openai" else "openai_compatible")
    )
    cost_estimator = portable_cost_estimator(
        config,
        require_known_price=bool(config.get("_cost_accounting_required")),
    )
    provider = PortableOpenAIProvider(
        base_url=base_url,
        model=model_name,
        provider_identity=provider_identity,
        api_path=str(config.get("api_path") or "/chat/completions"),
        api_key_env=str(config.get("api_key_env") or ""),
        api_key=(
            str(secrets.get(str(config.get("api_key_env") or "")) or "")
            or None
        ),
        headers=(
            resolve_environment_placeholders(
                dict(config.get("headers") or {}), environment=secrets
            )
            if isinstance(config.get("headers"), Mapping) else None
        ),
        timeout_seconds=float(config.get("timeout_seconds") or 120),
    )
    base_dir = Path(str(config.get("_base_dir") or Path.cwd())).resolve()
    workspace = Path(
        str(config.get("_workspace_directory") or (base_dir / "workspace"))
    ).resolve()
    artifact_directory = Path(
        str(config.get("_artifact_directory") or (base_dir / "artifacts"))
    ).resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    artifact_directory.mkdir(parents=True, exist_ok=True)
    raw_environment = config.get("environment")
    environment = (
        ExecutionEnvironmentSpec.model_validate(raw_environment)
        if isinstance(raw_environment, Mapping)
        else ExecutionEnvironmentSpec(
            environment_id="portable-openai",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            workspace=str(workspace),
        )
    )
    if not environment.workspace:
        environment = environment.model_copy(update={"workspace": str(workspace)})
    process_runner = create_process_runner(
        environment,
        workspace=workspace,
    )
    process_runner = headless_boundaries.configure_process_runner(
        process_runner,
        allowlist=config.get("_tool_env_allowlist", ()),
        api_key_env=config.get("api_key_env"), env_values=secrets,
    )
    if task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
        boundary_reason = ephemeral_execution_boundary_reason(
            environment,
            process_runner,
        )
        if boundary_reason:
            raise ValueError(boundary_reason)
    policy = headless_boundaries.build_policy(task, workspace)
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=process_runner,
        process_provider=process_provider_kind(environment),
        browser_driver=create_browser_driver(
            environment,
            policy=policy,
            process_runner=process_runner,
        ),
        allowed_pack_ids=headless_allowed_pack_ids(environment),
        workspace_runtime_local=workspace_runtime_is_local(environment),
        remote_python_binary=remote_python_runtime_binary(environment),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=environment,
        policy=policy,
        artifacts=ArtifactStore(artifact_directory / spec_safe(task.task_id)),
        approvals=InMemoryApprovalGate(
            auto_approve=bool(config.get("auto_approve", True))
        ),
    )
    ledger = EvidenceLedger()
    model = ModelProviderAdapter(
        call=PortableActionModel(provider, cost_estimator=cost_estimator),
        max_attempts=2,
    )
    tool_runtime = ToolRuntimeAdapter(runtime)
    capabilities = registry.capabilities_for_task(task)
    memory = config.get("_memory_port")
    domain_agents = default_runtime_v3_domain_agents()
    default_harness = default_runtime_v3_harness_registry()
    harness_registry = RuntimeV3HarnessRegistry(
        presets=default_harness.presets,
        domain_agents=domain_agents,
    )
    delegation = InProcessDelegationPort(
        model=model,
        tools=tool_runtime,
        capabilities=capabilities,
        domain_agents=domain_agents,
        harness_registry=harness_registry,
        evidence_ledger=ledger,
        memory=memory,
    )
    return ProviderBundle(
        model=model,
        tools=tool_runtime,
        capabilities=capabilities,
        verifier=PortableObjectiveVerifier(provider, cost_estimator=cost_estimator),
        evidence_ledger=ledger,
        delegation_port=delegation,
        memory=memory,
    )


def build_provider_bundle(
    config: Mapping[str, Any],
    *,
    task: TaskSpec,
    secrets: Mapping[str, str],
    mcp_tools: tuple[dict[str, Any], ...],
) -> ProviderBundle:
    provider_type = str(config.get("type") or "scripted")
    if (
        task.target_lifecycle is TargetLifecycleMode.EPHEMERAL
        and provider_type not in {"openai", "openai_compatible"}
    ):
        raise ValueError(
            "ephemeral targets require the isolated OpenAI-compatible provider bundle"
        )
    if provider_type == "scripted":
        return _scripted_bundle(
            config,
            task=task,
            secrets=secrets,
            mcp_tools=mcp_tools,
        )
    if provider_type in {"openai", "openai_compatible"}:
        return _openai_compatible_bundle(
            config,
            task=task,
            secrets=secrets,
            mcp_tools=mcp_tools,
        )
    if provider_type in {"python_module", "plugin"}:
        return _plugin_bundle(
            config,
            task=task,
            secrets=secrets,
            mcp_tools=mcp_tools,
        )
    raise ValueError(f"unsupported provider type: {provider_type}")
