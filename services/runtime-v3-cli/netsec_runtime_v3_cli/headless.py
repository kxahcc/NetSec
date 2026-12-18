from __future__ import annotations

import importlib
import json
import os
import sqlite3
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Protocol

import yaml
from pydantic import BaseModel, ConfigDict, Field


PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _ensure_runtime_paths() -> None:
    for path in (
        PROJECT_ROOT / "packages" / "contracts",
        PROJECT_ROOT / "services" / "agent-framework",
    ):
        value = str(path)
        if value not in sys.path:
            sys.path.insert(0, value)


_ensure_runtime_paths()

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AdapterEvaluator,
    AgentKernel,
    ArtifactStore,
    EvidenceLedger,
    InMemoryApprovalGate,
    InProcessDelegationPort,
    ModelProviderAdapter,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    RuntimeV3ContextBuilder,
    RuntimeV3HarnessRegistry,
    RuntimeV3ViewModelProjector,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
    default_runtime_v3_harness_registry,
    default_runtime_v3_domain_agents,
)
from netsec_agent_framework.runtime_v3.errors import (  # noqa: E402
    DeadlineExceededError,
    ProviderUnavailableError,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EvaluatorFeedback,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    Observation,
    RunStatus,
    RunEventType,
    TaskAdapterSpec,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PathConfig(_Frozen):
    database: str = "state/runtime-v3.sqlite3"
    artifacts: str = "artifacts"
    workspace: str = "workspace"


class LimitConfig(_Frozen):
    max_steps: int = Field(default=96, ge=1, le=10000)
    wall_time_seconds: int = Field(default=3600, ge=1, le=86400)


class HeadlessChallenge(_Frozen):
    schema_version: Literal["netsec.runtime_v3_headless/1"] = (
        "netsec.runtime_v3_headless/1"
    )
    run_id: str = Field(min_length=1, max_length=200)
    task: TaskAdapterSpec
    provider: dict[str, Any] = Field(default_factory=dict)
    paths: PathConfig = Field(default_factory=PathConfig)
    limits: LimitConfig = Field(default_factory=LimitConfig)
    secret_env: str = ""
    mcp_tools: tuple[dict[str, Any], ...] = Field(default_factory=tuple)


@dataclass(frozen=True)
class LoadedHeadlessChallenge:
    config: HeadlessChallenge
    base_dir: Path
    secret_values: Mapping[str, str]
    source_path: str = ""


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


@dataclass(frozen=True)
class HeadlessResult:
    run_id: str
    status: RunStatus
    reason: TerminationReason
    exit_code: int
    database_path: str
    result_path: str
    report_path: str
    report_status: str
    answer: str = ""


class ProviderFactory(Protocol):
    def __call__(
        self,
        config: Mapping[str, Any],
        *,
        task: TaskSpec,
        secrets: Mapping[str, str],
        mcp_tools: tuple[dict[str, Any], ...],
    ) -> ProviderBundle: ...


class HeadlessInfrastructureError(RuntimeError):
    """Execution infrastructure failed before a Runtime V3 run was created."""


class HeadlessPersistenceError(RuntimeError):
    """Artifact persistence failed after Runtime V3 had already created the run."""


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
        if not self.actions:
            raise ProviderUnavailableError("scripted action queue exhausted")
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
        return VerificationResult(status=self.status)


class NullEvaluator:
    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback:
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
        return EvaluatorFeedback(status=self.status, message=f"evaluator {self.status}")


def _parse_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def load_challenge(path: str | Path) -> LoadedHeadlessChallenge:
    challenge_path = Path(path).expanduser().resolve()
    payload = yaml.safe_load(challenge_path.read_text(encoding="utf-8")) or {}
    config = HeadlessChallenge.model_validate(payload)
    secrets = _parse_env(
        (challenge_path.parent / config.secret_env).resolve()
        if config.secret_env
        else Path("__missing__")
    )
    return LoadedHeadlessChallenge(
        config=config,
        base_dir=challenge_path.parent,
        secret_values=secrets,
        source_path=str(challenge_path),
    )


def _resolve(base: Path, value: str) -> Path:
    path = Path(value).expanduser()
    return path.resolve() if path.is_absolute() else (base / path).resolve()


def _control_directory(challenge: LoadedHeadlessChallenge) -> Path:
    config = challenge.config
    database_path = _resolve(challenge.base_dir, config.paths.database)
    return database_path.parent / ".netsec-runtime-v3-control" / _spec_safe(
        config.run_id
    )


def control_file(
    challenge: LoadedHeadlessChallenge,
    operation: Literal["pause", "cancel"],
) -> Path:
    return _control_directory(challenge) / operation


def request_control(
    challenge: LoadedHeadlessChallenge,
    operation: Literal["pause", "cancel"],
) -> Path:
    path = control_file(challenge, operation)
    _atomic_write(path, f"{operation}_requested\n")
    return path


def clear_control(
    challenge: LoadedHeadlessChallenge,
    operation: Literal["pause", "cancel"],
) -> bool:
    path = control_file(challenge, operation)
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    return True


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
    for key, value in secrets.items():
        os.environ.setdefault(str(key), str(value))
    from .portable_model import PortableActionModel, PortableObjectiveVerifier, PortableOpenAIProvider

    base_url = str(config.get("base_url") or "").strip()
    model_name = str(config.get("model") or "").strip()
    if not base_url or not model_name:
        raise ValueError("openai_compatible provider requires base_url and model")
    provider = PortableOpenAIProvider(
        base_url=base_url,
        model=model_name,
        api_path=str(config.get("api_path") or "/chat/completions"),
        api_key_env=str(config.get("api_key_env") or ""),
        headers=(
            dict(config.get("headers") or {})
            if isinstance(config.get("headers"), Mapping)
            else None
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
    registry = build_domain_pack_registry(
        workspace=workspace,
        allowed_pack_ids=(
            tuple(str(item) for item in environment.limits.get("allowed_packs", ()))
            if isinstance(environment.limits.get("allowed_packs"), (list, tuple))
            else None
        ),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=environment,
        policy=PolicyEngine(
            scope=ScopeEnvelope((task.target,) if task.target else ()),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(artifact_directory / _spec_safe(task.task_id)),
        approvals=InMemoryApprovalGate(
            auto_approve=bool(config.get("auto_approve", True))
        ),
    )
    ledger = EvidenceLedger()
    model = ModelProviderAdapter(
        call=PortableActionModel(provider),
        max_attempts=2,
    )
    tool_runtime = ToolRuntimeAdapter(runtime)
    capabilities = registry.capabilities_for_task(task)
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
    )
    return ProviderBundle(
        model=model,
        tools=tool_runtime,
        capabilities=capabilities,
        verifier=PortableObjectiveVerifier(provider),
        evidence_ledger=ledger,
        delegation_port=delegation,
    )


def _spec_safe(value: str) -> str:
    import re

    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value)[:120].strip("-") or "run"


def build_provider_bundle(
    config: Mapping[str, Any],
    *,
    task: TaskSpec,
    secrets: Mapping[str, str],
    mcp_tools: tuple[dict[str, Any], ...],
) -> ProviderBundle:
    provider_type = str(config.get("type") or "scripted")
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


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def exit_code_for(status: RunStatus) -> int:
    if status == RunStatus.SUCCEEDED:
        return 0
    if status in {RunStatus.PARTIAL, RunStatus.PAUSED}:
        return 10
    return 20


class HeadlessRunner:
    def status(self, challenge: LoadedHeadlessChallenge) -> dict[str, Any]:
        config = challenge.config
        database_path = _resolve(challenge.base_dir, config.paths.database)
        store = RuntimeV3SQLiteStore(database_path)
        try:
            view = RuntimeV3ViewModelProjector().project(config.run_id, store)
        except (KeyError, ValueError) as exc:
            raise ValueError(f"headless run does not exist: {config.run_id}") from exc
        finally:
            store.close()
        return {
            "schema_version": "netsec.runtime_v3_status/1",
            "run_id": config.run_id,
            "status": view.summary.status.value,
            "terminal_reason": view.summary.terminal_reason,
            "revision": view.summary.revision,
            "report_status": view.report.status,
            "database_path": str(database_path),
        }

    def run(
        self,
        challenge: LoadedHeadlessChallenge,
        *,
        provider_builder: Callable[..., ProviderBundle] = build_provider_bundle,
        cancel_event: threading.Event | None = None,
        domain_agent_registry: Any | None = None,
        resume: bool = False,
        max_steps_override: int | None = None,
    ) -> HeadlessResult:
        config = challenge.config
        base = challenge.base_dir
        database_path = _resolve(base, config.paths.database)
        artifact_dir = _resolve(base, config.paths.artifacts)
        workspace = _resolve(base, config.paths.workspace)
        try:
            workspace.mkdir(parents=True, exist_ok=True)
            artifact_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise HeadlessInfrastructureError(
                f"filesystem initialization failed: {exc}"
            ) from exc
        task = config.task.compile_task(task_id=f"task-{config.run_id}")
        if not bool(config.provider.get("operator_channel", False)):
            task = task.model_copy(
                update={
                    "allowed_actions": tuple(
                        action
                        for action in task.allowed_actions
                        if action is not ActionKind.ASK
                    )
                }
            )
        agent_registry = domain_agent_registry or default_runtime_v3_domain_agents()
        default_harness = default_runtime_v3_harness_registry()
        harness_registry = RuntimeV3HarnessRegistry(
            presets=default_harness.presets,
            domain_agents=agent_registry,
        )
        task = harness_registry.apply_task(task)
        if not task.agent_instance_id:
            task = task.model_copy(
                update={"agent_instance_id": f"{config.run_id}-root"}
            )
        context_builder = RuntimeV3ContextBuilder().with_role_catalog(
            agent_registry.role_catalog()
        )
        bundle = provider_builder(
            {
                **config.provider,
                "_base_dir": str(base),
                "_workspace_directory": str(workspace),
                "_artifact_directory": str(artifact_dir),
            },
            task=task,
            secrets=challenge.secret_values,
            mcp_tools=config.mcp_tools,
        )
        evaluator = (
            bundle.evaluator
            if bundle.evaluator is not None
            else AdapterEvaluator(config.task)
            if config.task.evaluator
            else None
        )
        model = DeadlineModel(
            bundle.model,
            deadline=time.monotonic() + config.limits.wall_time_seconds,
        )
        try:
            store = RuntimeV3SQLiteStore(database_path)
        except (OSError, sqlite3.Error) as exc:
            raise HeadlessInfrastructureError(
                f"event store initialization failed: {exc}"
            ) from exc
        try:
            if resume:
                resume_events = store.events(config.run_id)
                if not resume_events:
                    raise ValueError(
                        f"cannot resume missing headless run: {config.run_id}"
                    )
                latest_state = next(
                    (
                        event
                        for event in reversed(resume_events)
                        if event.event_type
                        in {
                            RunEventType.RUN_PAUSED,
                            RunEventType.RUN_FINISHED,
                            RunEventType.RUN_CANCELLED,
                            RunEventType.RUN_RESUMED,
                        }
                    ),
                    None,
                )
                if latest_state is None or latest_state.event_type == RunEventType.RUN_RESUMED:
                    raise ValueError("headless run is already active")
                if latest_state.event_type == RunEventType.RUN_CANCELLED:
                    raise ValueError("cancelled headless run cannot be resumed")
                store.append_event(
                    config.run_id,
                    RunEventType.RUN_RESUMED,
                    {
                        "event_cursor": latest_state.sequence,
                        "resume_reason": "headless_operator_resume",
                    },
                    actor="operator",
                    idempotency_key=f"headless-resume:{latest_state.sequence}",
                )
                clear_control(challenge, "pause")

            def requested_control(_run_id: str, _step: int) -> str | None:
                if cancel_event is not None and cancel_event.is_set():
                    return "cancel"
                if control_file(challenge, "cancel").exists():
                    return "cancel"
                if control_file(challenge, "pause").exists():
                    return "pause"
                return None

            configured_max_steps = config.limits.max_steps
            if max_steps_override is not None:
                if max_steps_override < 1 or max_steps_override > 10000:
                    raise ValueError("max_steps must be between 1 and 10000")
                configured_max_steps = max_steps_override
            result = AgentKernel(
                model=model,
                tools=bundle.tools,
                capabilities=bundle.capabilities,
                verifier=bundle.verifier,
                evaluator=evaluator,
                delegation_port=bundle.delegation_port,
                judge=bundle.judge,
                evidence_ledger=bundle.evidence_ledger or EvidenceLedger(),
                event_store=store,
                max_steps=configured_max_steps,
                context_builder=context_builder,
                control_check=requested_control,
            ).run(task, run_id=config.run_id)
            view = RuntimeV3ViewModelProjector().project(config.run_id, store)
            result_path = artifact_dir / "result.json"
            report_path = artifact_dir / "report.md"
            exit_code = exit_code_for(result.status)
            payload = {
                "schema_version": "netsec.runtime_v3_result/1",
                "run_id": config.run_id,
                "status": result.status.value,
                "reason": result.reason.value,
                "exit_code": exit_code,
                "database_path": str(database_path),
                "artifact_directory": str(artifact_dir),
                "workspace": str(workspace),
                "report_path": str(report_path),
                "report_status": view.report.status,
                "answer_present": bool(result.answer),
                "answer": result.answer,
                "step": result.step,
            }
            try:
                _atomic_write(
                    result_path,
                    json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                )
                _atomic_write(report_path, view.report.markdown)
            except OSError as exc:
                raise HeadlessPersistenceError(
                    f"run completed but artifact persistence failed: {exc}"
                ) from exc
            return HeadlessResult(
                run_id=config.run_id,
                status=result.status,
                reason=result.reason,
                exit_code=exit_code,
                database_path=str(database_path),
                result_path=str(result_path),
                report_path=str(report_path),
                report_status=view.report.status,
                answer=result.answer,
            )
        finally:
            if "result" in locals() and result.status != RunStatus.PAUSED:
                clear_control(challenge, "pause")
                clear_control(challenge, "cancel")
            store.close()
