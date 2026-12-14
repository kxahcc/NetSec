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
    EvidenceLedger,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
    default_runtime_v3_domain_agents,
)
from netsec_agent_framework.runtime_v3.errors import ProviderUnavailableError  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    AgentAction,
    CapabilityDescriptor,
    EvaluatorFeedback,
    ModelVisibleContext,
    Observation,
    RunStatus,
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
            raise ProviderUnavailableError("headless wall-time limit exceeded")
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
    def run(
        self,
        challenge: LoadedHeadlessChallenge,
        *,
        provider_builder: Callable[..., ProviderBundle] = build_provider_bundle,
        cancel_event: threading.Event | None = None,
        domain_agent_registry: Any | None = None,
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
        task = (domain_agent_registry or default_runtime_v3_domain_agents()).apply(task)
        bundle = provider_builder(
            config.provider,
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
            result = AgentKernel(
                model=model,
                tools=bundle.tools,
                capabilities=bundle.capabilities,
                verifier=bundle.verifier,
                evaluator=evaluator,
                judge=bundle.judge,
                evidence_ledger=bundle.evidence_ledger or EvidenceLedger(),
                event_store=store,
                max_steps=config.limits.max_steps,
                control_check=(
                    (lambda _run_id, _step: "cancel" if cancel_event.is_set() else None)
                    if cancel_event is not None
                    else None
                ),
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
            store.close()
