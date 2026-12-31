from __future__ import annotations

import json
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping

import yaml


PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _ensure_runtime_paths() -> None:
    for path in (
        PROJECT_ROOT / "packages" / "contracts",
        PROJECT_ROOT / "services" / "control_plane",
        PROJECT_ROOT / "services" / "execution",
    ):
        value = str(path)
        if value not in sys.path:
            sys.path.insert(0, value)


_ensure_runtime_paths()

from agent.kernel.deliverables import apply_report_delivery_default  # noqa: E402
from agent.kernel.execution_budget import budget_limits_for_role  # noqa: E402
from agent.runtime import (  # noqa: E402
    AdapterEvaluator,
    AgentKernel,
    EvidenceLedger,
    RuntimeV3SQLiteStore,
    RuntimeV3ContextBuilder,
    RuntimeV3HarnessRegistry,
    RuntimeV3ViewModelProjector,
    SQLiteMemoryPort,
    default_runtime_v3_harness_registry,
    default_runtime_v3_domain_agents,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    RunStatus,
    RunEventType,
    TaskSpec,
)

from .headless_providers import (  # noqa: E402
    ConstantEvaluator,
    ConstantVerifier,
    DeadlineModel,
    NullEvaluator,
    NullTools,
    ProviderBundle,
    ProviderFactory,
    ScriptedModel,
    build_provider_bundle,
)
from .headless_provider_state import provider_failure_from_observations  # noqa: E402
from .headless_target_lifecycle import (  # noqa: E402
    attach_target_reset_adapter,
    prepare_runner_headless_target,
)
from .benchmark_hint import attach_benchmark_hint_adapter  # noqa: E402
from .headless_controls import (  # noqa: E402
    _atomic_write,
    clear_control,
    control_file,
    request_control,
)
from .headless_budget import (  # noqa: E402
    execution_budget_ledger as build_execution_budget_ledger,
    prepare_initial_task,
)
from .headless_resume import (  # noqa: E402
    PreparedHeadlessResume,
    complete_headless_resume,
    prepare_headless_resume,
    resume_minimum_target_generation,
)
from .headless_config import (  # noqa: E402
    ExecutionSelection,
    HeadlessChallenge,
    HeadlessInfrastructureError,
    HeadlessPersistenceError,
    HeadlessResult,
    LimitConfig,
    LoadedHeadlessChallenge,
    PathConfig,
)
from .headless_limits import apply_limit_overrides  # noqa: E402
from .headless_publication import (  # noqa: E402
    HeadlessPublicationState,
    normalize_publication_runtime_home,
    prepare_headless_publication,
    publication_task,
    resolve_publication_paths,
)
from .headless_reports import preserve_user_reports  # noqa: E402


__all__ = [
    "ConstantEvaluator",
    "ConstantVerifier",
    "DeadlineModel",
    "ExecutionSelection",
    "HeadlessChallenge",
    "HeadlessInfrastructureError",
    "HeadlessPersistenceError",
    "HeadlessResult",
    "HeadlessRunner",
    "LimitConfig",
    "LoadedHeadlessChallenge",
    "NullEvaluator",
    "NullTools",
    "PathConfig",
    "ProviderBundle",
    "ProviderFactory",
    "ScriptedModel",
    "apply_execution_selection",
    "build_provider_bundle",
    "clear_control",
    "control_file",
    "exit_code_for",
    "load_challenge",
    "request_control",
]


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
    config = normalize_publication_runtime_home(config, challenge_path.parent)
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


def exit_code_for(status: RunStatus) -> int:
    if status == RunStatus.SUCCEEDED:
        return 0
    if status in {RunStatus.PARTIAL, RunStatus.PAUSED}:
        return 10
    return 20


def apply_execution_selection(
    task: TaskSpec,
    registry: RuntimeV3HarnessRegistry,
    selection: ExecutionSelection,
) -> TaskSpec:
    if not selection.configured:
        return registry.apply_task(task)
    resolved = registry.apply_task(
        task,
        agent_role=selection.role,
        preset_id=selection.preset_id,
        target_context=selection.target_context,
        continuity_mode=selection.continuity_mode,
        adapter_id=task.adapter_id,
    )
    profile = resolved.agent_profile
    if profile is None:
        raise ValueError("headless execution selection did not resolve an AgentProfile")
    checks = (
        (selection.preset_id, profile.preset_id, "preset_id"),
        (selection.role, profile.role, "role"),
        (
            selection.target_context.value if selection.target_context else "",
            profile.target_context.value if profile.target_context else "",
            "target_context",
        ),
        (
            selection.continuity_mode.value if selection.continuity_mode else "",
            profile.continuity_mode.value if profile.continuity_mode else "",
            "continuity_mode",
        ),
    )
    for requested, actual, label in checks:
        if requested and requested != actual:
            raise ValueError(
                f"headless execution {label} {requested!r} does not match "
                f"the adapter AgentProfile value {actual!r}"
            )
    return resolved


class HeadlessRunner:
    def status(self, challenge: LoadedHeadlessChallenge) -> dict[str, Any]:
        config = challenge.config
        publication_paths = resolve_publication_paths(
            config.publication, challenge.base_dir
        )
        database_path = (
            publication_paths.database_path
            if publication_paths is not None
            else _resolve(challenge.base_dir, config.paths.database)
        )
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
        limit_overrides: Mapping[str, Any] | None = None,
        ephemeral_target_manager: Any | None = None,
        external_target_manager: Any | None = None,
        hint_transport: Any | None = None,
    ) -> HeadlessResult:
        config = apply_limit_overrides(
            challenge.config, limit_overrides, limit_model=LimitConfig.model_validate
        )
        base = challenge.base_dir
        publication_paths = resolve_publication_paths(config.publication, base)
        database_path = (
            publication_paths.database_path
            if publication_paths is not None
            else _resolve(base, config.paths.database)
        )
        memory_path = (
            publication_paths.memory_database_path
            if publication_paths is not None
            else database_path.with_name("memory.sqlite3")
        )
        artifact_dir = _resolve(base, config.paths.artifacts)
        artifact_store_dir = (
            publication_paths.artifact_store_dir
            if publication_paths is not None
            else artifact_dir
        )
        workspace = _resolve(base, config.paths.workspace)
        try:
            workspace.mkdir(parents=True, exist_ok=True)
            artifact_dir.mkdir(parents=True, exist_ok=True)
            artifact_store_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise HeadlessInfrastructureError(
                f"filesystem initialization failed: {exc}"
            ) from exc
        agent_registry = domain_agent_registry or default_runtime_v3_domain_agents()
        default_harness = default_runtime_v3_harness_registry()
        harness_registry = RuntimeV3HarnessRegistry(
            presets=default_harness.presets,
            domain_agents=agent_registry,
        )
        configured_max_steps = config.limits.max_steps
        if max_steps_override is not None:
            if max_steps_override < 1 or max_steps_override > 10000:
                raise ValueError("max_steps must be between 1 and 10000")
            configured_max_steps = max_steps_override
        task = config.task.compile_task(task_id=f"task-{config.run_id}")
        configured_scope_targets = tuple(
            dict.fromkeys(
                item
                for item in (*config.scope_targets, task.target)
                if str(item or "").strip()
            )
        )
        if configured_scope_targets:
            task = task.model_copy(
                update={
                    "metadata": {
                        **task.metadata,
                        "scope_targets": list(configured_scope_targets),
                    }
                }
            )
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
        task = apply_execution_selection(task, harness_registry, config.execution)
        if not task.agent_instance_id:
            task = task.model_copy(
                update={"agent_instance_id": f"{config.run_id}-root"}
            )
        task, requested_budget_manifest = prepare_initial_task(
            config,
            task,
            max_steps=configured_max_steps,
            source_path=challenge.source_path,
        )
        task = apply_report_delivery_default(task)
        if resume and not database_path.is_file():
            raise ValueError(
                f"cannot resume missing headless run: {config.run_id}"
            )
        try:
            store = RuntimeV3SQLiteStore(database_path)
        except (OSError, sqlite3.Error) as exc:
            raise HeadlessInfrastructureError(
                f"event store initialization failed: {exc}"
            ) from exc
        prepared_resume: PreparedHeadlessResume | None = None
        if resume and database_path.is_file():
            try:
                prepared_resume = prepare_headless_resume(
                    store,
                    task,
                    run_id=config.run_id,
                )
            except ValueError:
                store.close()
                raise
            task = prepared_resume.task
        context_builder = RuntimeV3ContextBuilder().with_role_catalog(
            agent_registry.role_catalog()
        )
        try:
            target_context = prepare_runner_headless_target(
                task=task,
                config=config,
                workspace=workspace,
                base_dir=base,
                ephemeral_manager=ephemeral_target_manager,
                external_manager=external_target_manager,
                allow_reprovision=bool(
                    prepared_resume is not None
                    and prepared_resume.allow_target_reprovision
                ),
                secrets=challenge.secret_values,
                minimum_target_generation=resume_minimum_target_generation(
                    prepared_resume
                ),
            )
        except Exception as exc:  # noqa: BLE001 - infrastructure boundary
            store.close()
            raise HeadlessInfrastructureError(str(exc)) from exc
        task = target_context.apply(task)
        materialized_task = task
        provider_config = target_context.provider_config
        publication_state: HeadlessPublicationState | None = None
        if publication_paths is not None:
            try:
                from netsec_control_plane.runtime_v3_product_store import (
                    RuntimeV3ProductStore,
                )

                product_store = RuntimeV3ProductStore(database_path)
                publication_state = prepare_headless_publication(
                    product_store=product_store,
                    task=task,
                    run_id=config.run_id,
                    publication=config.publication,
                )
                task = publication_task(task, publication_state)
            except Exception as exc:  # noqa: BLE001 - publication boundary
                target_context.cleanup_unused(config.run_id, task)
                store.close()
                if isinstance(exc, (ValueError, KeyError)):
                    raise
                raise HeadlessInfrastructureError(
                    f"headless publication failed: {exc}"
                ) from exc

        try:
            memory_port = SQLiteMemoryPort(memory_path)
        except (OSError, sqlite3.Error) as exc:
            target_context.cleanup_unused(config.run_id, task)
            store.close()
            raise HeadlessInfrastructureError(
                f"memory store initialization failed: {exc}"
            ) from exc
        try:
            bundle = provider_builder(
                {
                    **provider_config,
                    "_base_dir": str(base),
                    "_workspace_directory": str(workspace),
                    "_artifact_directory": str(artifact_store_dir),
                    "_memory_port": memory_port,
                    "_tool_env_allowlist": list(config.tool_env_allowlist),
                    "_cost_accounting_required": bool(
                        (config.limits.max_cost_usd or 0) > 0
                    ),
                },
                task=task,
                secrets=challenge.secret_values,
                mcp_tools=config.mcp_tools,
            )
        except Exception:
            target_context.cleanup_unused(config.run_id, task)
            store.close()
            raise
        bundle = attach_target_reset_adapter(
            bundle,
            target_context=target_context,
            event_store=store,
            run_id=config.run_id,
            task=task,
        )
        bundle = attach_benchmark_hint_adapter(
            bundle, spec=config.hint, secrets=challenge.secret_values,
            transport=hint_transport, event_store=store, run_id=config.run_id, task=task,
        )
        runtime_memory = bundle.memory or memory_port
        evaluator = (
            bundle.evaluator
            if bundle.evaluator is not None
            else AdapterEvaluator(config.task, environment=challenge.secret_values)
            if config.task.evaluator
            else None
        )
        model = DeadlineModel(
            bundle.model,
            deadline=time.monotonic() + config.limits.wall_time_seconds,
        )
        try:
            rebound_target = False
            if resume:
                assert prepared_resume is not None
                task, rebound_target = complete_headless_resume(
                    store,
                    run_id=config.run_id,
                    task=task,
                    prepared=prepared_resume,
                    materialized_task=materialized_task,
                    requested_budget_manifest=requested_budget_manifest,
                    configured_max_steps=configured_max_steps,
                )
                clear_control(challenge, "pause")
            if publication_state is not None:
                publication_state.link_run()

            execution_budget_ledger = build_execution_budget_ledger(
                task,
                store,
                resume=resume,
            )
            delegation_port = getattr(bundle, "delegation_port", None)
            bind_execution_budget = getattr(
                delegation_port,
                "bind_execution_budget",
                None,
            )
            if callable(bind_execution_budget):
                budget_manifest = task.metadata.get("execution_budget")
                bind_execution_budget(
                    execution_budget_ledger,
                    budget_limits_provider=(
                        (
                            lambda role: budget_limits_for_role(
                                budget_manifest,
                                role,
                            )
                        )
                        if isinstance(budget_manifest, Mapping)
                        else None
                    ),
                )
            bind_base_model = getattr(delegation_port, "bind_base_model", None)
            if callable(bind_base_model):
                bind_base_model(source=bundle.model, wrapped=model)

            if target_context.provisioned and target_context.provisioned_handle is not None:
                if not resume:
                    store.create_run(config.run_id, task)
                if (
                    not resume
                    or rebound_target
                    or target_context.external_provisioned
                ):
                    generation = target_context.provisioned_generation
                    store.append_event(
                        config.run_id,
                        RunEventType.TARGET_PROVISIONED,
                        {
                            "lifecycle": target_context.lifecycle_name,
                            "owner": "platform",
                            "handle": target_context.provisioned_handle,
                            "summary": target_context.provisioned_summary,
                        },
                        actor="platform",
                        idempotency_key=(
                            f"target-provisioned:{config.run_id}:{generation}"
                        ),
                    )

            def requested_control(_run_id: str, _step: int) -> str | None:
                if cancel_event is not None and cancel_event.is_set():
                    return "cancel"
                if control_file(challenge, "cancel").exists():
                    return "cancel"
                if control_file(challenge, "pause").exists():
                    return "pause"
                return None

            try:
                result = AgentKernel(
                    model=model,
                    tools=bundle.tools,
                    capabilities=bundle.capabilities,
                    verifier=bundle.verifier,
                    evaluator=evaluator,
                    delegation_port=bundle.delegation_port,
                    judge=bundle.judge,
                    evidence_ledger=bundle.evidence_ledger or EvidenceLedger(),
                    memory=runtime_memory,
                    event_store=store,
                    max_steps=configured_max_steps,
                    context_builder=context_builder,
                    control_check=requested_control,
                    terminal_cleanup=target_context.terminal_cleanup,
                    execution_budget=execution_budget_ledger,
                    workspace_directory=workspace,
                ).run(task, run_id=config.run_id)
            except Exception:
                target_context.dispose_unfinished(config.run_id, task)
                raise
            view = RuntimeV3ViewModelProjector().project(config.run_id, store)
            provider_failure = provider_failure_from_observations(result.observations)
            preserve_user_reports(workspace, artifact_dir)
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
                "provider_failure": provider_failure,
            }
            if execution_budget_ledger is not None:
                payload["execution_budget"] = execution_budget_ledger.snapshot(
                    task.agent_instance_id
                )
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
                project_id=(publication_state.project_id if publication_state else ""),
                work_session_id=(
                    publication_state.work_session_id if publication_state else ""
                ),
                provider_failure=provider_failure,
            )
        except Exception:
            target_context.dispose_unfinished(config.run_id, materialized_task)
            raise
        finally:
            if "result" in locals() and result.status != RunStatus.PAUSED:
                clear_control(challenge, "pause")
                clear_control(challenge, "cancel")
            store.close()
