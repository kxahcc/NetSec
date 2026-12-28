"""Headless composition for platform-owned disposable competition targets."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    ExecutionEnvironmentSpec,
    RunEventType,
    RunStatus,
    TargetLifecycleMode,
    TaskSpec,
)
from netsec_execution_service import (
    DockerEphemeralTargetManager,
    TargetMaterialization,
    load_runtime_v3_environment_by_id,
    resolve_execution_environment,
)


def verified_ephemeral_target_disposal(
    task: TaskSpec,
    events: tuple[Any, ...],
) -> bool:
    """Allow reprovision only after a newer verified disposal event."""

    if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
        return False
    raw_handle = task.metadata.get("target_lifecycle_handle")
    if not isinstance(raw_handle, Mapping):
        return False
    try:
        stored_generation = max(1, int(raw_handle.get("generation") or 1))
    except (TypeError, ValueError):
        return False
    latest = None
    for event in reversed(events):
        if event.event_type in {
            RunEventType.TARGET_PROVISIONED,
            RunEventType.TARGET_DISPOSED,
        }:
            latest = event
            break
    if latest is None or latest.event_type is not RunEventType.TARGET_DISPOSED:
        return False
    proof: Mapping[str, Any] = latest.payload
    nested = proof.get("target_lifecycle")
    if isinstance(nested, Mapping):
        proof = nested
    if proof.get("cleanup_verified") is not True:
        return False
    try:
        disposed_generation = max(1, int(proof.get("generation") or 1))
    except (TypeError, ValueError):
        return False
    return disposed_generation >= stored_generation
@dataclass(frozen=True)
class HeadlessTargetContext:
    manager: DockerEphemeralTargetManager
    provider_config: dict[str, Any]
    materialization: TargetMaterialization | None = None
    ephemeral: bool = False

    def apply(self, task: TaskSpec) -> TaskSpec:
        if self.materialization is None:
            return task
        return self.materialization.task

    def cleanup_unused(self, run_id: str, task: TaskSpec) -> None:
        if (
            self.ephemeral
            and self.materialization is not None
            and self.materialization.provisioned
        ):
            self.manager.dispose(run_id=run_id, task=task)

    def dispose_unfinished(self, run_id: str, task: TaskSpec) -> None:
        if self.ephemeral:
            self.manager.dispose(run_id=run_id, task=task)

    def terminal_cleanup(
        self,
        task: TaskSpec,
        run_id: str,
        status: RunStatus,
    ) -> Mapping[str, Any] | None:
        if (
            not self.ephemeral
            or task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL
            or status is RunStatus.PAUSED
        ):
            return None
        return self.manager.dispose(run_id=run_id, task=task)


def prepare_headless_target(
    *,
    task: TaskSpec,
    run_id: str,
    provider: Mapping[str, Any],
    workspace: Path,
    manager: DockerEphemeralTargetManager | None = None,
    allow_reprovision: bool = False,
) -> HeadlessTargetContext:
    target_manager = manager or DockerEphemeralTargetManager()
    provider_config = dict(provider)
    if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
        return HeadlessTargetContext(
            manager=target_manager,
            provider_config=provider_config,
        )
    raw_environment = provider_config.get("environment")
    profile_name = str(provider_config.get("environment_profile") or "").strip()
    if isinstance(raw_environment, Mapping):
        environment = ExecutionEnvironmentSpec.model_validate(raw_environment)
    elif profile_name:
        environment = resolve_execution_environment(requested_profile=profile_name)
    elif task.environment_id:
        environment = load_runtime_v3_environment_by_id(task.environment_id)
    else:
        raise ValueError("ephemeral target requires an isolated execution environment")
    if not environment.workspace:
        environment = environment.model_copy(update={"workspace": str(workspace)})
    materialize_kwargs: dict[str, Any] = {
        "run_id": run_id,
        "task": task,
        "environment": environment,
    }
    if allow_reprovision:
        materialize_kwargs["allow_reprovision"] = True
    materialization = target_manager.materialize(
        **materialize_kwargs,
    )
    provider_config["environment"] = materialization.environment.model_dump(
        mode="json"
    )
    return HeadlessTargetContext(
        manager=target_manager,
        provider_config=provider_config,
        materialization=materialization,
        ephemeral=True,
    )
