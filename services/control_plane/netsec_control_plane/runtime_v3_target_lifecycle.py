"""Control-plane integration for platform-owned disposable target lifecycles."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    ExecutionEnvironmentSpec,
    RunEventType,
    RunStatus,
    TargetLifecycleMode,
    TaskSpec,
    TerminationReason,
)
from netsec_execution_service import (
    DockerEphemeralTargetManager,
    load_execution_environment,
    load_runtime_v3_environment_profile,
    load_runtime_v3_environment_by_id,
    resolve_execution_environment,
)


def _cleanup_generation(proof: Mapping[str, Any]) -> int:
    raw: Any = proof.get("generation")
    if raw is None:
        nested = proof.get("target_lifecycle")
        if isinstance(nested, Mapping):
            raw = nested.get("generation")
    try:
        value = int(raw) if raw is not None else 1
    except (TypeError, ValueError):
        return 1
    return max(1, value)


def resolve_task_environment(
    *,
    task: TaskSpec | None,
    request: Any | None,
    default_environment: ExecutionEnvironmentSpec | None,
    workspace_directory: Path,
) -> ExecutionEnvironmentSpec:
    task_environment = (
        task.metadata.get("environment") if task is not None else None
    )
    requested_profile = (
        request.environment_profile if request is not None else ""
    )
    requested_environment = (
        request.environment if request is not None else None
    )
    if (
        task_environment is None
        and task is not None
        and task.target_lifecycle is TargetLifecycleMode.EPHEMERAL
        and task.environment_id
        and not requested_profile
        and requested_environment is None
    ):
        environment = load_runtime_v3_environment_by_id(task.environment_id)
    else:
        environment = resolve_execution_environment(
            task_environment=task_environment,
            requested_profile=requested_profile,
            requested_environment=requested_environment,
            default_environment=default_environment,
        )
    if environment.workspace:
        return environment
    return environment.model_copy(
        update={"workspace": str(workspace_directory.resolve())}
    )


def resolve_inventory_environment(
    default_environment: ExecutionEnvironmentSpec | None,
    requested_profile: str = "",
) -> ExecutionEnvironmentSpec:
    profile_name = str(requested_profile or "").strip()
    if profile_name:
        return load_runtime_v3_environment_profile(profile_name)
    return default_environment or load_execution_environment()


class RuntimeV3TargetLifecycle:
    """Keep ephemeral-target authority outside the execution aggregate."""

    def __init__(
        self,
        manager: DockerEphemeralTargetManager | None = None,
    ) -> None:
        self.manager = manager or DockerEphemeralTargetManager()

    def materialize(
        self,
        run_id: str,
        task: TaskSpec,
        environment: ExecutionEnvironmentSpec,
        *,
        allow_reprovision: bool = False,
    ) -> tuple[TaskSpec, bool]:
        if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
            return task, False
        try:
            if allow_reprovision:
                materialized = self.manager.materialize(
                    run_id=run_id,
                    task=task,
                    environment=environment,
                    allow_reprovision=True,
                )
            else:
                materialized = self.manager.materialize(
                    run_id=run_id,
                    task=task,
                    environment=environment,
                )
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"ephemeral target lifecycle failed: {exc}") from exc
        return materialized.task, bool(materialized.provisioned)

    def record_provisioned(
        self,
        store: Any,
        run_id: str,
        task: TaskSpec,
        *,
        lease: Any | None = None,
    ) -> None:
        if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
            return
        handle = task.metadata.get("target_lifecycle_handle")
        if not isinstance(handle, Mapping):
            return
        generation = int(handle.get("generation") or 1)
        payload: dict[str, Any] = {
            "lifecycle": TargetLifecycleMode.EPHEMERAL.value,
            "owner": "platform",
            "handle": dict(handle),
            "summary": "platform provisioned an isolated disposable target",
        }
        key = f"target-provisioned:{run_id}"
        if generation > 1:
            key = f"{key}:{generation}"
            payload.update(
                {
                    "generation": generation,
                    "replacement": True,
                    "summary": (
                        "platform provisioned a fresh isolated target generation "
                        "after verified disposal"
                    ),
                }
            )
        store.append_event(
            run_id,
            RunEventType.TARGET_PROVISIONED,
            payload,
            actor="platform",
            idempotency_key=key,
            lease=lease,
        )

    def cleanup_before_terminal(
        self,
        task: TaskSpec,
        run_id: str,
        status: RunStatus,
    ) -> Mapping[str, Any] | None:
        if (
            task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL
            or status is RunStatus.PAUSED
        ):
            return None
        return self.dispose(run_id=run_id, task=task)

    def dispose(self, *, run_id: str, task: TaskSpec) -> Mapping[str, Any] | None:
        if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
            return None
        try:
            return self.manager.dispose(run_id=run_id, task=task)
        except Exception as exc:  # noqa: BLE001 - cleanup truth is recorded
            return {
                "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
                "lifecycle": TargetLifecycleMode.EPHEMERAL.value,
                "owner": "platform",
                "run_id": run_id,
                "cleanup_verified": False,
                "errors": [f"{type(exc).__name__}: {exc}"],
                "summary": "platform target disposal could not be verified",
            }

    def record_disposed(
        self,
        store: Any,
        run_id: str,
        proof: Mapping[str, Any] | None,
        *,
        lease: Any | None = None,
    ) -> None:
        if proof is None:
            return
        generation = _cleanup_generation(proof)
        key = (
            f"target-disposed:{run_id}"
            if generation <= 1
            else f"target-disposed:{run_id}:{generation}"
        )
        store.append_event(
            run_id,
            RunEventType.TARGET_DISPOSED,
            dict(proof),
            actor="platform",
            idempotency_key=key,
            lease=lease,
        )

    def dispose_after_setup_failure(
        self,
        store: Any,
        run_id: str,
        task: TaskSpec,
        error: Exception,
        *,
        lease: Any | None = None,
    ) -> None:
        proof = self.dispose(run_id=run_id, task=task)
        if proof is None:
            return
        try:
            events = store.events(run_id)
            if not events:
                return
            self.record_disposed(store, run_id, proof, lease=lease)
            if not any(
                event.event_type
                in {RunEventType.RUN_FINISHED, RunEventType.RUN_CANCELLED}
                for event in events
            ):
                store.append_event(
                    run_id,
                    RunEventType.RUN_FINISHED,
                    {
                        "status": RunStatus.FAILED.value,
                        "reason": TerminationReason.PLATFORM_FAILED.value,
                        "summary": (
                            "runtime setup failed after target provisioning: "
                            f"{type(error).__name__}: {error}"
                        ),
                        "target_lifecycle_cleanup": dict(proof),
                    },
                    actor="platform",
                    idempotency_key=f"runtime-setup-failed:{run_id}",
                    lease=lease,
                )
        except Exception:  # noqa: BLE001 - preserve the original setup error
            return
