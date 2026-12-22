"""Resource-aware product admission for local single-operator Runtime V3."""

from __future__ import annotations

import math
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from threading import RLock
from typing import Any, Callable, Mapping

from netsec_runtime_v3_contracts import RunStatus

from .runtime_v3_assessment_errors import AssessmentOperationError
from .runtime_v3_host_resources import (
    DEFAULT_RUN_RESOURCE_BUDGET,
    HostResourceSnapshot,
    RunResourceBudget,
    probe_host_resources,
    run_resource_budget,
)


@dataclass(frozen=True)
class AdmissionLimits:
    # Zero means resource-aware admission. Positive values are optional safety
    # ceilings, not the default capacity model.
    max_active_runs_global: int = 0
    max_active_runs_per_project: int = 0
    max_active_runs_per_session: int = 1


class AdmissionBlockedError(AssessmentOperationError):
    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            "capacity_blocked",
            message,
            details=details,
            status_code=409,
        )


class RuntimeV3AdmissionService:
    """Combine live host headroom with frozen per-Run reservations.

    Global and per-project counts are intentionally not the default mechanism.
    The Host resource snapshot provides the current VM/container capacity while
    active Runs reserve CPU, memory and workspace space from their selected
    execution profile. Positive count values remain optional operator ceilings;
    one WorkSession remains serialized as a state-consistency invariant.
    """

    _ACTIVE_STATUSES = frozenset(
        {
            RunStatus.PLANNED.value,
            RunStatus.RUNNING.value,
            RunStatus.PAUSED.value,
        }
    )

    def __init__(
        self,
        *,
        runtime_store: Any,
        limits: AdmissionLimits | None = None,
        limits_provider: Callable[[], AdmissionLimits] | None = None,
        workspace_directory: str | Path | None = None,
        resource_probe: Callable[[str], HostResourceSnapshot] | None = None,
        environment_profiles_provider: Callable[[], Any] | None = None,
    ) -> None:
        self.runtime_store = runtime_store
        self._fixed_limits = limits or AdmissionLimits()
        self._limits_provider = limits_provider
        self.workspace_directory = (
            Path(workspace_directory)
            if workspace_directory is not None
            else Path.cwd()
        )
        self._resource_probe = resource_probe or (
            lambda _profile: probe_host_resources(self.workspace_directory)
        )
        self._environment_profiles_provider = environment_profiles_provider
        self._profiles: dict[str, Any] | None = None
        self._start_lock = RLock()

    @property
    def limits(self) -> AdmissionLimits:
        if self._limits_provider is not None:
            return self._limits_provider()
        return self._fixed_limits

    @limits.setter
    def limits(self, value: AdmissionLimits) -> None:
        self._fixed_limits = value
        self._limits_provider = None

    def bind_limits_provider(
        self,
        provider: Callable[[], AdmissionLimits] | None,
    ) -> None:
        self._limits_provider = provider

    @contextmanager
    def hold_start(self):
        """Serialize capacity check and Run creation for one local operator."""

        with self._start_lock:
            yield

    def _profile_map(self) -> dict[str, Any]:
        if self._profiles is not None:
            return self._profiles
        if self._environment_profiles_provider is None:
            from netsec_execution_service import (
                load_runtime_v3_environment_profiles,
            )

            provider = load_runtime_v3_environment_profiles
        else:
            provider = self._environment_profiles_provider
        try:
            rows = provider()
        except Exception:  # noqa: BLE001 - admission degrades safely
            rows = ()
        self._profiles = {
            str(name): spec
            for name, spec in rows
            if str(name)
        }
        return self._profiles

    def _budget_for_profile(self, profile_name: str) -> RunResourceBudget:
        spec = self._profile_map().get(str(profile_name or ""))
        return run_resource_budget(spec) if spec is not None else DEFAULT_RUN_RESOURCE_BUDGET

    def _budget_for_metadata(
        self,
        metadata: Mapping[str, Any],
    ) -> RunResourceBudget:
        raw = metadata.get("resource_reservation")
        if isinstance(raw, Mapping):
            return run_resource_budget(raw)
        return self._budget_for_profile(
            str(metadata.get("environment_profile") or "")
        )

    def active_runs(self, *, exclude_run_id: str = "") -> tuple[dict[str, Any], ...]:
        active: list[dict[str, Any]] = []
        for row in self.runtime_store.runs_by_statuses(
            tuple(sorted(self._ACTIVE_STATUSES))
        ):
            status = str(row.get("status") or "")
            if status not in self._ACTIVE_STATUSES:
                continue
            run_id = str(row.get("run_id") or "")
            if exclude_run_id and run_id == exclude_run_id:
                continue
            try:
                task = self.runtime_store.task(run_id)
            except Exception:  # noqa: BLE001 - corrupt/incomplete rows stay excluded
                continue
            metadata = task.metadata if isinstance(task.metadata, Mapping) else {}
            budget = self._budget_for_metadata(metadata)
            active.append(
                {
                    "run_id": run_id,
                    "project_id": str(metadata.get("project_id") or ""),
                    "work_session_id": str(
                        metadata.get("work_session_id") or ""
                    ),
                    "environment_profile": str(
                        metadata.get("environment_profile") or ""
                    ),
                    "status": status,
                    **budget.as_dict(),
                }
            )
        active.sort(key=lambda item: item["run_id"])
        return tuple(active)

    @staticmethod
    def _reserved(active: tuple[dict[str, Any], ...]) -> RunResourceBudget:
        return RunResourceBudget(
            cpu_cores=round(
                sum(float(item.get("cpu_cores") or 0.0) for item in active),
                2,
            ),
            memory_mb=sum(int(item.get("memory_mb") or 0) for item in active),
            workspace_mb=sum(
                int(item.get("workspace_mb") or 0) for item in active
            ),
        )

    def snapshot(
        self,
        *,
        project_id: str = "",
        work_session_id: str = "",
        environment_profile: str = "",
        exclude_run_id: str = "",
    ) -> dict[str, Any]:
        active = self.active_runs(exclude_run_id=exclude_run_id)
        active_project = sum(
            1
            for item in active
            if project_id and item["project_id"] == project_id
        )
        active_session = sum(
            1
            for item in active
            if work_session_id
            and item["work_session_id"] == work_session_id
        )
        reserved = self._reserved(active)
        next_budget = self._budget_for_profile(environment_profile)
        resources = self._resource_probe(str(environment_profile or ""))
        resource_available = bool(resources.available)

        remaining_cpu = 0.0
        remaining_memory_mb = 0
        remaining_workspace_mb = 0
        resource_slots = 0
        if resource_available:
            remaining_cpu = max(
                0.0,
                round(
                    resources.cpu_cores * 0.90
                    - reserved.cpu_cores,
                    2,
                ),
            )
            usable_memory = resources.memory_total_mb * 0.80
            remaining_memory_mb = max(
                0,
                int(
                    min(
                        resources.memory_available_mb,
                        usable_memory - reserved.memory_mb,
                    )
                ),
            )
            usable_disk = resources.disk_total_mb * 0.90
            remaining_workspace_mb = max(
                0,
                int(
                    min(
                        resources.disk_free_mb,
                        usable_disk - reserved.workspace_mb,
                    )
                ),
            )
            resource_slots = min(
                math.floor(
                    remaining_cpu / max(0.01, next_budget.cpu_cores)
                ),
                remaining_memory_mb // max(1, next_budget.memory_mb),
                remaining_workspace_mb
                // max(1, next_budget.workspace_mb),
            )

        current_limits = self.limits
        hard_global = max(0, int(current_limits.max_active_runs_global))
        hard_project = max(0, int(current_limits.max_active_runs_per_project))
        hard_session = max(1, int(current_limits.max_active_runs_per_session))
        remaining_slots = resource_slots
        if hard_global:
            remaining_slots = min(
                remaining_slots,
                max(0, hard_global - len(active)),
            )
        if project_id and hard_project:
            remaining_slots = min(
                remaining_slots,
                max(0, hard_project - active_project),
            )

        blocked_scope = ""
        if work_session_id and active_session >= hard_session:
            blocked_scope = "session"
        elif project_id and hard_project and active_project >= hard_project:
            blocked_scope = "project"
        elif hard_global and len(active) >= hard_global:
            blocked_scope = "global"
        elif not resource_available:
            blocked_scope = "resources_unavailable"
        elif remaining_slots < 1:
            pressure = {
                "cpu": remaining_cpu / max(0.01, next_budget.cpu_cores),
                "memory": remaining_memory_mb
                / max(1, next_budget.memory_mb),
                "disk": remaining_workspace_mb
                / max(1, next_budget.workspace_mb),
            }
            blocked_scope = min(pressure, key=pressure.get)  # type: ignore[arg-type]

        resource_mode = (
            "unavailable"
            if not resource_available
            else "count_bounded"
            if hard_global or hard_project
            else "resource_aware"
        )
        return {
            "active_global": len(active),
            "active_project": active_project,
            "active_session": active_session,
            "active_runs": active,
            "limits": {
                "max_active_runs_global": hard_global,
                "max_active_runs_per_project": hard_project,
                "max_active_runs_per_session": hard_session,
            },
            "resource_mode": resource_mode,
            "resources": asdict(resources),
            "reserved": reserved.as_dict(),
            "next_run_budget": next_budget.as_dict(),
            "remaining_resources": {
                "cpu_cores": remaining_cpu,
                "memory_mb": remaining_memory_mb,
                "workspace_mb": remaining_workspace_mb,
            },
            "remaining_run_slots": max(0, remaining_slots),
            "can_start": not blocked_scope,
            "blocked_scope": blocked_scope,
            "environment_profile": str(environment_profile or ""),
        }

    def ensure_can_start(
        self,
        *,
        project_id: str,
        work_session_id: str = "",
        environment_profile: str = "",
        exclude_run_id: str = "",
    ) -> dict[str, Any]:
        snapshot = self.snapshot(
            project_id=project_id,
            work_session_id=work_session_id,
            environment_profile=environment_profile,
            exclude_run_id=exclude_run_id,
        )
        blocked_scope = str(snapshot.get("blocked_scope") or "")
        if blocked_scope:
            details = {
                **snapshot,
                "project_id": project_id,
                "work_session_id": work_session_id,
            }
            raise AdmissionBlockedError(
                "runtime capacity is full for the selected resources; "
                "wait for an existing run to finish or free resources",
                details=details,
            )
        return snapshot


__all__ = [
    "AdmissionBlockedError",
    "AdmissionLimits",
    "RuntimeV3AdmissionService",
]
