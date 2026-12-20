"""Versioned WorkSession to Runtime V3 Run launch semantics."""

from __future__ import annotations

from typing import Any

from .runtime_v3_product_models import (
    ProjectRunLaunchResponse,
    WorkSessionKind,
    WorkSessionRunCreateRequest,
)


def _has_value(value: Any) -> bool:
    return value not in (None, "", (), [])


class RuntimeV3WorkSessionRuntimeMixin:
    def start_work_session_run(
        self,
        work_session_id: str,
        request: WorkSessionRunCreateRequest,
    ) -> ProjectRunLaunchResponse:
        if self._start_run is None:
            raise RuntimeError("runtime v3 run starter is not attached")
        session = self.product_store.get_work_session(work_session_id)
        project_id = session.project_id or request.project_id.strip()
        if not project_id:
            raise ValueError("agent_chat run requires a confirmed project_id")
        if (
            session.project_id
            and request.project_id
            and request.project_id != session.project_id
        ):
            raise ValueError("work session belongs to a different project")
        _project, config = self.ensure_project(project_id)
        contract = session.delivery_contract
        self._validate_delivery_contract(contract, project_config=config)
        session_meta = dict(session.metadata or {})
        contract_meta = dict(contract.metadata) if contract is not None else {}
        if not session.project_id:
            session = self.product_store.bind_work_session_project(
                work_session_id,
                project_id,
                config_snapshot_id=config.config_snapshot_id,
                actor_id=request.actor_id,
            )
        professional = session.kind is WorkSessionKind.PROFESSIONAL_TASK

        def versioned_value(field: str, requested: Any, stored: Any) -> Any:
            if (
                professional
                and _has_value(requested)
                and _has_value(stored)
                and requested != stored
            ):
                raise ValueError(
                    f"professional_task {field} is versioned; "
                    "update the work session instead"
                )
            return requested if _has_value(requested) else stored

        def versioned_packs(
            requested: tuple[str, ...],
            stored: tuple[str, ...],
        ) -> tuple[str, ...]:
            if professional and requested and stored and set(requested) != set(stored):
                raise ValueError(
                    "professional_task capability_packs is versioned; "
                    "update the work session instead"
                )
            return requested or stored

        if professional:
            if (
                request.objective.strip()
                and request.objective.strip() != session.objective.strip()
            ):
                raise ValueError(
                    "professional_task objective is versioned; "
                    "update the work session instead"
                )
            objective = session.objective.strip()
        else:
            objective = request.objective.strip() or session.objective.strip()
        if not objective:
            raise ValueError("work session run requires an objective")
        stored_task_type = str(
            (contract.task_type if contract is not None else "")
            or contract_meta.get("task_type")
            or "general"
        )
        capability_packs = versioned_packs(
            request.capability_packs,
            contract.capability_packs if contract is not None else (),
        )
        stored_scope_targets = tuple(
            str(item)
            for item in (session_meta.get("resource_scope_targets") or ())
            if str(item).strip()
        )
        if (
            professional
            and request.resource_scope_targets
            and stored_scope_targets
            and set(request.resource_scope_targets) != set(stored_scope_targets)
        ):
            raise ValueError(
                "professional_task resource_scope_targets is versioned; "
                "update the work session instead"
            )
        max_steps = request.max_steps
        stored_max_steps = int(session_meta.get("max_steps") or 0)
        if professional and "max_steps" in request.model_fields_set:
            max_steps = int(
                versioned_value("max_steps", request.max_steps, stored_max_steps or None)
            )
        elif professional and stored_max_steps:
            max_steps = stored_max_steps
        metadata = {
            **session_meta,
            **contract_meta,
            **dict(request.metadata),
            "task_package": (
                contract.task_package
                if contract is not None and contract.task_package
                else str(
                    request.metadata.get("task_package")
                    or session_meta.get("task_package")
                    or ""
                )
            ),
        }
        material_ids = request.material_ids
        if material_ids is None and "material_ids" in session_meta:
            stored_material_ids = session_meta.get("material_ids")
            if isinstance(stored_material_ids, (list, tuple)):
                material_ids = tuple(str(item) for item in stored_material_ids if str(item).strip())
        material_service = getattr(self, "project_material_service", None)
        if material_service is not None and (
            material_ids is not None or material_service.list_materials(project_id)
        ):
            try:
                material_manifest = material_service.build_manifest(project_id, material_ids)
            except ValueError as exc:
                raise ValueError(str(exc)) from exc
            metadata["project_material_manifest"] = material_manifest
            metadata["project_material_ids"] = [
                str(item.get("material_id") or "")
                for item in material_manifest.get("materials", [])
                if isinstance(item, dict) and str(item.get("material_id") or "")
            ]
        admission = getattr(self, "admission_service", None)
        if admission is not None:
            admission.ensure_can_start(
                project_id=project_id,
                work_session_id=work_session_id,
                environment_profile=request.environment_profile or (contract.environment_profile if contract is not None else ""),
            )
        launched = self._start_run(
            project_id=project_id,
            objective=objective,
            target=versioned_value(
                "target",
                request.target.strip(),
                str(session_meta.get("target") or ""),
            ),
            task_type=versioned_value(
                "task_type",
                request.task_type.strip(),
                stored_task_type,
            ),
            scope_targets=(),
            resource_scope_targets=(
                request.resource_scope_targets or stored_scope_targets
            ),
            capability_packs=tuple(capability_packs or ()),
            environment_profile=versioned_value(
                "environment_profile",
                request.environment_profile,
                contract.environment_profile if contract is not None else "",
            ),
            adapter_id=versioned_value(
                "adapter_id",
                request.adapter_id,
                contract.adapter_id if contract is not None else "",
            ),
            agent_profile_id=versioned_value(
                "agent_profile_id",
                request.agent_profile_id,
                str(session_meta.get("agent_profile_id") or ""),
            ),
            agent_role=versioned_value(
                "agent_role",
                request.agent_role,
                str(session_meta.get("agent_role") or ""),
            ),
            preset_id=versioned_value(
                "preset_id",
                request.preset_id,
                contract.preset_id if contract is not None else "",
            ),
            target_context=versioned_value(
                "target_context",
                request.target_context,
                contract.target_context if contract is not None else "",
            )
            or "lab",
            continuity_mode=versioned_value(
                "continuity_mode",
                request.continuity_mode,
                contract.continuity_mode if contract is not None else "",
            )
            or "single_run",
            actor_id=request.actor_id,
            title=request.title.strip() or session.title or objective[:120],
            metadata=metadata,
            work_session_id=work_session_id,
            work_session_version=session.current_version,
            source_kind=session.kind.value,
            delivery_contract=(
                contract.model_dump(mode="json") if contract is not None else None
            ),
            max_steps=max_steps,
        )
        return ProjectRunLaunchResponse(
            project_id=project_id,
            work_session_id=work_session_id,
            work_session_version=session.current_version,
            config_snapshot_id=str(launched["config_snapshot_id"]),
            run_id=str(launched["run_id"]),
            operation_id=str(launched.get("operation_id") or ""),
            task_id=str(launched.get("task_id") or ""),
            capability_packs=tuple(launched.get("capability_packs") or ()),
            environment_profile=str(launched.get("environment_profile") or ""),
        )
