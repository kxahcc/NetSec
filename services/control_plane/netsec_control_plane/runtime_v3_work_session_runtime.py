"""Versioned WorkSession to Runtime V3 Run launch semantics."""

from __future__ import annotations

from functools import partial
from .runtime_v3_product_models import (
    ProjectRunLaunchResponse,
    WorkSessionKind,
    WorkSessionRunCreateRequest,
)
from .runtime_v3_model_policy import validate_work_session_execution_defaults
from .runtime_v3_work_session_values import versioned_session_value


class RuntimeV3WorkSessionRuntimeMixin:
    def start_work_session_run(
        self,
        work_session_id: str,
        request: WorkSessionRunCreateRequest,
    ) -> ProjectRunLaunchResponse:
        if self._start_run is None:
            raise RuntimeError("runtime v3 run starter is not attached")
        session = self.product_store.get_work_session(work_session_id)
        if session.status.value == "archived":
            raise ValueError("archived work session cannot start new runs")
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
        session_defaults = session.execution_defaults
        validate_work_session_execution_defaults(
            session_defaults,
            project_config=config,
            inventory=self.inventory(),
            model_store=getattr(self, "model_config_store", None),
        )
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

        versioned_value = partial(versioned_session_value, professional)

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
        stored_packs = tuple(
            session_defaults.capability_packs
            or (contract.capability_packs if contract is not None else ())
        )
        capability_packs = tuple(request.capability_packs) or stored_packs
        if not capability_packs and session_defaults.allowed_capability_packs:
            capability_packs = tuple(session_defaults.allowed_capability_packs)
        if (
            session_defaults.allowed_capability_packs
            and not set(capability_packs) <= set(
                session_defaults.allowed_capability_packs
            )
        ):
            raise ValueError(
                "requested capability_packs exceed the session allowlist"
            )
        stored_scope_targets = tuple(
            str(item)
            for item in (session_meta.get("resource_scope_targets") or ())
            if str(item).strip()
        )
        max_steps = request.max_steps
        stored_max_steps = int(session_meta.get("max_steps") or 0)
        if "max_steps" not in request.model_fields_set:
            max_steps = int(
                session_defaults.max_steps
                or stored_max_steps
                or max_steps
            )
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
        continuity_mode = (
            request.continuity_mode
            or (contract.continuity_mode if contract is not None else "")
            or "single_run"
        )
        environment_profile = (
            request.environment_profile
            or session_defaults.environment_profile
            or (contract.environment_profile if contract is not None else "")
        )
        if (
            not environment_profile
            and session_defaults.allowed_environment_profiles
        ):
            environment_profile = session_defaults.allowed_environment_profiles[0]
        if (
            session_defaults.allowed_environment_profiles
            and environment_profile
            and environment_profile
            not in set(session_defaults.allowed_environment_profiles)
        ):
            raise ValueError(
                "requested environment_profile exceeds the session allowlist"
            )
        if request.operation_policy is not None and continuity_mode != "sustained":
            raise ValueError(
                "operation_policy requires continuity_mode=sustained"
            )
        launched = self._start_run(
            project_id=project_id,
            objective=objective,
            response_language=request.response_language,
            target=request.target.strip() or str(session_meta.get("target") or ""),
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
            environment_profile=environment_profile,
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
            target_context=(
                request.target_context
                or (contract.target_context if contract is not None else "")
                or "lab"
            ),
            continuity_mode=continuity_mode,
            operation_policy=request.operation_policy,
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
            model_route=request.model_route,
            reasoning_effort=request.reasoning_effort,
            memory_policy=request.memory_policy,
            session_execution_defaults=session_defaults,
            max_cost_usd=request.max_cost_usd,
            max_uncached_tokens=request.max_uncached_tokens,
            max_tool_calls=request.max_tool_calls,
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
