"""Catalog and project-policy validation for WorkSession delivery contracts."""

from __future__ import annotations

from typing import Any

from .runtime_v3_product_models import WorkSessionDeliveryContract
from .runtime_v3_resource_inventory import ResourceInventory
from .runtime_v3_run_resource_resolution import resolve_run_resources


def validate_work_session_delivery_contract(
    contract: WorkSessionDeliveryContract | None,
    *,
    catalog: Any,
    inventory: ResourceInventory,
    project_config: Any | None = None,
) -> None:
    if contract is None:
        return
    task_types = set(getattr(catalog, "task_types", ()) or ())
    if task_types and contract.task_type not in task_types:
        raise ValueError(
            f"task type is not registered in the runtime catalog: {contract.task_type}"
        )
    presets = {
        str(getattr(item, "preset_id", "")): item
        for item in (getattr(catalog, "presets", ()) or ())
    }
    if contract.preset_id:
        preset = presets.get(contract.preset_id)
        if preset is None:
            raise ValueError(
                f"preset is not registered in the runtime catalog: {contract.preset_id}"
            )
        target_contexts = {
            str(item)
            for item in (getattr(preset, "allowed_target_contexts", ()) or ())
        }
        continuity_modes = {
            str(item)
            for item in (getattr(preset, "allowed_continuity_modes", ()) or ())
        }
        if target_contexts and contract.target_context not in target_contexts:
            raise ValueError(
                f"preset {contract.preset_id} does not allow target context "
                f"{contract.target_context}"
            )
        if continuity_modes and contract.continuity_mode not in continuity_modes:
            raise ValueError(
                f"preset {contract.preset_id} does not allow continuity mode "
                f"{contract.continuity_mode}"
            )
    adapters = {
        str(getattr(item, "adapter_id", "")): item
        for item in (getattr(catalog, "adapters", ()) or ())
    }
    adapter = None
    if contract.adapter_id:
        adapter = adapters.get(contract.adapter_id)
        if adapter is None:
            raise ValueError(
                f"adapter is not registered in the runtime catalog: {contract.adapter_id}"
            )
        if not bool(getattr(adapter, "available", True)):
            detail = str(getattr(adapter, "error", "") or "adapter is unavailable")
            raise ValueError(
                f"adapter {contract.adapter_id} is unavailable: {detail}"
            )
        if contract.task_type and str(getattr(adapter, "task_type", "")) != contract.task_type:
            raise ValueError("adapter task type does not match the delivery contract")
    if contract.task_type in {"ctf", "benchmark"} and adapter is None:
        raise ValueError(f"{contract.task_type} delivery requires a registered adapter")
    adapter_has_evaluator = bool(getattr(adapter, "has_evaluator", False))
    if contract.evaluator_required and not adapter_has_evaluator:
        raise ValueError(
            "evaluator delivery requires a registered adapter with an evaluator"
        )
    if adapter_has_evaluator and not contract.evaluator_required:
        raise ValueError("adapters with an evaluator require evaluator delivery")
    environments = {
        str(getattr(item, "profile_id", ""))
        for item in (getattr(catalog, "environments", ()) or ())
    }
    if contract.environment_profile and contract.environment_profile not in environments:
        raise ValueError(
            "environment profile is not registered in the runtime catalog: "
            + contract.environment_profile
        )
    packs = {
        str(getattr(item, "pack_id", ""))
        for item in (getattr(catalog, "capability_packs", ()) or ())
    }
    unknown_packs = tuple(
        pack for pack in contract.capability_packs if pack not in packs
    )
    if unknown_packs:
        raise ValueError(
            "capability packs are not registered in the runtime catalog: "
            + ", ".join(unknown_packs)
        )
    if project_config is not None:
        resolve_run_resources(
            project_config.resource_policy,
            inventory,
            requested_capability_packs=contract.capability_packs,
            requested_environment_profile=contract.environment_profile,
            project_default_environment_profile=(
                project_config.default_environment_profile
            ),
        )
