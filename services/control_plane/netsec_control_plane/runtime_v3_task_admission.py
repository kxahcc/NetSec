"""Resolve declarative adapter profiles and installed task manifests for Runs."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from uuid import uuid4

from agent.runtime import DeclarativeTaskAdapter, build_domain_pack_registry
from netsec_execution_service import create_browser_driver, create_process_runner
from netsec_runtime_v3_contracts import TaskAdapterSpec, TaskManifestSpec, TaskSpec

from .runtime_v3_task_manifests import (
    InstalledTaskManifestRecord,
    TaskManifestRepository,
    effective_adapter_for_manifest,
    is_task_manifest_adapter,
)


def task_manifest_repository(manager: Any) -> TaskManifestRepository:
    return TaskManifestRepository(getattr(manager, "package_directory", None))


def attach_project_admission_resolver(manager: Any, resolver: Any) -> None:
    """Attach the product-owned resolver used by adapter preflight."""

    manager._project_admission_resolver = resolver  # noqa: SLF001


def adapter_spec_for_id(
    manager: Any,
    adapter_id: str,
) -> tuple[TaskAdapterSpec, InstalledTaskManifestRecord | None]:
    """Resolve one catalog adapter id into its immutable effective spec."""

    adapter_id = str(adapter_id or "").strip()
    if not adapter_id:
        raise ValueError("adapter_id is required")
    if is_task_manifest_adapter(adapter_id):
        repository = task_manifest_repository(manager)
        record = repository.get(adapter_id)
        if record is None:
            raise ValueError(
                f"installed task manifest is not available: {adapter_id}"
            )
        if record.error or record.manifest is None:
            raise ValueError(
                f"installed task manifest is invalid: {record.error or adapter_id}"
            )
        package_root = getattr(manager, "package_directory", None)
        if package_root is None:
            raise ValueError("task-package directory is not configured")
        package_directory = package_root / record.package_name
        if package_directory.is_symlink() or not package_directory.is_dir():
            raise ValueError(
                f"installed task package is not available: {record.package_name}"
            )
        effective = effective_adapter_for_manifest(
            manager.adapter_registry,
            record.manifest,
        )
        effective = effective.model_copy(
            update={
                "adapter_id": adapter_id,
                "metadata": {
                    **effective.metadata,
                    "adapter_profile_id": record.manifest.adapter_id,
                    "task_package": record.package_name,
                    "task_manifest_id": record.manifest.manifest_id,
                },
            }
        )
        return effective, record
    try:
        spec = manager.adapter_registry.spec(adapter_id)
    except KeyError as exc:
        raise ValueError(f"adapter is not registered: {adapter_id}") from exc
    if spec.binding_mode == "task_manifest":
        raise ValueError(
            f"adapter profile {adapter_id!r} requires an installed task manifest"
        )
    return spec, None


def validate_task_manifest(manager: Any, manifest: TaskManifestSpec) -> TaskAdapterSpec:
    profile = manager.adapter_registry.spec(manifest.adapter_id)
    if profile.binding_mode != "task_manifest":
        raise ValueError(
            f"adapter {manifest.adapter_id!r} does not accept task manifests"
        )
    return profile.bind_task_manifest(manifest)


def compile_adapter_task(
    manager: Any,
    *,
    adapter_id: str,
    task_id: str,
    objective: str,
) -> TaskSpec:
    spec, record = adapter_spec_for_id(manager, adapter_id)
    task = DeclarativeTaskAdapter(spec).compile_task(
        task_id=task_id,
        objective_override=str(objective or "").strip(),
    )
    metadata = {
        **task.metadata,
        "adapter_snapshot": spec.model_dump(mode="json"),
    }
    if record is not None and record.manifest is not None:
        metadata.update(
            {
                "task_package": record.package_name,
                "task_manifest_id": record.manifest.manifest_id,
                "task_instance_id": record.manifest.manifest_id,
                "adapter_profile_id": record.manifest.adapter_id,
            }
        )
    return task.model_copy(update={"metadata": metadata})


def frozen_adapter_spec(task: TaskSpec) -> TaskAdapterSpec | None:
    raw = task.metadata.get("adapter_snapshot")
    if isinstance(raw, Mapping):
        try:
            return TaskAdapterSpec.model_validate(raw)
        except ValueError:
            return None
    return None


def stored_adapter_evaluator(manager: Any, task: TaskSpec) -> Any:
    """Validate a stored adapter binding and return its frozen evaluator."""

    snapshot = frozen_adapter_spec(task)
    if snapshot is not None:
        if snapshot.task_type != task.task_type:
            raise ValueError("stored task type does not match adapter snapshot")
        if (
            snapshot.target
            and task.target
            and snapshot.target.rstrip("/") != task.target.rstrip("/")
        ):
            raise ValueError("stored target does not match adapter snapshot")
        return snapshot.evaluator
    if not task.adapter_id:
        return None
    spec, _record = adapter_spec_for_id(manager, task.adapter_id)
    compiled = DeclarativeTaskAdapter(spec).compile_task(
        task_id=task.task_id,
        objective_override=task.objective,
    )
    if compiled.task_type != task.task_type:
        raise ValueError("stored task type does not match adapter")
    if (
        compiled.target
        and task.target
        and compiled.target.rstrip("/") != task.target.rstrip("/")
    ):
        raise ValueError("stored target does not match adapter")
    return spec.evaluator


def preflight_adapter(
    manager: Any,
    *,
    project_id: str,
    adapter_id: str,
) -> dict[str, Any]:
    """Validate adapter, environment, packs, evaluator and managed target."""

    checks: list[dict[str, Any]] = []

    def add(name: str, passed: bool | None, message: str) -> None:
        checks.append(
            {
                "name": name,
                "status": "skipped" if passed is None else "passed" if passed else "failed",
                "message": message,
            }
        )

    try:
        spec, record = adapter_spec_for_id(manager, adapter_id)
        task = compile_adapter_task(
            manager,
            adapter_id=adapter_id,
            task_id=f"preflight-{uuid4().hex[:16]}",
            objective=spec.objective,
        )
    except Exception as exc:  # noqa: BLE001 - preflight reports structured failure
        add("adapter", False, f"{type(exc).__name__}: {exc}")
        return {
            "adapter_id": adapter_id,
            "task_type": "",
            "task_package": "",
            "manifest_id": "",
            "passed": False,
            "checks": checks,
        }

    add(
        "adapter",
        True,
        "task manifest and adapter profile resolved"
        if record is not None
        else "configured adapter resolved",
    )
    environment = None
    environment_ok = False
    admission: Mapping[str, Any] = {}
    resolver = getattr(manager, "_project_admission_resolver", None)
    if callable(resolver):
        try:
            admission = resolver(project_id, spec) or {}
        except Exception as exc:  # noqa: BLE001
            add(
                "environment",
                False,
                f"project admission resolution failed: {type(exc).__name__}: {exc}",
            )
        else:
            environment = admission.get("environment")
            environment_error = str(admission.get("environment_error") or "")
            environment_ok = environment is not None and not environment_error
            message = environment_error or (
                f"resolved {environment.environment_id}"
                if environment is not None
                else "project admission returned no execution environment"
            )
            if environment_ok and task.environment_id:
                environment_ok = environment.environment_id == task.environment_id
                if not environment_ok:
                    message = (
                        f"expected {task.environment_id}, "
                        f"got {environment.environment_id}"
                    )
            if environment_ok:
                runtime_issue = _environment_runtime_issue(
                    environment,
                    workspace=getattr(manager, "workspace_directory") / "_preflight",
                )
                if runtime_issue:
                    environment_ok = False
                    message = runtime_issue
            add("environment", environment_ok, message)
    else:
        try:
            environment = manager._environment_for_task(task=task)  # noqa: SLF001
            environment_ok = not task.environment_id or (
                environment.environment_id == task.environment_id
            )
            message = (
                f"resolved {environment.environment_id}"
                if environment_ok
                else f"expected {task.environment_id}, got {environment.environment_id}"
            )
            if environment_ok:
                runtime_issue = _environment_runtime_issue(
                    environment,
                    workspace=getattr(manager, "workspace_directory") / "_preflight",
                )
                if runtime_issue:
                    environment_ok = False
                    message = runtime_issue
            add("environment", environment_ok, message)
        except Exception as exc:  # noqa: BLE001
            add("environment", False, f"{type(exc).__name__}: {exc}")

    extra_packs = (
        tuple(manager._extra_pack_factory(None))  # noqa: SLF001
        if getattr(manager, "_extra_pack_factory", None) is not None
        else ()
    )
    try:
        registry = build_domain_pack_registry(
            workspace=getattr(manager, "workspace_directory") / "_preflight",
            extra_packs=extra_packs,
        )
        installed = set(registry.installed_pack_ids)
        requested = set(task.capability_packs)
        missing = sorted(requested - installed)
        environment_allowed = (
            set(environment.limits.get("allowed_packs") or ())
            if environment is not None and environment.limits.get("allowed_packs")
            else None
        )
        disallowed = (
            sorted(requested - environment_allowed)
            if environment_allowed is not None
            else []
        )
        project_error = str(admission.get("capability_pack_error") or "")
        packs_ok = not missing and not disallowed and not project_error
        messages: list[str] = []
        if project_error:
            messages.append(project_error)
        if missing:
            messages.append("missing packs: " + ",".join(missing))
        if disallowed:
            messages.append("not allowed by environment: " + ",".join(disallowed))
        add("capability_packs", packs_ok, "; ".join(messages) or "all requested packs available")
    except Exception as exc:  # noqa: BLE001
        add("capability_packs", False, f"{type(exc).__name__}: {exc}")

    scope_error = str(admission.get("target_scope_error") or "")
    if spec.target or scope_error:
        add(
            "target_scope",
            not scope_error,
            scope_error
            or (
                f"declared target {spec.target} is inside the project scope"
                if admission
                else "declared target exists but project scope was not supplied"
            ),
        )

    try:
        evaluator = manager.adapter_registry.evaluator_for_task(task)
        if evaluator is None:
            add("evaluator", None, "no external evaluator is required for this adapter")
        else:
            result = (
                evaluator.preflight()
                if hasattr(evaluator, "preflight")
                else {"passed": True, "errors": []}
            )
            add(
                "evaluator",
                bool(result.get("passed")),
                "official evaluator contract ready"
                if result.get("passed")
                else "; ".join(str(item) for item in result.get("errors") or ())
                or "evaluator configuration is not ready",
            )
    except Exception as exc:  # noqa: BLE001
        add("evaluator", False, f"{type(exc).__name__}: {exc}")

    prior_failure = any(item["status"] == "failed" for item in checks)
    if task.target_lifecycle.value == "ephemeral" and prior_failure:
        if not environment_ok:
            message = (
                "managed target was not provisioned because the execution "
                "environment is not ready"
            )
        elif scope_error:
            message = (
                "managed target was not provisioned because its target is "
                "outside project scope"
            )
        else:
            message = (
                "managed target was not provisioned because an earlier "
                "preflight check failed"
            )
        add("managed_target", False, message)
        add("cleanup", None, "no managed target was provisioned")
    elif task.target_lifecycle.value == "ephemeral" and environment is not None:
        run_id = f"preflight-{uuid4().hex[:16]}"
        try:
            materialized_task, _provisioned = manager.target_lifecycle.materialize(
                run_id,
                task,
                environment,
            )
            handle = materialized_task.metadata.get("target_lifecycle_handle") or {}
            add(
                "managed_target",
                bool(materialized_task.target and handle),
                f"healthy target {materialized_task.target}",
            )
        except Exception as exc:  # noqa: BLE001
            materialized_task = task
            add("managed_target", False, f"{type(exc).__name__}: {exc}")
        finally:
            proof = manager.target_lifecycle.dispose(
                run_id=run_id,
                task=materialized_task,
            )
            cleaned = bool(proof and proof.get("cleanup_verified") is True)
            add(
                "cleanup",
                cleaned,
                "target container/network absence verified"
                if cleaned
                else "target cleanup could not be verified",
            )
    else:
        add(
            "managed_target",
            None if task.target_lifecycle.value != "ephemeral" else False,
            "no platform-managed target required"
            if task.target_lifecycle.value != "ephemeral"
            else "environment resolution failed",
        )

    return {
        "adapter_id": spec.adapter_id,
        "task_type": spec.task_type,
        "task_package": record.package_name if record is not None else "",
        "manifest_id": (
            record.manifest.manifest_id
            if record is not None and record.manifest is not None
            else ""
        ),
        "passed": all(item["status"] != "failed" for item in checks),
        "checks": checks,
    }


def _environment_runtime_issue(environment: Any, *, workspace: Any) -> str:
    """Check local execution dependencies that are knowable without provisioning."""

    limits = getattr(environment, "limits", {}) or {}
    container = limits.get("container") if isinstance(limits, Mapping) else None
    if (
        getattr(getattr(environment, "kind", None), "value", "") == "container"
        and isinstance(container, Mapping)
        and str(container.get("mode") or "current").strip().lower() == "docker"
        and bool(getattr(environment, "supports_shell", False))
        and create_process_runner(environment, workspace=workspace) is None
    ):
        engine = str(container.get("engine") or "docker").strip() or "docker"
        return f"container engine or image is unavailable for {engine}"
    if (
        bool(getattr(environment, "supports_browser", False))
        and create_browser_driver(environment) is None
    ):
        return "browser runtime is unavailable for the selected execution environment"
    return ""


def adapter_catalog_rows(manager: Any, project_id: str = "") -> list[dict[str, Any]]:
    """Return runnable config adapters plus validated installed task manifests."""

    del project_id
    rows: list[dict[str, Any]] = []
    for spec in manager.adapter_registry.specs():
        if spec.binding_mode == "task_manifest":
            continue
        rows.append(
            {
                "adapter_id": spec.adapter_id,
                "version": spec.version,
                "task_type": spec.task_type,
                "objective": spec.objective,
                "target": spec.target,
                "capability_packs": spec.capability_packs,
                "has_evaluator": spec.evaluator is not None,
                "target_mode": spec.target_mode.value,
                "target_lifecycle": spec.target_lifecycle.value,
                "environment_id": spec.environment_id,
                "source": "config",
                "binding_mode": spec.binding_mode,
                "profile_id": "",
                "manifest_id": "",
                "title": "",
                "task_package": "",
                "available": True,
                "error": "",
            }
        )
    for record in task_manifest_repository(manager).list_records():
        manifest = record.manifest
        if manifest is None:
            continue
        try:
            effective, _record = adapter_spec_for_id(
                manager,
                record.installed_adapter_id,
            )
        except ValueError as exc:
            rows.append(
                {
                    "adapter_id": record.installed_adapter_id,
                    "version": "1",
                    "task_type": "",
                    "objective": manifest.objective,
                    "target": manifest.target,
                    "capability_packs": manifest.capability_packs,
                    "has_evaluator": False,
                    "target_mode": "dynamic",
                    "target_lifecycle": "persistent",
                    "environment_id": "",
                    "source": "task_package",
                    "binding_mode": "task_manifest",
                    "profile_id": manifest.adapter_id,
                    "manifest_id": manifest.manifest_id,
                    "title": manifest.title,
                    "task_package": record.package_name,
                    "available": False,
                    "error": str(exc),
                }
            )
            continue
        rows.append(
            {
                "adapter_id": effective.adapter_id,
                "version": effective.version,
                "task_type": effective.task_type,
                "objective": effective.objective,
                "target": effective.target,
                "capability_packs": effective.capability_packs,
                "has_evaluator": effective.evaluator is not None,
                "target_mode": effective.target_mode.value,
                "target_lifecycle": effective.target_lifecycle.value,
                "environment_id": effective.environment_id,
                "source": "task_package",
                "binding_mode": "task_manifest",
                "profile_id": manifest.adapter_id,
                "manifest_id": manifest.manifest_id,
                "title": manifest.title,
                "task_package": record.package_name,
                "available": True,
                "error": "",
            }
        )
    return rows


__all__ = [
    "adapter_catalog_rows",
    "adapter_spec_for_id",
    "attach_project_admission_resolver",
    "compile_adapter_task",
    "frozen_adapter_spec",
    "preflight_adapter",
    "stored_adapter_evaluator",
    "task_manifest_repository",
    "validate_task_manifest",
]
