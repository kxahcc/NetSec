from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, get_args

from agent.runtime import (
    AdapterRegistry,
    AgentKernel,
    ArtifactStore,
    EvidenceLedger,
    EventStoreError,
    InMemoryApprovalGate,
    InProcessDelegationPort,
    LeaseConflict,
    McpToolAdapter,
    ModelProviderAdapter,
    PolicyEngine,
    RuntimeV3HarnessRegistry,
    RuntimeV3DomainAgentRegistry,
    RuntimeV3SQLiteStore,
    RuntimeV3ContextBuilder,
    RuntimeV3ViewModelProjector,
    ScopeEnvelope,
    TargetExecutionGate,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
    default_runtime_v3_harness_registry,
    default_runtime_v3_domain_agents,
    model_visible_capabilities,
)
from agent.runtime.sustained_operation import (
    OperationRunRecord,
    RuntimeV3OperationStore,
    SustainedOperationCoordinator,
    SustainedOperationPolicy,
    SustainedOperationSnapshot,
    SustainedOperationSpec,
)
from agent.kernel.live_context import (
    resolve_task_live_context_policy,
)
from agent.kernel.execution_limits import (
    remaining_timeout_seconds,
)
from netsec_runtime_v3_contracts import (
    AdapterTargetMode,
    CapabilityPreflightItem,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    OutcomeContract,
    OutcomeKind,
    RunEventType,
    RunStatus,
    TargetLifecycleMode,
    TaskSpec,
    TerminationReason,
    execution_environment_isolation_reason,
)
from netsec_execution_service import (
    create_browser_driver,
    create_process_runner,
    ephemeral_execution_boundary_reason,
    load_execution_environment,
    load_runtime_v3_environment_profiles,
)
from .runtime_v3_target_lifecycle import RuntimeV3TargetLifecycle, resolve_inventory_environment, resolve_task_environment
from .runtime_v3_run_validation import (
    merged_task_metadata as _merged_task_metadata,
    policy_resolution_metadata as _policy_resolution_metadata,
    validate_stored_run_request as _validate_stored_run_request,
)
from .runtime_v3_api_models import (
    RuntimeV3CatalogAdapter,
    RuntimeV3CatalogCapability,
    RuntimeV3CatalogEnvironment,
    RuntimeV3CatalogPack,
    RuntimeV3CatalogPreset,
    RuntimeV3CatalogResponse,
    RuntimeV3CatalogRole,
    RuntimeV3RunRequest,
)
from .runtime_v3_host_resources import run_resource_budget
from .runtime_v3_bundle import (
    RuntimeV3ExecutionBundle,
    authorize_adapter_scope as _authorize_adapter_scope,
    mcp_capability_id as _mcp_capability_id,
    mcp_effect_class as _mcp_effect_class,
    mcp_scope_type as _mcp_scope_type,
    mcp_target_argument as _mcp_target_argument,
    default_capability_packs as _default_capability_packs,
    spec_safe as _spec_safe,
    validate_adapter_task_contract as _validate_adapter_task_contract,
)
from .runtime_v3_model_runtime import OpenAICompatibleModelCall
from .runtime_v3_model_bindings import (
    freeze_model_binding as _freeze_model_binding,
    freeze_role_bindings as _freeze_role_bindings,
    optional_float as _optional_float,
    optional_positive_int as _optional_positive_int,
    primary_model_role as _primary_model_role,
    role_status as _role_status,
    status_value as _status_value,
)
from .runtime_v3_model_runtime_policy import resolve_frozen_run_model_runtime
from .runtime_v3_skill_registry import RuntimeV3SkillRegistryAdapter
from .runtime_v3_task_admission import (
    adapter_catalog_rows as _adapter_catalog_rows,
    adapter_spec_for_id as _adapter_spec_for_id,
    compile_adapter_task as _compile_adapter_task,
    preflight_adapter as _preflight_adapter,
    stored_adapter_evaluator as _stored_adapter_evaluator,
    validate_task_manifest as _validate_task_manifest,
)
from .runtime_v3_task_manifests import TASK_MANIFEST_FILENAME
from .runtime_v3_verification import ModelBackedJudge, ModelBackedOutcomeVerifier
from .runtime_v3_workspace_sync import (
    build_workspace_sync_runtime as _build_workspace_sync_runtime,
    stage_remote_workspace as _stage_remote_workspace,
)
from .runtime_v3_environment_registry import build_runtime_v3_environment_registry
from .runtime_v3_budget_policy import (
    budget_limits_for_role,
    build_execution_budget_ledger,
)


logger = logging.getLogger(__name__)
LEASE_TTL_SECONDS = 300
LEASE_RENEW_SECONDS = 60
LEASE_RENEW_RETRY_SECONDS = 10


@dataclass(frozen=True)
class RuntimeV3ExecutionSpec:
    run_id: str
    request: RuntimeV3RunRequest


@dataclass(frozen=True)
class RuntimeV3ExecutionOutcome:
    run_id: str
    status: RunStatus
    reason: TerminationReason
    turn_count: int
    evidence_count: int
    report_status: str
    answer: str = ""


def _allowed_pack_ids(
    environment: ExecutionEnvironmentSpec,
) -> tuple[str, ...] | None:
    if "allowed_packs" not in environment.limits:
        return None
    raw = environment.limits.get("allowed_packs")
    if not isinstance(raw, (list, tuple, set)):
        raise ValueError("environment allowed_packs must be a list")
    return tuple(
        dict.fromkeys(
            str(item).strip() for item in raw if str(item).strip()
        )
    )


def _metadata_str_tuple(
    metadata: Mapping[str, Any],
    key: str,
) -> tuple[str, ...] | None:
    if key not in metadata or metadata.get(key) is None:
        return None
    raw = metadata.get(key)
    if isinstance(raw, str):
        return (raw.strip(),) if raw.strip() else ()
    if not isinstance(raw, (list, tuple, set, frozenset)):
        raise ValueError(f"{key} must be a list of strings")
    return tuple(
        dict.fromkeys(
            str(item).strip() for item in raw if str(item).strip()
        )
    )


def _effective_allowed_pack_ids(
    task: TaskSpec,
    environment: ExecutionEnvironmentSpec,
) -> tuple[str, ...] | None:
    project_allowed = _metadata_str_tuple(
        task.metadata, "project_allowed_pack_ids"
    )
    environment_allowed = _allowed_pack_ids(environment)
    if project_allowed is None:
        return environment_allowed
    if environment_allowed is None:
        return project_allowed
    return tuple(
        sorted(set(project_allowed) & set(environment_allowed))
    )


class RuntimeV3RunManager:
    """Own background V3 execution for the default Web/API entrypoint."""

    def __init__(
        self,
        *,
        store: RuntimeV3SQLiteStore,
        artifact_directory: str | Path,
        workspace_directory: str | Path,
        package_directory: str | Path | None = None,
        project_materials_directory: str | Path | None = None,
        model_status_provider: Callable[[str], Any],
        model_route_status_provider: Callable[[Any, str], Any] | None = None,
        secret_provider: Callable[[], Mapping[str, str]],
        provider_factory: Callable[[Any], Any] | None = None,
        default_environment: ExecutionEnvironmentSpec | None = None,
        mcp_config_store: Any | None = None,
        mcp_tool_caller: Any | None = None,
        adapter_registry: AdapterRegistry | None = None,
        memory: Any | None = None,
        context_builder: Any | None = None,
        domain_agent_registry: RuntimeV3DomainAgentRegistry | None = None,
        harness_registry: RuntimeV3HarnessRegistry | None = None,
        skill_registry: Any | None = None,
        ephemeral_target_manager: Any | None = None,
    ) -> None:
        self.store = store
        self.artifact_directory = Path(artifact_directory)
        self.workspace_directory = Path(workspace_directory)
        package_value = (
            str(package_directory).strip()
            if package_directory is not None
            else ""
        )
        self.package_directory = Path(package_value) if package_value else None
        materials_value = (
            str(project_materials_directory).strip()
            if project_materials_directory is not None
            else ""
        )
        self.project_materials_directory = (
            Path(materials_value) if materials_value else None
        )
        self.model_status_provider = model_status_provider
        self.model_route_status_provider = model_route_status_provider
        self.secret_provider = secret_provider
        self.provider_factory = provider_factory
        self.default_environment = default_environment
        self.mcp_config_store = mcp_config_store
        self.mcp_tool_caller = mcp_tool_caller
        self.adapter_registry = adapter_registry or AdapterRegistry()
        self.memory = memory
        self.context_builder = context_builder
        self.domain_agent_registry = (
            domain_agent_registry or default_runtime_v3_domain_agents()
        )
        if harness_registry is not None:
            self.harness_registry = harness_registry
        else:
            default_harness = default_runtime_v3_harness_registry()
            self.harness_registry = RuntimeV3HarnessRegistry(
                presets=default_harness.presets,
                domain_agents=self.domain_agent_registry,
            )
        self.skill_registry_adapter = (
            RuntimeV3SkillRegistryAdapter(skill_registry)
            if skill_registry is not None
            else None
        )
        self.skill_registry = skill_registry
        self._threads: dict[str, threading.Thread] = {}
        self._runtimes: dict[str, ToolRuntime] = {}
        self._kernels: dict[str, AgentKernel] = {}
        self._bundle_factories: dict[str, Callable[..., RuntimeV3ExecutionBundle]] = {}
        self._controls: dict[str, str] = {}
        self._leases: dict[str, Any] = {}
        self._lease_stops: dict[str, threading.Event] = {}
        self._lease_owner = f"runtime-v3-{uuid.uuid4().hex}"
        self._supervisor_stop = threading.Event()
        self._supervisor_thread: threading.Thread | None = None
        self._terminal_observers: list[Callable[[str], None]] = []
        self._maintenance_callbacks: list[Callable[[], None]] = []
        self._lock = threading.RLock()
        self.target_execution_gate = TargetExecutionGate()
        self.target_lifecycle = RuntimeV3TargetLifecycle(ephemeral_target_manager)
        self.operation_store = RuntimeV3OperationStore(self.store.path)
        self._operation_coordinator = SustainedOperationCoordinator(
            operation_store=self.operation_store,
            run_store=self.store,
            executor=self,
            owner_id=f"{self._lease_owner}-operations",
            lease_ttl_seconds=LEASE_TTL_SECONDS,
        )
        self._operation_bundle_factories: dict[
            str,
            Callable[[TaskSpec, RuntimeV3RunRequest], RuntimeV3ExecutionBundle],
        ] = {}
        self._operation_finished_callbacks: dict[
            str, Callable[[RuntimeV3ExecutionOutcome], None]
        ] = {}
        self._extra_pack_factory: Callable[[TaskSpec | None], tuple[Any, ...]] | None = None

    def new_run_id(self) -> str:
        return f"v3-{uuid.uuid4().hex}"

    def attach_extra_pack_factory(
        self,
        factory: Callable[[TaskSpec | None], tuple[Any, ...]] | None,
    ) -> None:
        self._extra_pack_factory = factory

    def capability_preflight(self, environment_profile: str = "") -> tuple[CapabilityPreflightItem, ...]:
        """Resolve dependency availability for the installed catalog inventory."""

        environment = resolve_inventory_environment(self.default_environment, environment_profile)
        workspace = (self.workspace_directory / "_catalog").resolve()
        process_runner = create_process_runner(environment, workspace=workspace)
        browser_driver = create_browser_driver(
            environment,
            process_runner=process_runner,
        )
        extra_packs = (
            tuple(self._extra_pack_factory(None))
            if self._extra_pack_factory is not None
            else ()
        )
        skill_adapter = self._skill_adapter_for_metadata(
            {"project_id": "catalog"}
        )
        registry = build_runtime_v3_environment_registry(
            workspace=workspace,
            process_runner=process_runner,
            environment=environment,
            browser_driver=browser_driver,
            external_tools=tuple(provider(None)) if (provider := getattr(self, "_external_tool_provider", None)) else (),
            extra_packs=extra_packs,
            skill_search_handler=(
                skill_adapter.agent_handler()
                if skill_adapter is not None
                else None
            ),
        )
        try:
            task = TaskSpec(
                task_id="catalog-capability-preflight",
                objective="Resolve installed runtime capability availability.",
                task_type="general",
                metadata={"project_id": "catalog"},
                capability_packs=tuple(registry.installed_pack_ids),
            )
            preflight = registry.preflight(task, environment)
        finally:
            registry.cleanup_runtime()
            if browser_driver is not None:
                browser_driver.close_all()
        return preflight

    def catalog(
        self,
        *,
        project_id: str = "",
    ) -> RuntimeV3CatalogResponse:
        environment = self.default_environment or load_execution_environment()
        extra_packs = (
            tuple(self._extra_pack_factory(None))
            if self._extra_pack_factory is not None
            else ()
        )
        registry = build_domain_pack_registry(
            workspace=(self.workspace_directory / "_catalog").resolve(),
            mcp_tools=self._mcp_tools(),
            extra_packs=extra_packs,
            external_tools=tuple(provider(None)) if (provider := getattr(self, "_external_tool_provider", None)) else (),
        )
        allowed = set(registry.installed_pack_ids)
        pack_rows = []
        for raw_pack in registry.installed_pack_manifests:
            pack_id = str(raw_pack.get("pack_id") or "")
            if pack_id not in allowed:
                continue
            pack_rows.append(
                RuntimeV3CatalogPack(
                    pack_id=pack_id,
                    description=str(raw_pack.get("description") or ""),
                    domains=tuple(raw_pack.get("domains") or ()),
                    dependencies=tuple(raw_pack.get("dependencies") or ()),
                    capabilities=tuple(
                        RuntimeV3CatalogCapability(
                            capability_id=str(item.get("capability_id") or ""),
                            description=str(item.get("description") or ""),
                            domains=tuple(item.get("domains") or ()),
                            output_kinds=tuple(item.get("output_kinds") or ()),
                            scope_type=str(item.get("scope_type") or ""),
                            effect_class=str(item.get("effect_class") or ""),
                            risk=str(item.get("risk") or ""),
                            provider_chain=tuple(
                                str(provider)
                                for provider in item.get("provider_chain") or ()
                            ),
                            model_hidden=bool(
                                (item.get("metadata") or {}).get("model_hidden")
                            ),
                            external_cli=bool(
                                (item.get("metadata") or {}).get("external_cli") is True
                            ),
                        )
                        for item in raw_pack.get("capabilities") or ()
                        if isinstance(item, Mapping)
                    ),
                )
            )
        builtin_capabilities = tuple(
            RuntimeV3CatalogCapability(
                capability_id=item.capability_id,
                description=item.description,
                domains=item.domains,
                output_kinds=item.output_kinds,
                scope_type=item.scope_type,
                effect_class=item.effect_class.value,
                risk=item.risk,
                provider_chain=tuple(
                    provider.value for provider in item.provider_chain
                ),
                model_hidden=item.metadata.get("model_hidden") is True,
            )
            for item in registry.builtin_capability_descriptors
        )
        surfaces_by_role = {
            surface.profile.role: surface
            for surface in self.domain_agent_registry.surfaces
        }
        roles = tuple(
            RuntimeV3CatalogRole(
                role=item.role,
                profile_id=item.profile_id,
                domains=item.domains,
                task_types=item.task_types,
                summary=item.summary,
                skills=item.skills,
                delegation_enabled=bool(
                    surfaces_by_role[item.role]
                    .profile.delegation_policy.enabled
                ),
            )
            for item in self.domain_agent_registry.role_catalog()
            if item.role in surfaces_by_role
        )
        presets = tuple(
            RuntimeV3CatalogPreset(
                preset_id=preset.preset_id,
                version=preset.version,
                title=preset.title,
                summary=preset.summary,
                allowed_target_contexts=tuple(
                    item.value for item in preset.allowed_target_contexts
                ),
                allowed_continuity_modes=tuple(
                    item.value for item in preset.allowed_continuity_modes
                ),
                delegation_enabled=preset.delegation_policy.enabled,
            )
            for preset in sorted(
                self.harness_registry.presets.presets,
                key=lambda item: item.preset_id,
            )
        )
        configured_profiles = load_runtime_v3_environment_profiles()
        environments = tuple(
            RuntimeV3CatalogEnvironment(
                profile_id=name,
                environment_id=spec.environment_id,
                kind=spec.kind.value,
                network_policy=spec.network_policy,
                filesystem_policy=spec.filesystem_policy,
                supports_shell=spec.supports_shell,
                supports_browser=spec.supports_browser,
                supports_binary_execution=spec.supports_binary_execution,
                supports_long_running_process=spec.supports_long_running_process,
                supports_persistent_workspace=spec.supports_persistent_workspace,
                allowed_packs=tuple(
                    str(item)
                    for item in spec.limits.get("allowed_packs") or ()
                ),
            )
            for name, spec in configured_profiles
        )
        default_profile = ""
        for name, spec in configured_profiles:
            if spec.environment_id == environment.environment_id:
                default_profile = name
                break
        adapters = tuple(
            RuntimeV3CatalogAdapter(**row)
            for row in _adapter_catalog_rows(self, project_id=project_id)
        )
        task_types = tuple(
            str(item)
            for item in get_args(
                TaskSpec.model_fields["task_type"].annotation
            )
        )
        default_preset_id = (
            "assessment"
            if any(item.preset_id == "assessment" for item in presets)
            else presets[0].preset_id
            if presets
            else ""
        )
        return RuntimeV3CatalogResponse(
            task_types=task_types,
            roles=roles,
            presets=presets,
            builtin_capabilities=builtin_capabilities,
            capability_packs=tuple(pack_rows),
            environments=environments,
            adapters=adapters,
            default_preset_id=default_preset_id,
            default_target_context="lab",
            default_continuity_mode="single_run",
            default_delivery_mode="report",
            default_capability_packs=tuple(_default_capability_packs()),
            default_environment_profile=default_profile,
            default_task_type="general",
            default_max_steps=96,
            max_steps_limit=10000,
            task_package_enabled=self.package_directory is not None,
        )

    def validate_task_manifest(self, manifest: Any) -> Any:
        return _validate_task_manifest(self, manifest)

    def preflight_adapter(self, project_id: str, adapter_id: str) -> dict[str, Any]:
        return _preflight_adapter(
            self,
            project_id=project_id,
            adapter_id=adapter_id,
        )

    def _effective_context_builder(self):
        builder = self.context_builder or RuntimeV3ContextBuilder()
        binder = getattr(builder, "with_role_catalog", None)
        if callable(binder):
            return binder(self.domain_agent_registry.role_catalog())
        return builder

    def start_sustained(
        self,
        request: RuntimeV3RunRequest,
        *,
        operation_id: str = "",
        project_id: str = "",
        work_session_id: str = "",
        policy: SustainedOperationPolicy | None = None,
        bundle_factory: Callable[
            [TaskSpec, RuntimeV3RunRequest], RuntimeV3ExecutionBundle
        ]
        | None = None,
        on_finished: Callable[[RuntimeV3ExecutionOutcome], None] | None = None,
    ) -> SustainedOperationSnapshot:
        if request.continuity_mode != "sustained":
            raise ValueError(
                "sustained operation requires continuity_mode=sustained"
            )
        effective_id = operation_id or f"operation-{uuid.uuid4().hex}"
        project = project_id or request.project_id or effective_id
        work_session = (
            work_session_id
            or str(request.metadata.get("work_session_id") or "")
            or effective_id
        )
        # Preflight the first bounded run before persisting an Operation.  A
        # bad adapter/profile/environment must fail the launch, not leave a
        # waiting Operation whose first run silently failed to start.
        first_request = request.model_copy(
            update={
                "metadata": {
                    **request.metadata,
                    "project_id": project,
                    "work_session_id": work_session,
                    "sustained_operation_id": effective_id,
                    "sustained_run_sequence": 1,
                }
            }
        )
        self._task_for(f"{effective_id}-run-001", first_request)
        self.operation_store.create(
            SustainedOperationSpec(
                operation_id=effective_id,
                project_id=project,
                work_session_id=work_session,
                objective=request.objective,
                run_template=request.model_dump(mode="json"),
                policy=policy or SustainedOperationPolicy(),
                metadata=dict(request.metadata),
            )
        )
        if bundle_factory is not None:
            self._operation_bundle_factories[effective_id] = bundle_factory
        if on_finished is not None:
            self._operation_finished_callbacks[effective_id] = on_finished
        self._operation_coordinator.tick()
        return self.operation_store.snapshot(effective_id)

    def sustained_operation(self, operation_id: str) -> SustainedOperationSnapshot:
        return self.operation_store.snapshot(operation_id)

    def list_sustained_operations(
        self,
        *,
        include_terminal: bool = False,
    ) -> tuple[SustainedOperationSnapshot, ...]:
        return self.operation_store.list_operations(
            include_terminal=include_terminal
        )

    def tick_sustained_operations(self) -> tuple[SustainedOperationSnapshot, ...]:
        return self._operation_coordinator.tick()

    def signal_sustained_operation(
        self,
        operation_id: str,
        signal: str,
    ) -> SustainedOperationSnapshot:
        return self._operation_coordinator.signal(operation_id, signal)

    def pause_sustained_operation(
        self,
        operation_id: str,
        *,
        reason: str = "operator_request",
    ) -> SustainedOperationSnapshot:
        return self._operation_coordinator.pause(operation_id, reason=reason)

    def resume_sustained_operation(
        self,
        operation_id: str,
        *,
        max_total_steps: int | None = None,
    ) -> SustainedOperationSnapshot:
        return self._operation_coordinator.resume(
            operation_id,
            max_total_steps=max_total_steps,
        )

    def cancel_sustained_operation(
        self,
        operation_id: str,
        *,
        reason: str = "operator_cancel",
    ) -> SustainedOperationSnapshot:
        return self._operation_coordinator.cancel(operation_id, reason=reason)

    def start_sustained_run(
        self,
        operation: SustainedOperationSnapshot,
        run: OperationRunRecord,
    ) -> None:
        request = self._request_from_operation(operation, run)
        start_kwargs = {
            "run_id": run.run_id,
            "on_finished": self._operation_finished_callbacks.get(
                operation.spec.operation_id
            ),
            "bundle_factory": self._operation_bundle_factories.get(
                operation.spec.operation_id
            ),
        }
        admission = getattr(self, "_admission_service", None)
        if admission is None:
            self.start(request, **start_kwargs)
            return
        with admission.hold_start():
            admission.ensure_can_start(
                project_id=request.project_id
                or str(request.metadata.get("project_id") or ""),
                work_session_id=str(
                    request.metadata.get("work_session_id") or ""
                ),
                environment_profile=request.environment_profile,
                exclude_run_id=run.run_id,
            )
            self.start(request, **start_kwargs)

    def attach_admission_service(self, admission_service: Any) -> None:
        self._admission_service = admission_service

    def resume_sustained_run(
        self,
        operation: SustainedOperationSnapshot,
        run: OperationRunRecord,
        reason: str,
    ) -> None:
        self.resume(
            run.run_id,
            reason=reason,
            on_finished=self._operation_finished_callbacks.get(
                operation.spec.operation_id
            ),
        )

    def pause_sustained_run(
        self,
        operation: SustainedOperationSnapshot,
        run: OperationRunRecord,
        reason: str,
    ) -> None:
        del operation, reason
        self.pause(run.run_id)

    def cancel_sustained_run(
        self,
        operation: SustainedOperationSnapshot,
        run: OperationRunRecord,
        reason: str,
    ) -> None:
        del operation
        self.cancel(run.run_id, reason=reason)

    def _acquire_lease(self, run_id: str) -> None:
        lease = self.store.acquire_lease(
            run_id,
            self._lease_owner,
            ttl_seconds=LEASE_TTL_SECONDS,
        )
        stop = threading.Event()
        with self._lock:
            self._leases[run_id] = lease
            self._lease_stops[run_id] = stop

        def renew() -> None:
            while not stop.wait(LEASE_RENEW_SECONDS):
                while not stop.is_set():
                    try:
                        renewed = self.store.acquire_lease(
                            run_id,
                            self._lease_owner,
                            ttl_seconds=LEASE_TTL_SECONDS,
                        )
                    except LeaseConflict:
                        logger.exception(
                            "runtime v3 lease was taken over for %s",
                            run_id,
                        )
                        with self._lock:
                            self._controls[run_id] = "cancel"
                        return
                    except Exception:  # noqa: BLE001 - retry inside lease window
                        logger.exception(
                            "runtime v3 lease renewal failed for %s; retrying",
                            run_id,
                        )
                        if stop.wait(LEASE_RENEW_RETRY_SECONDS):
                            return
                        continue
                    with self._lock:
                        stopping = stop.is_set()
                        if not stopping:
                            self._leases[run_id] = renewed
                    if stopping:
                        try:
                            self.store.release_lease(renewed)
                        except Exception:  # noqa: BLE001 - stopping cleanup
                            pass
                        return
                    break

        threading.Thread(
            target=renew,
            name=f"runtime-v3-lease-{run_id}",
            daemon=True,
        ).start()

    def _release_lease(self, run_id: str) -> None:
        with self._lock:
            stop = self._lease_stops.pop(run_id, None)
            lease = self._leases.pop(run_id, None)
        if stop is not None:
            stop.set()
        if lease is not None:
            try:
                self.store.release_lease(lease)
            except Exception:
                pass

    def validate_request(self, run_id: str, request: RuntimeV3RunRequest) -> None:
        """Validate a new run request without creating durable state."""

        self._task_for(run_id, request)

    def start(
        self,
        request: RuntimeV3RunRequest,
        *,
        run_id: str = "",
        on_finished: Callable[[RuntimeV3ExecutionOutcome], None] | None = None,
        bundle_factory: Callable[[TaskSpec, RuntimeV3RunRequest], RuntimeV3ExecutionBundle]
        | None = None,
    ) -> str:
        effective_id = run_id or self.new_run_id()
        task = self._task_for(effective_id, request)
        environment = self._environment_for_task(task=task, request=request)
        task, target_provisioned = self.target_lifecycle.materialize(
            effective_id, task, environment
        )
        try:
            self.store.create_run(effective_id, task)
            self.target_lifecycle.record_provisioned(self.store, effective_id, task)
            self._acquire_lease(effective_id)
        except Exception as exc:
            if target_provisioned:
                self.target_lifecycle.dispose_after_setup_failure(
                    self.store, effective_id, task, exc
                )
            raise
        with self._lock:
            if effective_id in self._threads:
                raise ValueError(f"runtime v3 run already active: {effective_id}")
            if bundle_factory is not None:
                self._bundle_factories[effective_id] = bundle_factory
        with self._lock:
            thread = threading.Thread(
                target=self._execute,
                kwargs={
                    "spec": RuntimeV3ExecutionSpec(effective_id, request),
                    "task": task,
                    "on_finished": on_finished,
                    "bundle_factory": bundle_factory,
                },
                name=f"runtime-v3-{effective_id}",
                daemon=True,
            )
            self._threads[effective_id] = thread
            thread.start()
        return effective_id

    def run_sync(
        self,
        request: RuntimeV3RunRequest,
        *,
        run_id: str = "",
        bundle_factory: Callable[[TaskSpec, RuntimeV3RunRequest], RuntimeV3ExecutionBundle]
        | None = None,
    ) -> RuntimeV3ExecutionOutcome:
        effective_id = run_id or self.new_run_id()
        task = self._task_for(effective_id, request)
        environment = self._environment_for_task(task=task, request=request)
        task, target_provisioned = self.target_lifecycle.materialize(
            effective_id, task, environment
        )
        try:
            self.store.create_run(effective_id, task)
            self.target_lifecycle.record_provisioned(self.store, effective_id, task)
            self._acquire_lease(effective_id)
        except Exception as exc:
            if target_provisioned:
                self.target_lifecycle.dispose_after_setup_failure(
                    self.store, effective_id, task, exc
                )
            raise
        return self._execute(
            RuntimeV3ExecutionSpec(effective_id, request),
            task=task,
            on_finished=None,
            bundle_factory=bundle_factory,
        )

    def decide_approval(self, run_id: str, approval_id: str, *, approved: bool) -> Any:
        with self._lock:
            active_thread = run_id in self._threads
            kernel = self._kernels.get(run_id) if active_thread else None
        leased_for_decision = False
        if kernel is None:
            request = self._request_from_stored_task(run_id)
            task = self.store.task(run_id)
            builder = self._bundle_factories.get(run_id) or self._production_bundle
            bundle = builder(task, request)
            with self._lock:
                current_lease = self._leases.get(run_id) if active_thread else None
            if current_lease is None:
                current_lease = self.store.acquire_lease(
                    run_id,
                    self._lease_owner,
                    ttl_seconds=300,
                )
                leased_for_decision = True
                with self._lock:
                    self._leases[run_id] = current_lease
            kernel = AgentKernel(
                model=bundle.model,
                tools=bundle.tools,
                capabilities=bundle.capabilities,
                verifier=bundle.verifier,
                judge=bundle.judge,
                evaluator=bundle.evaluator,
                delegation_port=bundle.delegation_port,
                evidence_ledger=bundle.evidence_ledger,
                event_store=self.store,
                max_steps=request.max_steps,
                memory=self.memory,
                context_builder=self._effective_context_builder(),
                lease=current_lease,
                execution_budget=bundle.execution_budget,
            )
            with self._lock:
                self._kernels[run_id] = kernel
        try:
            decision = kernel.decide_approval(
                run_id, approval_id, approved=approved
            )
            try:
                self._operation_coordinator.signal_run(
                    run_id,
                    "approval_decided",
                )
            except Exception:
                logger.exception(
                    "failed to propagate durable approval signal into operation"
                )
            return decision
        finally:
            if leased_for_decision:
                self._release_lease(run_id)
                with self._lock:
                    self._kernels.pop(run_id, None)

    def pause(self, run_id: str) -> Any:
        summary = RuntimeV3ViewModelProjector().project(run_id, self.store).summary
        if summary.status in {RunStatus.SUCCEEDED, RunStatus.FAILED, RunStatus.CANCELLED}:
            return summary
        with self._lock:
            self._controls[run_id] = "pause"
            thread = self._threads.get(run_id)
        if thread is not None:
            thread.join(timeout=10)
        return RuntimeV3ViewModelProjector().project(run_id, self.store).summary

    def resume(
        self,
        run_id: str,
        *,
        reason: str = "operator_request",
        max_steps: int | None = None,
        max_cost_usd: float | None = None,
        max_uncached_tokens: int | None = None,
        max_tool_calls: int | None = None,
        max_total_tokens: int | None = None,
        on_finished: Callable[[RuntimeV3ExecutionOutcome], None] | None = None,
    ) -> Any:
        summary = RuntimeV3ViewModelProjector().project(run_id, self.store).summary
        terminal_reason = str(summary.terminal_reason or "")
        with self._lock:
            active_in_process = run_id in self._threads
        orphaned_running = summary.status == RunStatus.RUNNING and not active_in_process
        resumable_failure = summary.status == RunStatus.FAILED and terminal_reason in {
            TerminationReason.PROVIDER_FAILED.value,
            TerminationReason.MODEL_PROTOCOL_FAILED.value,
            TerminationReason.PLATFORM_FAILED.value,
        }
        budget_exhausted = (
            summary.status == RunStatus.PARTIAL
            and terminal_reason == TerminationReason.BUDGET_EXHAUSTED.value
        )
        if (
            summary.status != RunStatus.PAUSED
            and not orphaned_running
            and not resumable_failure
            and not budget_exhausted
        ):
            raise ValueError(
                f"run {run_id} is not resumable from status {summary.status.value}"
            )
        budget_extension_requested = any(
            value is not None
            for value in (
                max_steps,
                max_cost_usd,
                max_uncached_tokens,
                max_tool_calls,
                max_total_tokens,
            )
        )
        if budget_exhausted and not budget_extension_requested:
            raise ValueError(
                "budget-exhausted run requires an explicit higher budget ceiling"
            )
        task = self.store.task(run_id)
        current_max_steps = int(task.metadata.get("max_steps") or 96)
        # Validate adapter/environment/task closure before touching the frozen
        # budget manifest or reopening terminal state.
        self._task_for(run_id, self._request_from_stored_task(run_id))
        with self._lock:
            if run_id in self._threads:
                raise ValueError(f"run {run_id} is already active")
            self._controls.pop(run_id, None)
        request = self._request_from_stored_task(run_id)
        previous_generation = self._task_target_generation(task)
        prepared_task = task
        rebound_target = False
        if task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
            allow_reprovision = self._verified_ephemeral_target_disposal(
                run_id,
                task,
            )
            environment = self._environment_for_task(task=task, request=request)
            try:
                prepared_task, _ = self.target_lifecycle.materialize(
                    run_id,
                    task,
                    environment,
                    allow_reprovision=allow_reprovision,
                )
            except Exception as exc:
                if orphaned_running:
                    self._record_failed_resume(
                        run_id,
                        task,
                        exc,
                        dispose_target=False,
                    )
                raise
            rebound_target = (
                self._task_target_generation(prepared_task)
                > previous_generation
            )
        budget_extension: dict[str, Any] | None = None
        if budget_extension_requested:
            try:
                extended_task = self.store.extend_run_budget(
                    run_id,
                    max_steps=max_steps,
                    max_cost_usd=max_cost_usd,
                    max_uncached_tokens=max_uncached_tokens,
                    max_tool_calls=max_tool_calls,
                    max_total_tokens=max_total_tokens,
                )
            except Exception:
                if rebound_target:
                    self._dispose_unstarted_resume_target(
                        run_id,
                        prepared_task,
                        record_event=False,
                    )
                raise
            history = extended_task.metadata.get("budget_extensions")
            if isinstance(history, list) and history and isinstance(history[-1], Mapping):
                budget_extension = dict(history[-1])
            if rebound_target:
                prepared_metadata = dict(prepared_task.metadata)
                prepared_task = extended_task.model_copy(
                    update={
                        "target": prepared_task.target,
                        "metadata": {
                            **extended_task.metadata,
                            "scope_targets": list(
                                prepared_metadata.get("scope_targets") or ()
                            ),
                            "target_lifecycle_handle": dict(
                                prepared_metadata.get(
                                    "target_lifecycle_handle"
                                )
                                or {}
                            ),
                            **(
                                {
                                    "environment": prepared_metadata[
                                        "environment"
                                    ]
                                }
                                if "environment" in prepared_metadata
                                else {}
                            ),
                        },
                    }
                )
            else:
                prepared_task = extended_task
        task = prepared_task
        if not orphaned_running:
            events = self.store.events(run_id)
            cursor = events[-1].sequence if events else 0
            try:
                self.store.append_event(
                    run_id,
                    RunEventType.RUN_RESUMED,
                    {
                        "event_cursor": cursor,
                        "previous_terminal_reason": terminal_reason,
                        "resume_reason": reason[:800],
                        "max_steps": int(task.metadata.get("max_steps") or 96),
                        "revised_from_max_steps": current_max_steps,
                        "budget_extension": budget_extension,
                    },
                    actor="operator",
                    idempotency_key=f"operator-resume:{run_id}:{cursor}",
                )
            except Exception:
                if rebound_target:
                    self._dispose_unstarted_resume_target(run_id, task)
                raise
        if rebound_target:
            try:
                task = self.store.rebind_run_ephemeral_target(run_id, task)
                self.target_lifecycle.record_provisioned(
                    self.store,
                    run_id,
                    task,
                )
            except Exception as exc:
                self._record_failed_resume(
                    run_id,
                    task,
                    exc,
                    dispose_target=True,
                )
                raise
        request = self._request_from_stored_task(run_id)
        start_kwargs: dict[str, Any] = {
            "run_id": run_id,
            "bundle_factory": self._bundle_factories.get(run_id),
        }
        if on_finished is not None:
            start_kwargs["on_finished"] = on_finished
        try:
            self.start(request, **start_kwargs)
        except Exception as exc:
            with self._lock:
                active = run_id in self._threads
            if not active:
                self._record_failed_resume(
                    run_id,
                    task,
                    exc,
                    dispose_target=(
                        task.target_lifecycle
                        is TargetLifecycleMode.EPHEMERAL
                    ),
                )
            raise
        return RuntimeV3ViewModelProjector().project(run_id, self.store).summary

    @staticmethod
    def _task_target_generation(task: TaskSpec) -> int:
        raw = task.metadata.get("target_lifecycle_handle")
        if not isinstance(raw, Mapping):
            return 1
        try:
            return max(1, int(raw.get("generation") or 1))
        except (TypeError, ValueError):
            return 1

    def _verified_ephemeral_target_disposal(
        self,
        run_id: str,
        task: TaskSpec,
    ) -> bool:
        if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
            return False
        latest = None
        for event in reversed(self.store.events(run_id)):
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
        return disposed_generation >= self._task_target_generation(task)

    def _dispose_unstarted_resume_target(
        self,
        run_id: str,
        task: TaskSpec,
        *,
        record_event: bool = True,
    ) -> None:
        if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
            return
        try:
            proof = self.target_lifecycle.dispose(run_id=run_id, task=task)
            if proof is not None and record_event:
                self.target_lifecycle.record_disposed(
                    self.store,
                    run_id,
                    proof,
                )
        except Exception:  # noqa: BLE001 - preserve the original resume failure
            logger.exception("failed to dispose unstarted resume target")

    def _record_failed_resume(
        self,
        run_id: str,
        task: TaskSpec,
        error: Exception,
        *,
        dispose_target: bool,
    ) -> None:
        if dispose_target:
            self._dispose_unstarted_resume_target(run_id, task)
        try:
            events = self.store.events(run_id)
            if events and events[-1].event_type in {
                RunEventType.RUN_FINISHED,
                RunEventType.RUN_CANCELLED,
            }:
                return
            cursor = events[-1].sequence if events else 0
            self.store.append_event(
                run_id,
                RunEventType.RUN_FINISHED,
                {
                    "status": RunStatus.FAILED.value,
                    "reason": TerminationReason.PLATFORM_FAILED.value,
                    "summary": (
                        "operator resume failed before execution started: "
                        f"{type(error).__name__}: {error}"
                    ),
                },
                actor="platform",
                idempotency_key=f"resume-failed:{run_id}:{cursor}",
            )
        except Exception:  # noqa: BLE001 - original error remains authoritative
            logger.exception("failed to persist resume setup failure")

    def cancel(self, run_id: str, *, reason: str = "operator_request") -> Any:
        summary = RuntimeV3ViewModelProjector().project(run_id, self.store).summary
        terminal_statuses = {
            RunStatus.SUCCEEDED,
            RunStatus.PARTIAL,
            RunStatus.FAILED,
            RunStatus.CANCELLED,
        }
        if summary.status in terminal_statuses:
            return summary
        with self._lock:
            self._controls[run_id] = "cancel"
            thread = self._threads.get(run_id)
        if thread is not None:
            thread.join(timeout=10)
            if thread.is_alive():
                return RuntimeV3ViewModelProjector().project(
                    run_id, self.store
                ).summary
        summary = RuntimeV3ViewModelProjector().project(run_id, self.store).summary
        if summary.status in terminal_statuses:
            return summary
        lease = self.store.acquire_lease(
            run_id,
            self._lease_owner,
            ttl_seconds=LEASE_TTL_SECONDS,
        )
        try:
            AgentKernel.cancel_stored(
                event_store=self.store,
                run_id=run_id,
                reason=reason,
                memory=self.memory,
                context_builder=self._effective_context_builder(),
                lease=lease,
                terminal_cleanup=self.target_lifecycle.cleanup_before_terminal,
            )
        finally:
            try:
                self.store.release_lease(lease)
            except Exception:  # noqa: BLE001 - cleanup cannot hide terminal state
                pass
        self._notify_terminal(run_id)
        return RuntimeV3ViewModelProjector().project(run_id, self.store).summary

    def recover_running(self) -> tuple[str, ...]:
        recovered: list[str] = []
        projector = RuntimeV3ViewModelProjector()
        for row in self.store.runs_by_statuses(
            (RunStatus.PLANNED, RunStatus.RUNNING)
        ):
            run_id = str(row["run_id"])
            try:
                status = projector.project(run_id, self.store).summary.status
            except Exception:
                continue
            if status not in {RunStatus.PLANNED, RunStatus.RUNNING}:
                continue
            with self._lock:
                if run_id in self._threads:
                    continue
            try:
                self.start(self._request_from_stored_task(run_id), run_id=run_id)
            except (LeaseConflict, ValueError):
                continue
            recovered.append(run_id)
        return tuple(recovered)

    def start_supervisor(self, *, interval_seconds: float = 30.0) -> None:
        with self._lock:
            if self._supervisor_thread is not None:
                return
            self._supervisor_stop.clear()

            def monitor() -> None:
                while not self._supervisor_stop.wait(interval_seconds):
                    self.recover_running()
                    try:
                        self._operation_coordinator.tick()
                    except Exception:
                        logger.exception(
                            "runtime v3 sustained operation tick failed"
                        )
                    with self._lock:
                        callbacks = tuple(self._maintenance_callbacks)
                    for callback in callbacks:
                        try:
                            callback()
                        except Exception:
                            pass

            self._supervisor_thread = threading.Thread(
                target=monitor,
                name="runtime-v3-supervisor",
                daemon=True,
            )
            self._supervisor_thread.start()

    def stop_supervisor(self) -> None:
        self._supervisor_stop.set()
        with self._lock:
            thread = self._supervisor_thread
            self._supervisor_thread = None
        if thread is not None:
            thread.join(timeout=2)

    def add_terminal_observer(self, callback: Callable[[str], None]) -> None:
        with self._lock:
            if callback not in self._terminal_observers:
                self._terminal_observers.append(callback)

    def _notify_terminal(self, run_id: str) -> None:
        with self._lock:
            observers = tuple(self._terminal_observers)
        for observer in observers:
            try:
                observer(run_id)
            except Exception:  # noqa: BLE001 - terminal state is already durable
                pass

    def add_maintenance_callback(self, callback: Callable[[], None]) -> None:
        with self._lock:
            if callback not in self._maintenance_callbacks:
                self._maintenance_callbacks.append(callback)

    def _execute(
        self,
        spec: RuntimeV3ExecutionSpec,
        *,
        task: TaskSpec | None = None,
        on_finished: Callable[[RuntimeV3ExecutionOutcome], None] | None,
        bundle_factory: Callable[[TaskSpec, RuntimeV3RunRequest], RuntimeV3ExecutionBundle]
        | None,
    ) -> RuntimeV3ExecutionOutcome:
        request = spec.request
        task = task or self._task_for(spec.run_id, request)
        terminal_persisted = False
        terminal_status = RunStatus.FAILED
        runtime: Any = None
        workspace_mirror: Any = None
        try:
            environment = self._environment_for_task(task=task, request=request)
            task, _provisioned = self.target_lifecycle.materialize(
                spec.run_id, task, environment
            )
            self.store.create_run(spec.run_id, task)
            self.target_lifecycle.record_provisioned(
                self.store,
                spec.run_id,
                task,
                lease=self._leases.get(spec.run_id),
            )
            builder = bundle_factory or self._production_bundle
            bundle = builder(task, request)
            execution_budget = bundle.execution_budget
            if execution_budget is None:
                execution_budget = build_execution_budget_ledger(
                    task.metadata.get("execution_budget"),
                    event_reader=self.store.events,
                )
            runtime = getattr(bundle.tools, "runtime", None)
            if runtime is not None:
                with self._lock:
                    self._runtimes[spec.run_id] = runtime
            workspace_mirror, terminal_cleanup = _build_workspace_sync_runtime(
                run_id=spec.run_id,
                base_cleanup=self.target_lifecycle.cleanup_before_terminal,
                terminal_sync=bundle.workspace_sync,
                live_sync=bundle.workspace_live_sync,
                store=self.store,
                runtime=runtime,
            )
            if workspace_mirror is not None:
                workspace_mirror.start()
            kernel = AgentKernel(
                model=bundle.model,
                tools=bundle.tools,
                capabilities=bundle.capabilities,
                verifier=bundle.verifier,
                judge=bundle.judge,
                evaluator=bundle.evaluator,
                delegation_port=bundle.delegation_port,
                evidence_ledger=bundle.evidence_ledger,
                event_store=self.store,
                max_steps=request.max_steps,
                control_check=lambda run_id, step: self._controls.get(run_id),
                memory=self.memory,
                context_builder=self._effective_context_builder(),
                lease=self._leases.get(spec.run_id),
                execution_budget=execution_budget,
                terminal_cleanup=terminal_cleanup,
            )
            with self._lock:
                self._kernels[spec.run_id] = kernel
            result = kernel.run(task, run_id=spec.run_id)
            terminal_persisted = True
            terminal_status = result.status
            view = RuntimeV3ViewModelProjector().project(spec.run_id, self.store)
            outcome = RuntimeV3ExecutionOutcome(
                run_id=spec.run_id,
                status=result.status,
                reason=result.reason,
                turn_count=view.summary.turn_count,
                evidence_count=view.summary.evidence_count,
                report_status=view.report.status,
                answer=result.answer,
            )
        except Exception as exc:  # noqa: BLE001 - background boundary must close truthfully
            try:
                events = self.store.events(spec.run_id)
                if not any(
                    item.event_type in {RunEventType.RUN_FINISHED, RunEventType.RUN_CANCELLED}
                    for item in events
                ):
                    if runtime is not None:
                        cleanup_runtime = getattr(runtime, "cleanup_runtime", None)
                        if callable(cleanup_runtime):
                            cleanup_runtime()
                    cleanup_proof = self.target_lifecycle.dispose(
                        run_id=spec.run_id,
                        task=task,
                    )
                    if cleanup_proof is not None:
                        self.target_lifecycle.record_disposed(
                            self.store,
                            spec.run_id,
                            cleanup_proof,
                            lease=self._leases.get(spec.run_id),
                        )
                    self.store.append_event(
                        spec.run_id,
                        RunEventType.RUN_FINISHED,
                        {
                            "status": RunStatus.FAILED.value,
                            "reason": TerminationReason.PLATFORM_FAILED.value,
                            "summary": f"runtime v3 execution crashed: {type(exc).__name__}: {exc}",
                            "target_lifecycle_cleanup": cleanup_proof or {},
                        },
                        actor="platform",
                        idempotency_key=f"runtime-v3-crash:{spec.run_id}",
                        lease=self._leases.get(spec.run_id),
                    )
                    terminal_persisted = True
            except Exception:
                pass
            outcome = RuntimeV3ExecutionOutcome(
                run_id=spec.run_id,
                status=RunStatus.FAILED,
                reason=TerminationReason.PLATFORM_FAILED,
                turn_count=0,
                evidence_count=0,
                report_status="failed",
            )
            terminal_status = outcome.status
        finally:
            if workspace_mirror is not None:
                workspace_mirror.stop()
            with self._lock:
                runtime = self._runtimes.pop(spec.run_id, None)
            if runtime is not None:
                cleanup_runtime = getattr(runtime, "cleanup_runtime", None)
                if callable(cleanup_runtime):
                    cleanup_runtime()
            if (
                task.target_lifecycle is TargetLifecycleMode.EPHEMERAL
                and terminal_status is not RunStatus.PAUSED
                and not terminal_persisted
            ):
                self.target_lifecycle.dispose(run_id=spec.run_id, task=task)
            self._release_lease(spec.run_id)
            with self._lock:
                self._threads.pop(spec.run_id, None)
                self._controls.pop(spec.run_id, None)
                if len(self._kernels) > 32:
                    self._kernels.pop(next(iter(self._kernels)), None)
        if terminal_persisted and on_finished is not None:
            try:
                on_finished(outcome)
            except Exception:
                pass
        if terminal_persisted:
            self._notify_terminal(spec.run_id)
        return outcome

    def _task_for(self, run_id: str, request: RuntimeV3RunRequest) -> TaskSpec:
        project_id = request.project_id or str(
            request.metadata.get("project_id") or ""
        )
        try:
            stored_task = self.store.task(run_id)
        except EventStoreError:
            stored_task = None
        if stored_task is not None:
            _validate_stored_run_request(stored_task, request)
            self._preflight_stored_task(stored_task, request)
            return stored_task
        if request.adapter_id:
            adapter_spec, _record = _adapter_spec_for_id(self, request.adapter_id)
            task = _compile_adapter_task(
                self,
                adapter_id=request.adapter_id,
                task_id=f"task-{run_id}",
                objective=request.objective,
            )
            if task.task_type != request.task_type:
                raise ValueError("request task type does not match adapter")
            if adapter_spec.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
                if request.target or request.scope_targets:
                    raise ValueError(
                        "ephemeral adapter target is provisioned by the platform; "
                        "caller target and scope values are not accepted"
                    )
            if adapter_spec.target_mode is AdapterTargetMode.NONE and request.target:
                raise ValueError(
                    "workspace-only adapter does not accept a target"
                )
            if (
                request.target
                and task.target
                and request.target.rstrip("/") != task.target.rstrip("/")
            ):
                raise ValueError("request target does not match adapter target")
            if adapter_spec.target_mode is AdapterTargetMode.DYNAMIC and request.target:
                task = task.model_copy(update={"target": request.target})
            _authorize_adapter_scope(
                task,
                request.scope_targets,
                evaluator=adapter_spec.evaluator,
            )
        else:
            if request.task_type in {"ctf", "benchmark"}:
                raise ValueError(
                    f"{request.task_type} execution requires a registered adapter and evaluator"
                )
            outcome_kind = {
                "web": OutcomeKind.WEB,
                "api": OutcomeKind.API,
                "whitebox": OutcomeKind.WHITEBOX,
                "cryptography": OutcomeKind.CRYPTO,
                "reverse": OutcomeKind.REVERSE,
                "forensics": OutcomeKind.FORENSICS,
                "host": OutcomeKind.HOST,
                "recon": OutcomeKind.RECON,
                "binary": OutcomeKind.BINARY,
                "pwn": OutcomeKind.BINARY,
                "vulnerability_discovery": OutcomeKind.VULNERABILITY_DISCOVERY,
                "exploitation": OutcomeKind.EXPLOITATION,
                "pentesting": OutcomeKind.PENTESTING,
                "end_to_end_pentesting": OutcomeKind.PENTESTING,
                "cloud": OutcomeKind.CLOUD,
                "adversarial": OutcomeKind.ADVERSARIAL,
                "osint": OutcomeKind.OSINT,
                "misc": OutcomeKind.MISC,
                "repair": OutcomeKind.REPAIR,
                "general": OutcomeKind.OPEN_ENDED,
            }[request.task_type]
            task = TaskSpec(
                task_id=f"task-{run_id}",
                objective=request.objective,
                task_type=request.task_type,
                target=request.target,
                resource_scope_targets=request.resource_scope_targets,
                outcome_contract=OutcomeContract(
                    outcome_id=f"outcome-{run_id}",
                    kind=outcome_kind,
                    cleanup_required=request.task_type
                    in {
                        "web",
                        "api",
                        "host",
                        "exploitation",
                        "pentesting",
                        "end_to_end_pentesting",
                        "cloud",
                        "adversarial",
                    },
                    partial_allowed=True,
                ),
            )
        try:
            task = self.harness_registry.apply_task(
                task,
                agent_role=request.agent_role,
                agent_profile_id=request.agent_profile_id,
                preset_id=request.preset_id,
                target_context=request.target_context,
                continuity_mode=request.continuity_mode,
                adapter_id=request.adapter_id,
                memory_limit=request.memory_policy,
            )
        except ValueError as exc:
            from .control_plane_errors import ControlPlaneContractError

            raise ControlPlaneContractError(str(exc)) from exc
        live_policy = resolve_task_live_context_policy(
            task,
            requested=request.live_context_policy,
        )
        if live_policy is not None:
            task = task.model_copy(update={"live_context_policy": live_policy})
        task = task.model_copy(
            update={
                "response_language": request.response_language,
                "metadata": {
                    **task.metadata,
                    "session_scope_id": str(run_id)[:240],
                }
            }
        )
        if not task.agent_instance_id:
            task = task.model_copy(update={"agent_instance_id": f"{run_id}-root"})
        if task.metadata.get("hydrate_skills_from_registry") is True:
            if task.agent_profile is None:
                raise ValueError(
                    "external Skill hydration requires an agent profile"
                )
            policy_metadata = _policy_resolution_metadata(
                request.metadata,
                task.metadata,
            )
            skill_adapter = self._skill_adapter_for_metadata(policy_metadata)
            if skill_adapter is None:
                raise ValueError(
                    "external Skill hydration is requested but no registry is configured"
                )
            task = task.model_copy(
                update={
                    "skills": skill_adapter.load_profile(
                        task.agent_profile
                    )
                }
            )
        registered_model_roles = tuple(
            dict.fromkeys(
                (
                    *self.domain_agent_registry.role_names,
                    "main_agent",
                    "evidence_judge",
                    "objective_verifier",
                )
            )
        )
        root_instance_id = str(task.agent_instance_id or f"{run_id}-root")
        model_runtime = resolve_frozen_run_model_runtime(task=task, request=request, registered_roles=registered_model_roles,
            model_status_provider=self.model_status_provider, route_status_provider=self.model_route_status_provider,
            root_instance_id=root_instance_id, run_id=run_id, domain_role_names=self.domain_agent_registry.role_names)
        model_bindings = model_runtime.model_bindings
        effective_context_window = model_runtime.context_window_tokens
        execution_budget = model_runtime.execution_budget
        environment = self._environment_for_task(task=task, request=request)
        if task.environment_id:
            if (
                (request.environment is not None or request.environment_profile)
                and environment.environment_id != task.environment_id
            ):
                raise ValueError(
                    "request environment does not match adapter environment_id"
                )
            if (
                task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL
                and request.environment is None
                and not request.environment_profile
            ):
                environment = environment.model_copy(
                    update={"environment_id": task.environment_id}
                )
        if task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
            isolation_reason = execution_environment_isolation_reason(environment)
            if isolation_reason:
                raise ValueError(isolation_reason)
        _validate_adapter_task_contract(task)
        policy_metadata = _policy_resolution_metadata(
            request.metadata,
            task.metadata,
        )
        explicit_packs = bool(policy_metadata.get("capability_packs_explicit"))
        if request.capability_packs or task.capability_packs:
            requested_packs = tuple(
                request.capability_packs or task.capability_packs
            )
        elif explicit_packs:
            requested_packs = ()
        else:
            requested_packs = _default_capability_packs()
        project_allowed_packs = _metadata_str_tuple(
            policy_metadata, "project_allowed_pack_ids"
        )
        environment_allowed_packs = _allowed_pack_ids(environment)
        if project_allowed_packs is None:
            allowed_packs = environment_allowed_packs
        elif environment_allowed_packs is None:
            allowed_packs = project_allowed_packs
        else:
            allowed_packs = tuple(
                sorted(
                    set(project_allowed_packs) & set(environment_allowed_packs)
                )
            )
        if project_allowed_packs is not None:
            outside_policy = tuple(
                item for item in requested_packs if item not in project_allowed_packs
            )
            if outside_policy:
                raise ValueError(
                    "requested capability packs are not allowed by the project "
                    "resource policy: "
                    + ",".join(outside_policy)
                )
        explicitly_configured = bool(
            request.capability_packs
            or task.capability_packs
            or explicit_packs
            or project_allowed_packs is not None
        )
        if allowed_packs is None:
            selected_packs = requested_packs
        else:
            disallowed = tuple(
                item for item in requested_packs if item not in allowed_packs
            )
            if disallowed and explicitly_configured:
                raise ValueError(
                    "requested capability packs are not allowed by the "
                    "execution environment profile: "
                    + ",".join(disallowed)
                )
            selected_packs = tuple(
                item for item in requested_packs if item in allowed_packs
            )
        if environment.kind in {
            ExecutionEnvironmentKind.REMOTE_MCP,
            ExecutionEnvironmentKind.HYBRID,
        } and (
            allowed_packs is None or "mcp" in allowed_packs
        ) and (
            project_allowed_packs is None or "mcp" in project_allowed_packs
        ):
            selected_packs = tuple(dict.fromkeys((*selected_packs, "mcp")))
        return task.model_copy(
            update={
                "capability_packs": selected_packs,
                "environment_id": environment.environment_id,
                "metadata": {
                    **_merged_task_metadata(request.metadata, task.metadata),
                    "project_id": project_id,
                    "scope_targets": list(request.scope_targets),
                    "resource_scope_targets": list(
                        request.resource_scope_targets
                    ),
                    "max_steps": request.max_steps,
                    "task_package": request.task_package
                    or str(task.metadata.get("task_package") or ""),
                    "model_bindings": model_bindings,
                    "max_context_tokens": effective_context_window,
                    "context_window_tokens": effective_context_window,
                    "execution_budget": execution_budget,
                    "environment": environment.model_dump(mode="json"),
                    "environment_profile": request.environment_profile,
                    "resource_reservation": run_resource_budget(
                        environment
                    ).as_dict(),
                },
            }
        )

    def _preflight_stored_task(
        self,
        task: TaskSpec,
        request: RuntimeV3RunRequest,
    ) -> None:
        if task.adapter_id:
            _authorize_adapter_scope(
                task,
                request.scope_targets,
                evaluator=_stored_adapter_evaluator(self, task),
            )
        elif task.task_type in {"ctf", "benchmark"}:
            raise ValueError(
                f"{task.task_type} execution requires a registered adapter and evaluator"
            )
        environment = self._environment_for_task(task=task, request=request)
        if (
            task.environment_id
            and (request.environment is not None or request.environment_profile)
            and environment.environment_id != task.environment_id
        ):
            raise ValueError(
                "request environment does not match adapter environment_id"
            )
        if task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
            reason = execution_environment_isolation_reason(environment)
            if reason:
                raise ValueError(reason)
            if not isinstance(task.metadata.get("target_lifecycle_handle"), Mapping):
                raise ValueError("ephemeral target has no platform lifecycle handle")
        _validate_adapter_task_contract(task)

    def _request_from_operation(
        self,
        operation: SustainedOperationSnapshot,
        run: OperationRunRecord,
    ) -> RuntimeV3RunRequest:
        template = RuntimeV3RunRequest.model_validate(
            operation.spec.run_template
        )
        previous_run_id = (
            operation.runs[run.sequence - 2].run_id
            if run.sequence > 1 and len(operation.runs) >= run.sequence
            else ""
        )
        return template.model_copy(
            update={
                "project_id": operation.spec.project_id,
                "metadata": {
                    **template.metadata,
                    "project_id": operation.spec.project_id,
                    "work_session_id": operation.spec.work_session_id,
                    "sustained_operation_id": operation.spec.operation_id,
                    "sustained_run_sequence": run.sequence,
                    "previous_run_id": previous_run_id,
                }
            }
        )

    def _request_from_stored_task(self, run_id: str) -> RuntimeV3RunRequest:
        task = self.store.task(run_id)
        metadata = dict(task.metadata)
        environment_raw = metadata.get("environment")
        profile = task.agent_profile
        return RuntimeV3RunRequest(
            project_id=str(metadata.get("project_id") or ""),
            objective=task.objective,
            response_language=task.response_language,
            target=task.target,
            task_type=task.task_type,
            scope_targets=tuple(metadata.get("scope_targets") or ()),
            resource_scope_targets=task.resource_scope_targets,
            capability_packs=task.capability_packs,
            agent_profile_id=profile.profile_id if profile is not None else "",
            agent_role=profile.role if profile is not None else "",
            preset_id=profile.preset_id if profile is not None else "",
            target_context=(
                profile.target_context.value
                if profile is not None and profile.target_context is not None
                else "lab"
            ),
            continuity_mode=(
                profile.continuity_mode.value
                if profile is not None and profile.continuity_mode is not None
                else "single_run"
            ),
            live_context_policy=task.live_context_policy,
            adapter_id=task.adapter_id,
            environment=(
                ExecutionEnvironmentSpec.model_validate(environment_raw)
                if isinstance(environment_raw, Mapping)
                else None
            ),
            environment_profile=str(
                metadata.get("environment_profile") or ""
            ),
            metadata=metadata,
            task_package=str(metadata.get("task_package") or ""),
            max_steps=int(metadata.get("max_steps") or 96),
        )

    def _production_bundle(
        self,
        task: TaskSpec,
        request: RuntimeV3RunRequest,
    ) -> RuntimeV3ExecutionBundle:
        primary_role = _primary_model_role(task)
        raw_bindings = task.metadata.get("model_bindings")
        bindings = raw_bindings if isinstance(raw_bindings, Mapping) else {}
        if not isinstance(bindings.get("planner"), Mapping):
            bindings = _freeze_role_bindings(
                self.model_status_provider,
                primary_role=primary_role,
                roles=tuple(
                    dict.fromkeys(
                        (
                            *self.domain_agent_registry.role_names,
                            "main_agent",
                            "evidence_judge",
                            "objective_verifier",
                        )
                    )
                ),
            )
        planner_binding = bindings.get("planner")
        if not isinstance(planner_binding, Mapping):
            planner_binding = _freeze_role_bindings(
                self.model_status_provider,
                primary_role=primary_role,
            )["planner"]
        judge_binding = bindings.get("judge")
        if not isinstance(judge_binding, Mapping):
            judge_binding = planner_binding
        verifier_binding = bindings.get("objective_verifier")
        if not isinstance(verifier_binding, Mapping):
            verifier_binding = judge_binding
        planner_provider, planner_provider_id, planner_model_id = (
            self._provider_from_binding(
                planner_binding,
                reasoning_effort=str(
                    planner_binding.get("reasoning_effort") or ""
                ).strip(),
            )
        )
        judge_provider, judge_provider_id, judge_model_id = self._provider_from_binding(
            judge_binding,
            reasoning_effort=str(
                judge_binding.get("reasoning_effort") or ""
            ).strip(),
        )
        verifier_provider, verifier_provider_id, verifier_model_id = (
            self._provider_from_binding(
                verifier_binding,
                reasoning_effort=str(
                    verifier_binding.get("reasoning_effort") or ""
                ).strip(),
            )
        )
        self.workspace_directory.mkdir(parents=True, exist_ok=True)
        self.artifact_directory.mkdir(parents=True, exist_ok=True)
        workspace = self.workspace_directory / _spec_safe(task.task_id)
        workspace.mkdir(parents=True, exist_ok=True)
        self._seed_task_package(workspace, task)
        material_manifest = task.metadata.get("project_material_manifest")
        if isinstance(material_manifest, Mapping) and material_manifest:
            if self.project_materials_directory is None:
                raise ValueError("project material support is not configured")
            from .runtime_v3_project_materials import seed_project_materials

            seed_project_materials(
                self.project_materials_directory,
                workspace,
                material_manifest,
            )
        environment = self._environment_for_task(task=task, request=request)
        process_runner = create_process_runner(
            environment,
            workspace=workspace,
        )
        if task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
            boundary_reason = ephemeral_execution_boundary_reason(
                environment,
                process_runner,
            )
            if boundary_reason:
                raise ValueError(boundary_reason)
        stage_workspace = getattr(process_runner, "stage_workspace", None)
        if callable(stage_workspace):
            self._stage_remote_workspace(
                process_runner=process_runner,
                workspace=workspace,
                task=task,
            )
        workspace_sync = (lambda: process_runner.pull_workspace()) if callable(getattr(process_runner, "pull_workspace", None)) else None
        workspace_live_sync = process_runner.sync_workspace if callable(getattr(process_runner, "sync_workspace", None)) else None
        stored_scope_targets = task.metadata.get("scope_targets") or ()
        scope_targets = tuple(
            dict.fromkeys(
                str(item)
                for item in (
                    task.target,
                    *(
                        stored_scope_targets
                        if isinstance(stored_scope_targets, (list, tuple))
                        else ()
                    ),
                    request.target,
                    *request.scope_targets,
                )
                if str(item or "")
            )
        )
        policy = PolicyEngine(
            scope=ScopeEnvelope(scope_targets),
            resource_scopes=task.resource_scope_targets,
            workspace=workspace,
        )
        effective_allowed_packs = _effective_allowed_pack_ids(task, environment)
        project_mcp_allowlist = _metadata_str_tuple(
            task.metadata, "project_allowed_mcp_connector_ids"
        )
        allowed_mcp_servers = (
            frozenset(project_mcp_allowlist)
            if project_mcp_allowlist is not None
            else None
        )
        task_skill_adapter = self._skill_adapter_for(task)
        extra_packs = (
            tuple(self._extra_pack_factory(task))
            if self._extra_pack_factory is not None
            else ()
        )
        registry = build_runtime_v3_environment_registry(
            workspace=workspace,
            mcp_tools=self._mcp_tools(
                allowed_server_ids=allowed_mcp_servers,
                project_id=str(task.metadata.get("project_id") or ""),
                agent_role=(
                    task.agent_profile.role
                    if task.agent_profile is not None
                    else "main_agent"
                ),
            ),
            process_runner=process_runner,
            environment=environment,
            browser_driver=create_browser_driver(
                environment,
                policy=policy,
                process_runner=process_runner,
            ),
            allowed_pack_ids=effective_allowed_packs,
            extra_packs=extra_packs,
            external_tools=tuple(provider(task)) if (provider := getattr(self, "_external_tool_provider", None)) else (),
            skill_search_handler=(
                task_skill_adapter.agent_handler()
                if task_skill_adapter is not None
                else None
            ),
        )
        approval_gate = InMemoryApprovalGate(
            auto_approve=str(
                environment.limits.get("approval_policy") or "manual"
            ).lower()
            == "auto"
        )
        ledger = EvidenceLedger()
        runtime = ToolRuntime(
            registry=registry,
            environment=environment,
            policy=policy,
            artifacts=ArtifactStore(self.artifact_directory / _spec_safe(task.task_id)),
            approvals=approval_gate,
            target_gate=self.target_execution_gate,
        )
        planner_model = ModelProviderAdapter(
            call=OpenAICompatibleModelCall(
                planner_provider,
                provider_identity=planner_provider_id,
                model_identity=planner_model_id,
                temperature=_optional_float(planner_binding, "temperature"),
                max_output_tokens=_optional_positive_int(
                    planner_binding,
                    "max_output_tokens",
                ),
            ),
            max_attempts=2,
        )
        runtime_tools = ToolRuntimeAdapter(runtime)
        capabilities = model_visible_capabilities(
            registry.capabilities_for_task(task)
        )
        budget_manifest = task.metadata.get("execution_budget")
        if not isinstance(budget_manifest, Mapping):
            budget_manifest = None
        execution_budget = build_execution_budget_ledger(
            budget_manifest,
            event_reader=self.store.events,
        )

        def frozen_model_for_role(role: str) -> Any:
            return self._model_from_frozen_role(
                bindings,
                role,
            )

        def frozen_model_for_instance(spec: Any) -> Any:
            return self._model_from_frozen_role(
                bindings,
                str(getattr(spec, "role", "") or ""),
                reasoning_effort=str(
                    getattr(spec, "reasoning_effort", "") or ""
                ),
            )

        delegation_port = InProcessDelegationPort(
            model=planner_model,
            model_for_role=frozen_model_for_role,
            model_for_instance=frozen_model_for_instance,
            tools=runtime_tools,
            capabilities=capabilities,
            domain_agents=self.domain_agent_registry,
            harness_registry=self.harness_registry,
            evidence_ledger=ledger,
            memory=self.memory,
            execution_budget=execution_budget,
            budget_limits_provider=(
                (lambda role: budget_limits_for_role(budget_manifest, role))
                if budget_manifest is not None
                else None
            ),
        )
        return RuntimeV3ExecutionBundle(
            model=planner_model,
            tools=runtime_tools,
            capabilities=capabilities,
            verifier=ModelBackedOutcomeVerifier(
                ledger,
                verifier_provider,
                provider_identity=verifier_provider_id,
                model_identity=verifier_model_id,
                temperature=float(
                    _optional_float(verifier_binding, "temperature") or 0.0
                ),
            ),
            judge=ModelBackedJudge(
                judge_provider,
                provider_identity=judge_provider_id,
                model_identity=judge_model_id,
                temperature=float(
                    _optional_float(judge_binding, "temperature") or 0.0
                ),
            ),
            evidence_ledger=ledger,
            approval_gate=approval_gate,
            evaluator=(
                self.adapter_registry.evaluator_for_task(task)
                if task.adapter_id
                else None
            ),
            delegation_port=delegation_port,
            execution_budget=execution_budget,
            workspace_sync=workspace_sync,
            workspace_live_sync=workspace_live_sync,
        )

    @staticmethod
    def _frozen_binding_for_role(
        bindings: Mapping[str, Any],
        role: str,
    ) -> dict[str, Any] | None:
        selected: Any = None
        roles = bindings.get("roles")
        if isinstance(roles, Mapping):
            selected = roles.get(role)
        if not isinstance(selected, Mapping):
            selected = bindings.get(role)
        if not isinstance(selected, Mapping):
            primary_role = str(bindings.get("primary_role") or "")
            if role == primary_role:
                selected = bindings.get("planner")
        if not isinstance(selected, Mapping):
            selected = bindings.get("planner")
        if not isinstance(selected, Mapping):
            return None
        frozen = dict(selected)
        frozen["role"] = role
        return frozen

    def _model_from_binding(
        self,
        binding: Mapping[str, Any],
        *,
        reasoning_effort: str = "",
    ) -> Any:
        effective = dict(binding)
        if str(reasoning_effort or "").strip():
            effective["reasoning_effort"] = str(reasoning_effort).strip()
        provider, provider_identity, model_identity = self._provider_from_binding(
            effective,
            reasoning_effort=str(effective.get("reasoning_effort") or "").strip(),
        )
        return ModelProviderAdapter(
            call=OpenAICompatibleModelCall(
                provider,
                provider_identity=provider_identity,
                model_identity=model_identity,
                temperature=_optional_float(effective, "temperature"),
                max_output_tokens=_optional_positive_int(
                    effective,
                    "max_output_tokens",
                ),
            ),
            max_attempts=2,
        )

    def _model_from_frozen_role(
        self,
        bindings: Mapping[str, Any],
        role: str,
        *,
        reasoning_effort: str = "",
    ) -> Any:
        binding = self._frozen_binding_for_role(bindings, role)
        if binding is None:
            raise ValueError(
                f"run has no frozen model binding for delegated role {role!r}"
            )
        return self._model_from_binding(
            binding,
            reasoning_effort=reasoning_effort,
        )

    def _model_for_role(self, role: str, *, reasoning_effort: str = "") -> Any:
        status = _role_status(
            self.model_status_provider,
            role,
            "main_agent",
        )
        binding = _freeze_model_binding(status, role=role)
        return self._model_from_binding(
            binding,
            reasoning_effort=reasoning_effort,
        )

    def _seed_task_package(self, workspace: Path, task: TaskSpec) -> None:
        package_name = str(task.metadata.get("task_package") or "").strip()
        if not package_name:
            return
        if self.package_directory is None:
            raise ValueError("task package support is not configured")
        root = self.package_directory.resolve()
        source_entry = root / package_name
        if source_entry.is_symlink():
            raise ValueError("task package root must not be a symlink")
        source = source_entry.resolve()
        if source.parent != root or not source.is_dir():
            raise ValueError(
                "task package must be an existing directory under the package root"
            )
        file_count = 0
        total_bytes = 0
        for current_root, directory_names, file_names in os.walk(
            source,
            followlinks=False,
        ):
            current = Path(current_root)
            for name in (*directory_names, *file_names):
                item = current / name
                metadata = item.lstat()
                if item.is_symlink():
                    raise ValueError(
                        "task package must not contain symbolic links"
                    )
                if item.is_dir():
                    continue
                if not item.is_file():
                    raise ValueError(
                        "task package may contain only regular files and directories"
                    )
                file_count += 1
                total_bytes += int(metadata.st_size)
                if file_count > 4096 or total_bytes > 2 * 1024 * 1024 * 1024:
                    raise ValueError(
                        "task package exceeds the local staging safety limit"
                    )
        for item in source.iterdir():
            if item.name == TASK_MANIFEST_FILENAME:
                continue
            destination = workspace / item.name
            if item.is_dir():
                shutil.copytree(item, destination, dirs_exist_ok=True)
            else:
                shutil.copy2(item, destination)

    def _stage_remote_workspace(
        self,
        *,
        process_runner: Any,
        workspace: Path,
        task: TaskSpec,
    ) -> None:
        _stage_remote_workspace(
            process_runner=process_runner,
            workspace_directory=self.workspace_directory,
            workspace=workspace,
            task=task,
        )

    def _provider_from_binding(
        self,
        status: Mapping[str, Any],
        *,
        reasoning_effort: str = "",
    ) -> tuple[Any, str, str]:
        configured = (
            status.get("configured", True)
            if isinstance(status, Mapping)
            else getattr(status, "configured", True)
        )
        if not bool(configured):
            raise RuntimeError("model provider is not configured")
        for key, value in self.secret_provider().items():
            os.environ.setdefault(str(key), str(value))
        provider_identity = _status_value(status, "provider", "configured-provider")
        model_identity = _status_value(status, "model", "configured-model")
        if self.provider_factory is not None:
            provider = self.provider_factory(status)
            return provider, provider_identity, model_identity
        provider = self._build_provider_from_binding(
            status,
            reasoning_effort=reasoning_effort,
        )
        raw_fallbacks = status.get("fallback_chain")
        if isinstance(raw_fallbacks, (list, tuple)) and raw_fallbacks:
            from agent.providers.llm.fallback import FallbackLLMProvider, LLMRoute

            routes = [
                LLMRoute(
                    label="primary",
                    provider_name=provider_identity,
                    model=model_identity,
                    source="selected_primary",
                    provider=provider,
                    configured=True,
                )
            ]
            for index, raw in enumerate(raw_fallbacks, start=1):
                if not isinstance(raw, Mapping) or not bool(raw.get("configured", True)):
                    continue
                fallback = dict(raw)
                if (
                    fallback.get("max_output_tokens") in (None, 0)
                    and status.get("max_output_tokens")
                ):
                    fallback["max_output_tokens"] = status.get("max_output_tokens")
                fallback_effort = str(
                    fallback.get("reasoning_effort")
                    or reasoning_effort
                    or ""
                ).strip()
                try:
                    fallback_provider = self._build_provider_from_binding(
                        fallback,
                        reasoning_effort=fallback_effort,
                    )
                except Exception:  # noqa: BLE001 - invalid fallback must not break primary
                    continue
                fallback_identity = _status_value(
                    fallback,
                    "provider",
                    "configured-provider",
                )
                fallback_model = _status_value(
                    fallback,
                    "model",
                    "configured-model",
                )
                if (
                    fallback_identity == provider_identity
                    and fallback_model == model_identity
                ):
                    continue
                routes.append(
                    LLMRoute(
                        label=str(fallback.get("source") or f"fallback_{index}"),
                        provider_name=fallback_identity,
                        model=fallback_model,
                        source="role_fallback_chain",
                        provider=fallback_provider,
                        configured=True,
                    )
                )
            if len(routes) > 1:
                provider = FallbackLLMProvider(routes)
        return provider, provider_identity, model_identity

    def _build_provider_from_binding(
        self,
        status: Mapping[str, Any],
        *,
        reasoning_effort: str = "",
    ) -> Any:
        from agent.providers.llm.config import LLMConfig
        from agent.providers.llm.factory import build_provider

        return build_provider(
            LLMConfig(
                provider=_status_value(status, "provider"),
                base_url=_status_value(status, "base_url"),
                api_path=_status_value(status, "api_path", "/chat/completions"),
                model=_status_value(status, "model"),
                auth_env=_status_value(status, "auth_env"),
                backend=_status_value(status, "backend", "auto"),
                max_output_tokens=_optional_positive_int(
                    status,
                    "max_output_tokens",
                ),
                reasoning_effort=reasoning_effort or None,
                timeout_seconds=120.0,
                max_retries=1,
            )
        )

    def _environment_for_task(
        self,
        *,
        task: TaskSpec | None = None,
        request: RuntimeV3RunRequest | None = None,
    ) -> ExecutionEnvironmentSpec:
        return resolve_task_environment(
            task=task,
            request=request,
            default_environment=self.default_environment,
            workspace_directory=self.workspace_directory,
        )

    def artifact_content(self, run_id: str, artifact_id: str) -> tuple[bytes, str]:
        view = RuntimeV3ViewModelProjector().project(run_id, self.store)
        artifact = next(
            (item for item in view.artifacts if item.artifact_id == artifact_id),
            None,
        )
        if artifact is None:
            raise KeyError(artifact_id)
        digest = artifact.sha256
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid artifact digest")
        if artifact.artifact_id != f"artifact-{digest[:24]}":
            raise ValueError("artifact identity does not match content digest")
        task = self.store.task(run_id)
        path = self.artifact_directory / _spec_safe(task.task_id) / digest
        if path.is_symlink():
            raise ValueError("artifact path must not be a symbolic link")
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError("artifact content failed integrity verification")
        return content, artifact.media_type or "application/octet-stream"

    def _skill_adapter_for_metadata(self, metadata: Mapping[str, Any]):
        allowed_skill_ids = _metadata_str_tuple(
            metadata, "project_allowed_skill_ids"
        )
        if allowed_skill_ids is None:
            return self.skill_registry_adapter
        if self.skill_registry is None:
            return None
        return RuntimeV3SkillRegistryAdapter(
            self.skill_registry,
            allowed_skill_ids=allowed_skill_ids,
        )

    def _skill_adapter_for(self, task: TaskSpec):
        return self._skill_adapter_for_metadata(task.metadata)

    def _mcp_tools(
        self,
        *,
        allowed_server_ids: frozenset[str] | None = None,
        project_id: str = "",
        agent_role: str = "main_agent",
    ) -> tuple[McpToolAdapter, ...]:
        if self.mcp_config_store is None:
            return ()

        from .mcp_tool_call import (
            DefaultMCPExternalToolCaller,
            MCPExternalToolCallRequest,
        )

        response = self.mcp_config_store.response()
        connectors = {
            str(item.server_id): item
            for item in getattr(response, "connectors", ())
            if bool(getattr(item, "enabled", False))
            and str(getattr(item, "approval_status", "")) == "approved"
            and str(getattr(item, "availability", "")) == "configured"
            and (
                allowed_server_ids is None
                or str(item.server_id) in allowed_server_ids
            )
        }
        caller = self.mcp_tool_caller or DefaultMCPExternalToolCaller()
        adapters: list[McpToolAdapter] = []
        capability_ids: set[str] = set()
        for tool in getattr(response, "tool_schemas", ()):
            connector = connectors.get(str(getattr(tool, "server_id", "")))
            tool_callable = getattr(tool, "callable", None)
            if (
                connector is None
                or str(getattr(tool, "availability", ""))
                != "available_with_server"
                or (tool_callable is not None and not bool(tool_callable))
            ):
                continue
            capability_id = _mcp_capability_id(
                str(getattr(tool, "server_id", "")),
                str(getattr(tool, "tool_name", "")),
            )
            if capability_id in capability_ids:
                continue
            capability_ids.add(capability_id)

            def invoke(
                arguments: Mapping[str, Any],
                *,
                _caller=caller,
                _connector=connector,
                _tool=tool,
                _project_id=project_id,
                _agent_role=agent_role,
            ) -> Mapping[str, Any]:
                transport = _caller.call(
                    _connector,
                    _tool,
                    MCPExternalToolCallRequest(
                        agent_role=_agent_role,
                        project_id=_project_id,
                        arguments=dict(arguments),
                        timeout_seconds=remaining_timeout_seconds(30.0),
                    ),
                )
                payload = dict(getattr(transport, "result", {}) or {})
                return {
                    "status": (
                        "ok"
                        if str(getattr(transport, "status", "")) == "called"
                        else "error"
                    ),
                    "summary": str(
                        getattr(transport, "error", "")
                        or payload.get("content")
                        or payload.get("summary")
                        or ""
                    ),
                    "payload": payload,
                }

            input_schema = dict(getattr(tool, "input_schema", {}) or {})
            adapters.append(
                McpToolAdapter(
                    capability_id=capability_id,
                    tool_name=str(getattr(tool, "tool_name", "")),
                    description=str(
                        getattr(tool, "description", "")
                        or getattr(tool, "title", "")
                        or capability_id
                    )[:2000],
                    input_schema=input_schema,
                    invoke=invoke,
                    risk=str(getattr(connector, "risk_level", "medium")),
                    scope_type=_mcp_scope_type(input_schema),
                    effect_class=_mcp_effect_class(tool, connector),
                    target_argument=_mcp_target_argument(input_schema),
                )
            )
        return tuple(adapters)
