"""Load Runtime V3 product defaults for state, workspaces, context and packs."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from netsec_runtime_v3_contracts import discover_project_root


ROOT = discover_project_root(Path(__file__))
DEFAULT_CONFIG = ROOT / "configs" / "runtime-v3" / "defaults.yaml"


@dataclass(frozen=True)
class RuntimeV3ContextDefaults:
    recent_observation_limit: int = 12
    evidence_pointer_limit: int = 24
    summary_chars: int = 800
    output_excerpt_chars: int = 600
    memory_record_limit: int = 8


@dataclass(frozen=True)
class RuntimeV3AdmissionDefaults:
    max_active_runs_global: int = 0
    max_active_runs_per_project: int = 0
    max_active_runs_per_session: int = 1
    max_pending_plan_proposals: int = 12
    plan_proposal_ttl_seconds: int = 86400


@dataclass(frozen=True)
class RuntimeV3TriggerQuotaDefaults:
    max_dispatches_per_day_global: int = 0
    max_active_dispatches_global: int = 0
    max_tokens_per_day_global: int = 0


@dataclass(frozen=True)
class RuntimeV3NotificationDefaults:
    enabled: bool = True
    retention_limit: int = 200


@dataclass(frozen=True)
class RuntimeV3Defaults:
    database_path: str
    workspace_directory: str
    package_directory: str
    project_materials_directory: str
    artifact_directory: str
    memory_enabled: bool
    memory_backend: str
    memory_path: str
    context: RuntimeV3ContextDefaults
    admission: RuntimeV3AdmissionDefaults
    trigger_quotas: RuntimeV3TriggerQuotaDefaults
    notifications: RuntimeV3NotificationDefaults
    default_capability_packs: tuple[str, ...]


def _runtime_config(path: str | Path | None = None) -> Mapping[str, Any]:
    config_path = Path(
        path
        or os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_CONFIG")
        or DEFAULT_CONFIG
    )
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8-sig")) or {}
    runtime = payload.get("runtime") if isinstance(payload, Mapping) else None
    if not isinstance(runtime, Mapping):
        raise ValueError("runtime configuration must contain a runtime mapping")
    return runtime


@lru_cache(maxsize=8)
def load_runtime_v3_defaults(path: str | Path | None = None) -> RuntimeV3Defaults:
    """Load the single product source for V3 behavior and deployment defaults."""

    runtime = _runtime_config(path)
    database = runtime.get("database")
    workspace = runtime.get("workspace")
    packages = runtime.get("packages") or {
        "directory": "runtime/runtime-v3-packages"
    }
    project_materials = runtime.get("project_materials") or {
        "directory": "runtime/runtime-v3-project-materials"
    }
    artifacts = runtime.get("artifacts")
    memory = runtime.get("memory")
    context = runtime.get("context")
    admission = runtime.get("admission") or {}
    trigger_quotas = runtime.get("trigger_quotas") or {}
    notifications = runtime.get("notifications") or {}
    capabilities = runtime.get("capabilities")
    for name, value in (
        ("runtime.database", database),
        ("runtime.workspace", workspace),
        ("runtime.packages", packages),
        ("runtime.project_materials", project_materials),
        ("runtime.artifacts", artifacts),
        ("runtime.memory", memory),
        ("runtime.context", context),
        ("runtime.capabilities", capabilities),
    ):
        if not isinstance(value, Mapping):
            raise ValueError(f"{name} must be a mapping")
    if not isinstance(admission, Mapping):
        raise ValueError("runtime.admission must be a mapping")
    if not isinstance(trigger_quotas, Mapping):
        raise ValueError("runtime.trigger_quotas must be a mapping")
    if not isinstance(notifications, Mapping):
        raise ValueError("runtime.notifications must be a mapping")
    backend = str(database.get("backend") or "").strip().lower()
    if backend != "sqlite":
        raise ValueError("runtime.database.backend must be sqlite")
    memory_backend = str(memory.get("backend") or "sqlite").strip().lower()
    if memory_backend not in {"sqlite", "none"}:
        raise ValueError("runtime.memory.backend must be sqlite or none")
    raw_packs = capabilities.get("default_packs")
    if not isinstance(raw_packs, (list, tuple)) or not raw_packs:
        raise ValueError("runtime.capabilities.default_packs must be a non-empty list")
    packs = tuple(
        dict.fromkeys(str(item).strip() for item in raw_packs if str(item).strip())
    )
    if not packs:
        raise ValueError("runtime capability default list is empty")
    paths = {
        "runtime.database.path": str(database.get("path") or "").strip(),
        "runtime.workspace.directory": str(workspace.get("directory") or "").strip(),
        "runtime.packages.directory": str(packages.get("directory") or "").strip(),
        "runtime.project_materials.directory": str(project_materials.get("directory") or "").strip(),
        "runtime.artifacts.directory": str(artifacts.get("directory") or "").strip(),
        "runtime.memory.path": str(memory.get("path") or "").strip(),
    }
    for name, value in paths.items():
        if not value:
            raise ValueError(f"{name} must be non-empty")
    context_defaults = RuntimeV3ContextDefaults(
        recent_observation_limit=int(context.get("recent_observation_limit", 12)),
        evidence_pointer_limit=int(context.get("evidence_pointer_limit", 24)),
        summary_chars=int(context.get("summary_chars", 800)),
        output_excerpt_chars=int(context.get("output_excerpt_chars", 600)),
        memory_record_limit=int(context.get("memory_record_limit", 8)),
    )
    if any(
        value < 1
        for value in (
            context_defaults.recent_observation_limit,
            context_defaults.evidence_pointer_limit,
            context_defaults.summary_chars,
            context_defaults.output_excerpt_chars,
            context_defaults.memory_record_limit,
        )
    ):
        raise ValueError("runtime.context numeric limits must be positive")
    admission_defaults = RuntimeV3AdmissionDefaults(
        max_active_runs_global=int(admission.get("max_active_runs_global", 0)),
        max_active_runs_per_project=int(admission.get("max_active_runs_per_project", 0)),
        max_active_runs_per_session=int(admission.get("max_active_runs_per_session", 1)),
        max_pending_plan_proposals=int(admission.get("max_pending_plan_proposals", 12)),
        plan_proposal_ttl_seconds=int(admission.get("plan_proposal_ttl_seconds", 86400)),
    )
    if admission_defaults.max_active_runs_global < 0 or admission_defaults.max_active_runs_per_project < 0:
        raise ValueError("runtime.admission count ceilings must be zero or positive")
    if admission_defaults.max_active_runs_per_session < 1:
        raise ValueError("runtime.admission numeric limits must be positive")
    if (
        admission_defaults.max_pending_plan_proposals < 1
        or admission_defaults.plan_proposal_ttl_seconds < 1
    ):
        raise ValueError("runtime.admission proposal limits must be positive")
    if admission_defaults.max_active_runs_per_session != 1:
        raise ValueError("runtime.admission.max_active_runs_per_session must remain 1")
    trigger_defaults = RuntimeV3TriggerQuotaDefaults(
        max_dispatches_per_day_global=int(
            trigger_quotas.get("max_dispatches_per_day_global", 0)
        ),
        max_active_dispatches_global=int(
            trigger_quotas.get("max_active_dispatches_global", 0)
        ),
        max_tokens_per_day_global=int(
            trigger_quotas.get("max_tokens_per_day_global", 0)
        ),
    )
    if any(
        value < 0
        for value in (
            trigger_defaults.max_dispatches_per_day_global,
            trigger_defaults.max_active_dispatches_global,
            trigger_defaults.max_tokens_per_day_global,
        )
    ):
        raise ValueError("runtime.trigger_quotas values must be zero or positive")
    notification_defaults = RuntimeV3NotificationDefaults(
        enabled=bool(notifications.get("enabled", True)),
        retention_limit=int(notifications.get("retention_limit", 200)),
    )
    if notification_defaults.retention_limit < 1:
        raise ValueError("runtime.notifications.retention_limit must be positive")
    return RuntimeV3Defaults(
        database_path=paths["runtime.database.path"],
        workspace_directory=paths["runtime.workspace.directory"],
        package_directory=paths["runtime.packages.directory"],
        project_materials_directory=paths["runtime.project_materials.directory"],
        artifact_directory=paths["runtime.artifacts.directory"],
        memory_enabled=bool(memory.get("enabled", False))
        and memory_backend != "none",
        memory_backend=memory_backend,
        memory_path=paths["runtime.memory.path"],
        context=context_defaults,
        admission=admission_defaults,
        trigger_quotas=trigger_defaults,
        notifications=notification_defaults,
        default_capability_packs=packs,
    )


@lru_cache(maxsize=8)
def load_runtime_capability_defaults(
    path: str | Path | None = None,
) -> tuple[str, ...]:
    return load_runtime_v3_defaults(path).default_capability_packs
