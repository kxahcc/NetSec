"""Execution-environment profiles and adapter selection for Runtime V3."""

from .adapters import (
    create_browser_driver,
    create_process_runner,
    ephemeral_execution_boundary_reason,
    process_provider_kind,
    remote_python_runtime_binary,
    workspace_runtime_is_local,
)
from .profiles import (
    DEFAULT_CONFIG,
    DEFAULT_PROFILES,
    ENVIRONMENT_PROFILES_SCHEMA_VERSION,
    default_execution_environment,
    environment_profile_name_for_id,
    load_execution_environment,
    load_runtime_v3_environment_profile,
    load_runtime_v3_environment_by_id,
    load_runtime_v3_environment_profiles,
    resolve_execution_environment,
    runtime_v3_environment_operator_profiles_path,
    validate_runtime_v3_environment_profile,
)
from .target_lifecycle import (
    DockerCommandResult,
    DockerEphemeralTargetManager,
    TargetLifecycleError,
    TargetMaterialization,
)

__all__ = [
    "DEFAULT_CONFIG",
    "DEFAULT_PROFILES",
    "ENVIRONMENT_PROFILES_SCHEMA_VERSION",
    "create_browser_driver",
    "create_process_runner",
    "ephemeral_execution_boundary_reason",
    "default_execution_environment",
    "environment_profile_name_for_id",
    "load_execution_environment",
    "load_runtime_v3_environment_by_id",
    "load_runtime_v3_environment_profile",
    "load_runtime_v3_environment_profiles",
    "process_provider_kind",
    "remote_python_runtime_binary",
    "workspace_runtime_is_local",
    "resolve_execution_environment",
    "runtime_v3_environment_operator_profiles_path",
    "validate_runtime_v3_environment_profile",
    "DockerCommandResult",
    "DockerEphemeralTargetManager",
    "TargetLifecycleError",
    "TargetMaterialization",
]
