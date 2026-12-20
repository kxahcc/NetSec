"""Stable Runtime V3 model-configuration public facade.

The implementation is split by ownership: provider types, routing, catalog,
role profiles and local persistence.  Callers keep using this module as the
public import surface.
"""

from __future__ import annotations

from agent.providers.llm.reasoning import REASONING_EFFORT_LEVELS

from .model_provider_catalog import (
    MODEL_PROVIDER_BACKENDS,
    ModelProviderCapability,
    ModelProviderCapabilityCatalog,
    ModelProviderPreset,
    _context_window_hint,
    _local_no_key_provider,
    _provider_family,
    model_provider_capability,
    provider_presets,
)
from .model_provider_routing import (
    litellm_available as _litellm_available,
    resolve_provider_backend as _resolve_provider_backend,
)
from .model_provider_store import (
    LocalModelConfigStore,
    ModelProviderConfigDocument,
    _parse_dotenv,
    _quote_dotenv,
    _unquote_dotenv,
)
from .model_provider_types import (
    MODEL_CONFIG_SCHEMA_VERSION,
    ModelAgentRole,
    ModelProviderCheckRequest,
    ModelProviderDefaults,
    ModelProviderOverrides,
    ModelProviderRoute,
    ModelProviderStatus,
    ModelProviderUpdate,
    _coerce_optional,
    _empty_to_none,
    _has_override,
    _is_configured,
    model_defaults_from_env,
    resolve_model_provider_status,
)
from .model_role_profiles import (
    REASONING_EFFORT_PATTERN,
    ModelProviderCheckResponse,
    ModelRoleProfileDocument,
    ModelRoleProfileUpdate,
    RoleModelProviderStatus,
    _model_window_bounded_role_budget,
    _role_primary_auth_env,
    _role_primary_route,
    _validate_role,
    _validate_role_profile,
    _with_default_role_profiles,
    default_role_profile,
    resolve_role_model_provider_status,
)


def litellm_available() -> bool:
    """Return whether the canonical provider transport package is installed."""

    return _litellm_available()


def resolve_provider_backend(*, provider: str, backend: str | None) -> str:
    """Resolve an explicit/auto backend against the local installation."""

    return _resolve_provider_backend(
        provider=provider,
        backend=backend,
        litellm_installed=litellm_available(),
    )


def model_provider_capability_catalog(
    status: ModelProviderStatus,
    role_statuses: tuple[RoleModelProviderStatus, ...] = (),
) -> ModelProviderCapabilityCatalog:
    return ModelProviderCapabilityCatalog(
        litellm_available=litellm_available(),
        default_backend="litellm" if litellm_available() else "auto",
        presets=provider_presets(),
        active_provider=model_provider_capability(status),
        role_capabilities=tuple(
            model_provider_capability(item) for item in role_statuses
        ),
        reasoning_effort_options=REASONING_EFFORT_LEVELS,
    )


__all__ = [
    "MODEL_CONFIG_SCHEMA_VERSION",
    "MODEL_PROVIDER_BACKENDS",
    "REASONING_EFFORT_LEVELS",
    "REASONING_EFFORT_PATTERN",
    "ModelAgentRole",
    "ModelProviderCapability",
    "ModelProviderCapabilityCatalog",
    "ModelProviderCheckRequest",
    "ModelProviderCheckResponse",
    "ModelProviderConfigDocument",
    "ModelProviderDefaults",
    "ModelProviderOverrides",
    "ModelProviderPreset",
    "ModelProviderRoute",
    "ModelProviderStatus",
    "ModelProviderUpdate",
    "ModelRoleProfileDocument",
    "ModelRoleProfileUpdate",
    "LocalModelConfigStore",
    "RoleModelProviderStatus",
    "default_role_profile",
    "litellm_available",
    "model_defaults_from_env",
    "model_provider_capability",
    "model_provider_capability_catalog",
    "provider_presets",
    "resolve_model_provider_status",
    "resolve_provider_backend",
    "resolve_role_model_provider_status",
]
