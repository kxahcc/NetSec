from __future__ import annotations

import os
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agent.providers.llm.reasoning import normalize_reasoning_effort

from .model_catalog import model_catalog_entry
from .model_provider_catalog import ModelProviderCapability, _context_window_hint
from .model_provider_types import (
    ModelAgentRole,
    ModelProviderCheckRequest,
    ModelProviderDefaults,
    ModelProviderOverrides,
    ModelProviderRoute,
    ModelProviderStatus,
    _has_override,
    resolve_model_provider_status,
)
from .runtime_v3_model_roles import (
    is_runtime_v3_model_role,
    runtime_v3_domain_model_role_names,
    runtime_v3_model_role_names,
)


REASONING_EFFORT_PATTERN = "^(none|minimal|low|medium|high|xhigh|max)$"
MODEL_WINDOW_CONTEXT_FRACTION = 0.9
MODEL_WINDOW_OUTPUT_FRACTION = 0.25
MODEL_WINDOW_OUTPUT_CAP = 16384
MODEL_WINDOW_MIN_FULL_REQUESTS = 2
MODEL_WINDOW_BUDGET_FLOOR_TOKENS = 64_000
MODEL_WINDOW_TOOL_CALL_FLOOR = 64
MODEL_WINDOW_TOOL_CALL_DIVISOR = 512
MODEL_WINDOW_TOOL_CALL_CAP = 2048
class ModelRoleProfileDocument(BaseModel):
    """Persisted role-level model policy.

    The profile stores routing and budget metadata only. Secret values remain in
    the local dotenv-style secret file under their configured auth_env name.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    role: str
    inherit_default: bool = True
    #: Routing inheritance and budget inheritance are separate decisions.
    #: Current role rows inherit the current budget defaults unless an operator
    #: explicitly locks a value.
    inherit_budget_default: bool = True
    provider: str | None = Field(default=None, min_length=1)
    backend: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_context_tokens: int | None = Field(default=None, ge=1024)
    max_output_tokens: int | None = Field(default=None, ge=128)
    reasoning_effort: str | None = Field(default=None, pattern=REASONING_EFFORT_PATTERN)
    per_run_token_budget: int | None = Field(default=None, ge=1024)
    max_tool_calls: int | None = Field(default=None, ge=0)
    fallback_chain: tuple[ModelProviderRoute, ...] = Field(default_factory=tuple)
    notes: str = ""
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = Field(default="system", min_length=1)

    def overrides(self) -> ModelProviderOverrides:
        return ModelProviderOverrides(
            provider=self.provider,
            backend=self.backend,
            model=self.model,
            base_url=self.base_url,
            api_path=self.api_path,
            auth_env=self.auth_env,
        )


class ModelRoleProfileUpdate(BaseModel):
    """User-supplied role model policy update.

    `api_key` is write-only and stored under the effective primary auth_env for
    this role. Fallback routes can reference their own auth_env values, but the
    current alpha UI/API only writes the primary role secret to avoid ambiguous
    secret routing.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    inherit_default: bool = True
    inherit_budget_default: bool = True
    provider: str | None = Field(default=None, min_length=1)
    backend: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_context_tokens: int | None = Field(default=None, ge=1024)
    max_output_tokens: int | None = Field(default=None, ge=128)
    reasoning_effort: str | None = Field(default=None, pattern=REASONING_EFFORT_PATTERN)
    per_run_token_budget: int | None = Field(default=None, ge=1024)
    max_tool_calls: int | None = Field(default=None, ge=0)
    fallback_chain: tuple[ModelProviderRoute, ...] = Field(default_factory=tuple)
    notes: str = ""
    api_key: str | None = Field(default=None, repr=False)
    clear_api_key: bool = False
    actor_id: str = Field(default="operator", min_length=1)

def _model_window_bounded_role_budget(
    *,
    max_context_tokens: int | None,
    max_output_tokens: int | None,
    per_run_token_budget: int | None,
    max_tool_calls: int | None,
    window_tokens: int | None,
) -> tuple[int | None, int | None, int | None, int | None]:
    """Bound a role profile budget by the active model context window.

    Returns ``(max_context_tokens, max_output_tokens, per_run_token_budget,
    max_tool_calls)``.  The rule is deliberately split by *why* a bound exists:

    - context uses at most 90% of the window and output at most 25% (capped at
      16k): these are physical caps, so the smaller value wins;
    - the per-claim token budget and the per-claim tool-call budget are operator
      intent.  A role that says 250k tokens / 24 tool calls means exactly that;
      the window only supplies a value when the profile leaves it unset.

    An earlier version applied ``max(configured, derived)`` to both of those,
    which silently replaced every role's setting: all eight roles resolved to
    256 tool calls (the per-role 16/24/32 became dead keys), a knowledge task's
    250k token stop became 1.31M, and the persistent run-agent ceiling -- 3x the
    per-claim value -- was inflated by the same factor.  The Settings page kept
    displaying the configured numbers the whole time, i.e. the control surface
    reported one value and the runtime enforced another.

    ``max_tool_calls=0`` stays the explicit "no per-claim cap" (persistent
    run-agents still get their run-level ceiling from ``runner_helpers``);
    ``None`` means "use the model-driven default".

    When the window is unknown, the role profile values are returned untouched
    so nothing becomes more restrictive than the operator configured.
    """

    if not window_tokens or window_tokens <= 0:
        return (max_context_tokens, max_output_tokens, per_run_token_budget, max_tool_calls)
    window = int(window_tokens)

    derived_context = max(1024, int(window * MODEL_WINDOW_CONTEXT_FRACTION))
    bounded_context = min(max_context_tokens or derived_context, derived_context)

    derived_output = max(1024, min(MODEL_WINDOW_OUTPUT_CAP, int(window * MODEL_WINDOW_OUTPUT_FRACTION)))
    bounded_output = min(max_output_tokens or derived_output, derived_output)

    budget_floor = max(
        MODEL_WINDOW_BUDGET_FLOOR_TOKENS,
        int(bounded_context) * MODEL_WINDOW_MIN_FULL_REQUESTS,
    )
    bounded_budget = max(per_run_token_budget or 0, budget_floor)

    derived_calls = min(
        MODEL_WINDOW_TOOL_CALL_CAP,
        max(MODEL_WINDOW_TOOL_CALL_FLOOR, int(window // MODEL_WINDOW_TOOL_CALL_DIVISOR)),
    )
    bounded_calls = derived_calls if max_tool_calls is None else max_tool_calls
    return bounded_context, bounded_output, bounded_budget, bounded_calls


class RoleModelProviderStatus(ModelProviderStatus):
    """Safe resolved runtime model policy for one Agent role."""

    role: str
    inherited_from_default: bool
    inherit_budget_default: bool = True
    profile_provider: str | None = None
    profile_backend: str | None = None
    profile_model: str | None = None
    profile_base_url: str | None = None
    profile_api_path: str | None = None
    profile_auth_env: str | None = None
    selected_route: str
    primary_configured: bool
    fallback_count: int = 0
    fallback_configured_count: int = 0
    fallback_routes: tuple[ModelProviderRoute, ...] = Field(default_factory=tuple)
    fallback_chain: tuple[ModelProviderStatus, ...] = Field(default_factory=tuple)
    temperature: float | None = None
    max_context_tokens: int | None = None
    max_output_tokens: int | None = None
    reasoning_effort: str | None = None
    per_run_token_budget: int | None = None
    max_tool_calls: int | None = None
    context_window_tokens: int | None = None
    notes: str = ""


class ModelProviderCheckResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    checked_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    model_provider: ModelProviderStatus | RoleModelProviderStatus
    capability: ModelProviderCapability
    live_probe: bool = False
    probe_status: str = "not_run"
    probe_error_type: str | None = None
    probe_error: str | None = None
    usage: dict[str, int] = Field(default_factory=dict)
    route_metadata: dict[str, Any] = Field(default_factory=dict)

def resolve_role_model_provider_status(
    defaults: ModelProviderDefaults,
    profile: ModelRoleProfileDocument,
    *,
    overrides: ModelProviderOverrides | None = None,
    environ: Mapping[str, str] | None = None,
) -> RoleModelProviderStatus:
    _validate_role_profile(profile)
    env = environ if environ is not None else os.environ
    primary_defaults, primary_overrides = _role_primary_route(defaults, profile)
    request_override = overrides if overrides and _has_override(overrides) else None
    primary_status = resolve_model_provider_status(
        primary_defaults,
        request_override or primary_overrides,
        environ=env,
    )
    primary_source = "request_override" if request_override else (
        f"role_profile:{profile.role}" if not profile.inherit_default or _has_override(profile.overrides()) else "role_inherits_default"
    )
    primary_status = primary_status.model_copy(update={"source": primary_source})
    fallback_statuses = tuple(
        resolve_model_provider_status(route.to_defaults(), environ=env).model_copy(
            update={"source": f"role_profile:{profile.role}:fallback:{index}"}
        )
        for index, route in enumerate(profile.fallback_chain, start=1)
    )
    selected_route = "primary"
    selected = primary_status
    if not request_override and not primary_status.configured:
        for index, fallback_status in enumerate(fallback_statuses, start=1):
            if fallback_status.configured:
                selected_route = f"fallback_{index}"
                selected = fallback_status
                break
    selected_metadata = model_catalog_entry(selected.provider, selected.model)
    window_tokens = (
        selected_metadata.context_window_tokens
        if selected_metadata is not None and selected_metadata.context_window_tokens
        else _context_window_hint(selected.model)
    )
    budget_profile = (
        default_role_profile(profile.role)
        if profile.inherit_budget_default
        else profile
    )
    reasoning_effort = normalize_reasoning_effort(budget_profile.reasoning_effort) or None
    effective_context, effective_output, effective_budget, effective_calls = _model_window_bounded_role_budget(
        max_context_tokens=budget_profile.max_context_tokens,
        max_output_tokens=budget_profile.max_output_tokens,
        per_run_token_budget=budget_profile.per_run_token_budget,
        max_tool_calls=budget_profile.max_tool_calls,
        window_tokens=window_tokens,
    )
    selected_payload = selected.model_dump(mode="python")
    selected_payload.pop("inherit_default", None)
    selected_payload.pop("owner_user_id", None)
    return RoleModelProviderStatus(
        **selected_payload,
        role=profile.role,
        inherit_default=profile.inherit_default,
        inherit_budget_default=profile.inherit_budget_default,
        inherited_from_default=profile.inherit_default and not _has_override(profile.overrides()),
        profile_provider=profile.provider,
        profile_backend=profile.backend,
        profile_model=profile.model,
        profile_base_url=profile.base_url,
        profile_api_path=profile.api_path,
        profile_auth_env=profile.auth_env,
        selected_route=selected_route,
        primary_configured=primary_status.configured,
        fallback_count=len(fallback_statuses),
        fallback_configured_count=sum(1 for item in fallback_statuses if item.configured),
        fallback_routes=profile.fallback_chain,
        fallback_chain=fallback_statuses,
        temperature=profile.temperature,
        max_context_tokens=effective_context,
        max_output_tokens=effective_output,
        reasoning_effort=reasoning_effort,
        per_run_token_budget=effective_budget,
        max_tool_calls=effective_calls,
        context_window_tokens=window_tokens,
        notes=profile.notes,
    )

def default_role_profile(role: ModelAgentRole | str) -> ModelRoleProfileDocument:
    role_name = _validate_role(role)
    agent_values: dict[str, int | float | str | None] = {
        "temperature": 0.1,
        "max_context_tokens": 900_000,
        "max_output_tokens": 12288,
        "reasoning_effort": "low",
        "per_run_token_budget": 1_500_000,
        "max_tool_calls": 256,
    }
    judge_values: dict[str, int | float | str | None] = {
        "temperature": 0.0,
        "max_context_tokens": 900_000,
        "max_output_tokens": 16384,
        "reasoning_effort": "low",
        "per_run_token_budget": 300_000,
        "max_tool_calls": 48,
    }
    if role_name == "main_agent":
        values = {
            **agent_values,
            "notes": "Primary Runtime V3 Agent. Understands the objective, plans, selects capabilities, delegates when useful and drives the run to an evidence-bound result.",
        }
    elif role_name == "evidence_judge":
        values = {
            **judge_values,
            "notes": "Independent Runtime V3 evidence judge. Decides whether target-bound evidence supports a claim before it becomes canonical.",
        }
    elif role_name == "objective_verifier":
        values = {
            **judge_values,
            "max_output_tokens": 8192,
            "notes": "Independent Runtime V3 objective verifier. Confirms the requested deliverable and external evaluator verdict without inventing evidence.",
        }
    elif role_name in runtime_v3_domain_model_role_names():
        values = {
            **agent_values,
            "notes": "Runtime V3 domain Agent. Applies domain guidance and Skills to the objective while choosing capabilities, delegation and evidence-backed conclusions.",
        }
    else:
        raise ValueError(f"unsupported Runtime V3 model role {role_name!r}")
    return ModelRoleProfileDocument(role=role_name, **values)

def _with_default_role_profiles(document: ModelProviderConfigDocument) -> ModelProviderConfigDocument:
    profiles: dict[str, ModelRoleProfileDocument] = {
        role: default_role_profile(role)
        for role in runtime_v3_model_role_names()
    }
    persisted: dict[str, ModelRoleProfileDocument] = {}
    for raw_role, profile in document.role_profiles.items():
        raw_value = str(raw_role or "").strip()
        if not is_runtime_v3_model_role(raw_value):
            raise ValueError(f"unsupported model role {raw_value!r}")
        role = _validate_role(raw_value)
        if profile.role != role:
            profile = profile.model_copy(update={"role": role})
        persisted[role] = profile
    profiles.update(persisted)
    return document.model_copy(update={"role_profiles": profiles})


def _validate_role(role: ModelAgentRole | str) -> str:
    normalized = str(role or "").strip()
    if is_runtime_v3_model_role(normalized):
        return normalized
    expected = runtime_v3_model_role_names()
    raise ValueError(f"unsupported model role {role!r}; expected one of {', '.join(expected)}")


def _validate_role_profile(profile: ModelRoleProfileDocument) -> None:
    if not profile.inherit_default and (not profile.provider or not profile.model):
        raise ValueError("role profiles with inherit_default=false must provide provider and model")


def _role_primary_route(
    defaults: ModelProviderDefaults,
    profile: ModelRoleProfileDocument,
) -> tuple[ModelProviderDefaults, ModelProviderOverrides | None]:
    if profile.inherit_default:
        return defaults, profile.overrides()
    _validate_role_profile(profile)
    return (
        ModelProviderDefaults(
            provider=profile.provider or defaults.provider,
            backend=profile.backend or defaults.backend,
            model=profile.model or defaults.model,
            base_url=profile.base_url,
            api_path=profile.api_path,
            auth_env=profile.auth_env,
        ),
        None,
    )


def _role_primary_auth_env(defaults: ModelProviderDefaults, profile: ModelRoleProfileDocument) -> str | None:
    primary_defaults, primary_overrides = _role_primary_route(defaults, profile)
    return _coerce_optional(primary_overrides.auth_env, primary_defaults.auth_env) if primary_overrides else primary_defaults.auth_env

__all__ = [
    "REASONING_EFFORT_PATTERN",
    "ModelRoleProfileDocument",
    "ModelRoleProfileUpdate",
    "RoleModelProviderStatus",
    "ModelProviderCheckResponse",
    "_model_window_bounded_role_budget",
    "resolve_role_model_provider_status",
    "default_role_profile",
    "_with_default_role_profiles",
    "_validate_role",
    "_validate_role_profile",
    "_role_primary_route",
    "_role_primary_auth_env",
]
