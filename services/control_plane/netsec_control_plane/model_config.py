from __future__ import annotations

import json
import os
import importlib.util
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .runtime_v3_model_roles import (
    is_runtime_v3_model_role,
    runtime_v3_role_replacements,
    runtime_v3_domain_model_role_names,
    runtime_v3_model_role_names,
)

from agent.llm.litellm_provider import (
    litellm_api_base,
    litellm_custom_provider,
    litellm_model_name,
    provider_key,
    provider_prefers_direct_client,
)

MODEL_CONFIG_SCHEMA_VERSION = "netsec-v2-model-provider/1"
ModelAgentRole = Literal[
    "supervisor",
    "web_asset_intelligence",
    "host_pentest",
    "knowledge",
    "skill_distiller",
    "skill_reviewer",
    "evidence_judge",
    "report_writer",
]
MODEL_AGENT_ROLES: tuple[ModelAgentRole, ...] = (
    "supervisor",
    "web_asset_intelligence",
    "host_pentest",
    "knowledge",
    "skill_distiller",
    "skill_reviewer",
    "evidence_judge",
    "report_writer",
)

MODEL_PROVIDER_BACKENDS: tuple[str, ...] = (
    "auto",
    "litellm",
    "openai_compatible",
    "ollama",
    "recorded_replay",
)


class ModelProviderDefaults(BaseModel):
    """Operator-visible defaults for V2 model routing.

    The control plane only stores provider connection metadata and the name of
    the environment variable that contains a secret. It never exposes the
    secret value through API responses or Web UI rendering.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str = Field(default="deepseek_official", min_length=1)
    backend: str = Field(default="auto", min_length=1)
    model: str = Field(default="deepseek-v4-pro", min_length=1)
    base_url: str | None = Field(default="https://api.deepseek.com")
    api_path: str | None = Field(default="/chat/completions")
    auth_env: str | None = Field(default="DEEPSEEK_API_KEY")


class ModelProviderOverrides(BaseModel):
    """Per-preview/prepare model routing overrides supplied by the operator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str | None = Field(default=None, min_length=1)
    backend: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None


class ModelProviderRoute(BaseModel):
    """Non-secret provider route used by role profiles and fallback chains."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str = Field(min_length=1)
    backend: str = Field(default="auto", min_length=1)
    model: str = Field(min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    label: str = ""
    reason: str = ""

    def to_defaults(self) -> ModelProviderDefaults:
        return ModelProviderDefaults(
            provider=self.provider,
            backend=self.backend,
            model=self.model,
            base_url=self.base_url,
            api_path=self.api_path,
            auth_env=self.auth_env,
        )


class ModelProviderStatus(BaseModel):
    """Safe status returned to clients.

    `configured` means either the provider does not require a local secret, or
    the configured environment variable is present in the control-plane process.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str
    backend: str = "auto"
    resolved_backend: str = "auto"
    model: str
    base_url: str | None
    api_path: str | None
    auth_env: str | None
    configured: bool
    source: str
    config_path: str | None = None
    secret_path: str | None = None
    secret_configured_by: str | None = None
    # Tenant-scoped model routing: True when this status is inherited from the
    # global/admin default instead of a user-owned override file.
    inherit_default: bool = True
    owner_user_id: str | None = None
    # Engagement-wide budgets editable from the Web role model settings.
    global_uncached_token_budget: int = Field(default=1_000_000, ge=0)
    global_cost_budget_usd: float = Field(default=0.0, ge=0)
    # Secondary net for a pathological tool loop.  Anchored on recorded runs: a
    # healthy single-target run issues ~200-300 tool calls and a long
    # multi-target run ~600-800, so 2000 is ~3x a long run and ~10x a
    # single-target run -- it never truncates legitimate work, while a runaway
    # (one recorded run issued 595 calls, 340 of them identical curl retries) is
    # stopped.  0 disables it.
    global_tool_call_budget: int = Field(default=2000, ge=0)


class ModelProviderPreset(BaseModel):
    """Operator-facing provider preset, without pinning the product to a static model list."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str
    backend: str = "litellm"
    label: str
    default_base_url: str | None = None
    default_api_path: str | None = "/chat/completions"
    default_auth_env: str | None = None
    requires_api_key: bool = True
    family: str = ""
    notes: str = ""


class ModelProviderCapability(BaseModel):
    """Safe provider capability view used by Web and readiness checks."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = "netsec-v2-model-provider-capability/1"
    provider: str
    backend: str
    resolved_backend: str
    model: str
    configured: bool
    requires_api_key: bool
    auth_env: str | None = None
    base_url: str | None = None
    api_path: str | None = None
    litellm_available: bool
    litellm_model: str
    api_base_hint: str | None = None
    custom_llm_provider: str | None = None
    supports_tool_calling: bool
    supports_json_mode: bool
    supports_streaming: bool
    supports_prompt_cache: bool = False
    supports_multimodal: bool = False
    context_window_tokens: int | None = None
    provider_family: str = ""
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    recommended_backend: str = "litellm"


class ModelProviderCapabilityCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = "netsec-v2-model-provider-capability-catalog/1"
    litellm_available: bool
    default_backend: str
    supported_backends: tuple[str, ...] = MODEL_PROVIDER_BACKENDS
    presets: tuple[ModelProviderPreset, ...] = Field(default_factory=tuple)
    active_provider: ModelProviderCapability
    role_capabilities: tuple[ModelProviderCapability, ...] = Field(default_factory=tuple)


class ModelProviderCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    role: str | None = Field(default=None, max_length=120)
    model_overrides: ModelProviderOverrides = Field(default_factory=ModelProviderOverrides)
    live_probe: bool = False
    include_tools: bool = True
    actor_id: str = Field(default="operator", min_length=1)


class ModelRoleProfileDocument(BaseModel):
    """Persisted role-level model policy.

    The profile stores routing and budget metadata only. Secret values remain in
    the local dotenv-style secret file under their configured auth_env name.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    role: str
    inherit_default: bool = True
    #: Routing inheritance and budget inheritance are separate decisions. Old
    #: config files copied the then-current budget defaults into every role while
    #: still saying ``inherit_default=true``, which made later code-side budget
    #: fixes invisible. A missing field defaults to true, so those legacy rows
    #: follow the current role defaults unless an operator explicitly locks one.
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
    reasoning_effort: str | None = Field(default=None, pattern="^(low|high|max)$")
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
    reasoning_effort: str | None = Field(default=None, pattern="^(low|high|max)$")
    per_run_token_budget: int | None = Field(default=None, ge=1024)
    max_tool_calls: int | None = Field(default=None, ge=0)
    fallback_chain: tuple[ModelProviderRoute, ...] = Field(default_factory=tuple)
    notes: str = ""
    api_key: str | None = Field(default=None, repr=False)
    clear_api_key: bool = False
    actor_id: str = Field(default="operator", min_length=1)


# Model-window-driven budget policy.  Mature agent runtimes derive context,
# output, per-run token and tool-call budgets from the active model's context
# window instead of applying fixed role constants, so the same role profile
# scales up automatically when a larger-window model is selected.  Two kinds of
# bound live here and must not be confused:
#
# * physical caps -- context/output can never exceed the model's own window, so
#   the smaller of (role value, window-derived value) wins;
# * defaults for unset values -- the per-claim token budget and the per-claim
#   tool-call budget are operator intent and are honoured exactly when set.
MODEL_WINDOW_CONTEXT_FRACTION = 0.9
MODEL_WINDOW_OUTPUT_FRACTION = 0.25
MODEL_WINDOW_OUTPUT_CAP = 16384
# A claim must be able to afford at least this many full-context requests, or it
# stops on its first turn and immediately re-claims (the 280-checkpoint loop).
# This is a sanity floor tied to the role's *own* context, not a window-scaled
# override: every shipped role value sits above it.
MODEL_WINDOW_MIN_FULL_REQUESTS = 2
MODEL_WINDOW_BUDGET_FLOOR_TOKENS = 64_000
MODEL_WINDOW_TOOL_CALL_FLOOR = 64
MODEL_WINDOW_TOOL_CALL_DIVISOR = 512
MODEL_WINDOW_TOOL_CALL_CAP = 2048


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


class ModelProviderUpdate(BaseModel):
    """User-supplied local model configuration.

    `api_key` is write-only. It is accepted by the API so the local operator can
    configure Kali from the Web console, but it is not persisted in JSON and is
    never returned in a response.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str | None = Field(default=None, min_length=1)
    backend: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    # True resets the tenant override back to the global/admin default.
    inherit_default: bool | None = Field(default=None)
    global_uncached_token_budget: int | None = Field(default=None, ge=0)
    global_cost_budget_usd: float | None = Field(default=None, ge=0)
    global_tool_call_budget: int | None = Field(default=None, ge=0)
    api_key: str | None = Field(default=None, repr=False)
    clear_api_key: bool = False
    actor_id: str = Field(default="operator", min_length=1)


class ModelProviderConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = MODEL_CONFIG_SCHEMA_VERSION
    provider: str = Field(min_length=1)
    backend: str = Field(default="auto", min_length=1)
    model: str = Field(min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    role_profiles: dict[str, ModelRoleProfileDocument] = Field(default_factory=dict)
    # Engagement-wide hard budgets. 0 means "use the server/env default" (the
    # daemon resolves an effective value at startup). These live on the model
    # config document so the Web "role model settings" page can expose a single
    # "总预算" (global) control alongside the per-role budgets.
    global_uncached_token_budget: int = Field(default=1_000_000, ge=0)
    global_cost_budget_usd: float = Field(default=0.0, ge=0)
    global_tool_call_budget: int = Field(default=2000, ge=0)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = Field(default="operator", min_length=1)

    def to_defaults(self) -> ModelProviderDefaults:
        return ModelProviderDefaults(
            provider=self.provider,
            backend=self.backend,
            model=self.model,
            base_url=self.base_url,
            api_path=self.api_path,
            auth_env=self.auth_env,
        )




class LocalModelConfigStore:
    """Local editable provider settings backed by ignored runtime files.

    The JSON config stores non-secret routing metadata. API keys are stored in a
    dotenv-style file under `runtime/secrets/`, which is ignored by git and only
    read by the local process that launches Host Agent runs.
    """

    def __init__(
        self,
        defaults: ModelProviderDefaults,
        *,
        config_path: Path | None = None,
        secret_path: Path | None = None,
        environ: Mapping[str, str] | None = None,
        secret_store: Any | None = None,
    ) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        self.initial_defaults = defaults
        self.config_path = config_path or repo_root / "runtime" / "config" / "model-provider.json"
        self.secret_path = secret_path or repo_root / "runtime" / "secrets" / "model-provider.env"
        self.environ = environ
        self.secret_store = secret_store

    def paths_for(self, owner: str | None = None) -> tuple[Path, Path]:
        """Return (config_path, secret_path) for a tenant scope.

        Tenant overrides live next to the global files under a
        ``model-provider/<owner>`` subdirectory, so custom config roots (tests,
        installations) keep the same relative layout as the product default.
        """
        if not owner:
            return self.config_path, self.secret_path
        safe = "".join(ch for ch in str(owner).strip() if ch.isalnum() or ch in {"-", "_"})
        if not safe:
            safe = "user"
        return (
            self.config_path.parent / "model-provider" / f"{safe}.json",
            self.secret_path.parent / "model-provider" / f"{safe}.env",
        )

    def get_defaults(self) -> ModelProviderDefaults:
        return self.get_config_document().to_defaults()

    def get_config_document(self, owner: str | None = None) -> ModelProviderConfigDocument:
        config_path, _secret_path = self.paths_for(owner)
        if not config_path.exists():
            return _with_default_role_profiles(
                ModelProviderConfigDocument(
                    provider=self.initial_defaults.provider,
                    backend=self.initial_defaults.backend,
                    model=self.initial_defaults.model,
                    base_url=self.initial_defaults.base_url,
                    api_path=self.initial_defaults.api_path,
                    auth_env=self.initial_defaults.auth_env,
                    role_profiles={},
                )
            )
        with config_path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        document = ModelProviderConfigDocument.model_validate(payload)
        if document.schema_version != MODEL_CONFIG_SCHEMA_VERSION:
            raise ValueError(
                f"unsupported model provider config schema {document.schema_version!r}; "
                f"expected {MODEL_CONFIG_SCHEMA_VERSION!r}"
            )
        return _with_default_role_profiles(document)

    def get_status(
        self,
        overrides: ModelProviderOverrides | None = None,
        owner: str | None = None,
    ) -> ModelProviderStatus:
        config_path, secret_path = self.paths_for(owner)
        document = self.get_config_document(owner)
        env = self.effective_environment(owner)
        status = resolve_model_provider_status(document.to_defaults(), overrides, environ=env)
        secret_env = self.secret_environment(owner)
        process_env = self.environ if self.environ is not None else os.environ
        if status.auth_env and status.auth_env in secret_env:
            secret_configured_by = "runtime_secret_file"
        elif status.auth_env and process_env.get(status.auth_env):
            secret_configured_by = "process_environment"
        else:
            secret_configured_by = None
        inherit_default = owner is None or not config_path.exists()
        return status.model_copy(
            update={
                "config_path": str(config_path),
                "secret_path": str(secret_path),
                "secret_configured_by": secret_configured_by,
                "inherit_default": inherit_default,
                "owner_user_id": owner,
                "global_uncached_token_budget": document.global_uncached_token_budget,
                "global_cost_budget_usd": document.global_cost_budget_usd,
                "global_tool_call_budget": document.global_tool_call_budget,
            }
        )

    def get_role_status(
        self,
        role: ModelAgentRole | str,
        overrides: ModelProviderOverrides | None = None,
        owner: str | None = None,
    ) -> RoleModelProviderStatus:
        config_path, _secret_path = self.paths_for(owner)
        status = resolve_role_model_provider_status(
            self.get_config_document(owner).to_defaults(),
            self.get_role_profile(role, owner),
            overrides=overrides,
            environ=self.effective_environment(owner),
        )
        return status.model_copy(
            update={
                "config_path": str(config_path),
                "owner_user_id": owner,
            }
        )

    def list_role_statuses(self, owner: str | None = None) -> tuple[RoleModelProviderStatus, ...]:
        return tuple(self.get_role_status(role, owner=owner) for role in MODEL_AGENT_ROLES)

    def list_v3_role_statuses(self, owner: str | None = None) -> tuple[RoleModelProviderStatus, ...]:
        return tuple(self.get_role_status(role, owner=owner) for role in runtime_v3_model_role_names())

    def get_role_profile(
        self,
        role: ModelAgentRole | str,
        owner: str | None = None,
    ) -> ModelRoleProfileDocument:
        role_name = _validate_role(role)
        return self.get_config_document(owner).role_profiles.get(role_name) or default_role_profile(role_name)

    def update(
        self,
        update: ModelProviderUpdate,
        owner: str | None = None,
    ) -> ModelProviderStatus:
        config_path, secret_path = self.paths_for(owner)
        if owner and update.inherit_default is True:
            # Tenant asks to inherit the global default: drop the override
            # file and any tenant secret instead of writing an empty doc.
            if config_path.exists():
                config_path.unlink()
            if secret_path.exists():
                secret_path.unlink()
            return self.get_status(owner=owner)
        current_document = self.get_config_document(owner)
        current = current_document.to_defaults()
        auth_env = (
            _empty_to_none(update.auth_env)
            if "auth_env" in update.model_fields_set
            else current.auth_env
        )
        document = ModelProviderConfigDocument(
            provider=update.provider or current.provider,
            backend=update.backend or current.backend,
            model=update.model or current.model,
            base_url=(
                _empty_to_none(update.base_url)
                if "base_url" in update.model_fields_set
                else current.base_url
            ),
            api_path=(
                _empty_to_none(update.api_path)
                if "api_path" in update.model_fields_set
                else current.api_path
            ),
            auth_env=auth_env,
            role_profiles=current_document.role_profiles,
            global_uncached_token_budget=(
                update.global_uncached_token_budget
                if update.global_uncached_token_budget is not None
                else 0
            )
            if "global_uncached_token_budget" in update.model_fields_set
            else current_document.global_uncached_token_budget,
            global_cost_budget_usd=(
                update.global_cost_budget_usd
                if update.global_cost_budget_usd is not None
                else 0.0
            )
            if "global_cost_budget_usd" in update.model_fields_set
            else current_document.global_cost_budget_usd,
            global_tool_call_budget=(
                update.global_tool_call_budget
                if update.global_tool_call_budget is not None
                else (
                    update.global_tool_call_budget
                    if "global_tool_call_budget" in update.model_fields_set
                    else current_document.global_tool_call_budget
                )
            ),
            updated_by=update.actor_id,
        )
        self._write_json(document.model_dump(mode="json"), owner=owner)
        if update.clear_api_key:
            self._clear_secret(auth_env, owner=owner)
        elif update.api_key:
            if not auth_env:
                raise ValueError("auth_env is required when api_key is provided")
            self._write_secret(auth_env, update.api_key, owner=owner)
        return self.get_status(owner=owner)

    def update_role_profile(
        self,
        role: ModelAgentRole | str,
        update: ModelRoleProfileUpdate,
        owner: str | None = None,
    ) -> RoleModelProviderStatus:
        role_name = _validate_role(role)
        current_document = self.get_config_document(owner)
        existing = current_document.role_profiles.get(role_name) or default_role_profile(role_name)
        current_default = default_role_profile(role_name)
        budget_fields = (
            "max_context_tokens",
            "max_output_tokens",
            "per_run_token_budget",
            "max_tool_calls",
        )
        budget_custom = any(
            field in update.model_fields_set
            and getattr(update, field) is not None
            and getattr(update, field) != getattr(current_default, field)
            for field in budget_fields
        )

        def _merged(field_name: str, new_value: Any, existing_value: Any) -> Any:
            # Only fields the caller actually supplied are applied; everything
            # else keeps the persisted role profile value. Without this, a
            # partial PATCH/PUT (e.g. only temperature) would null out the
            # inherited provider/backend/base_url and brick model routing.
            return new_value if field_name in update.model_fields_set else existing_value

        profile = ModelRoleProfileDocument(
            role=role_name,
            inherit_default=_merged("inherit_default", update.inherit_default, existing.inherit_default),
            inherit_budget_default=(
                update.inherit_budget_default
                if "inherit_budget_default" in update.model_fields_set
                else existing.inherit_budget_default and not budget_custom
            ),
            provider=_empty_to_none(_merged("provider", update.provider, existing.provider)),
            backend=_empty_to_none(_merged("backend", update.backend, existing.backend)),
            model=_empty_to_none(_merged("model", update.model, existing.model)),
            base_url=_empty_to_none(_merged("base_url", update.base_url, existing.base_url)),
            api_path=_empty_to_none(_merged("api_path", update.api_path, existing.api_path)),
            auth_env=_empty_to_none(_merged("auth_env", update.auth_env, existing.auth_env)),
            temperature=_merged("temperature", update.temperature, existing.temperature),
            max_context_tokens=_merged("max_context_tokens", update.max_context_tokens, existing.max_context_tokens),
            max_output_tokens=_merged("max_output_tokens", update.max_output_tokens, existing.max_output_tokens),
            reasoning_effort=_merged("reasoning_effort", update.reasoning_effort, existing.reasoning_effort),
            per_run_token_budget=_merged("per_run_token_budget", update.per_run_token_budget, existing.per_run_token_budget),
            max_tool_calls=_merged("max_tool_calls", update.max_tool_calls, existing.max_tool_calls),
            fallback_chain=_merged("fallback_chain", update.fallback_chain, existing.fallback_chain),
            notes=_merged("notes", update.notes, existing.notes),
            updated_at=datetime.now(timezone.utc),
            updated_by=update.actor_id,
        )
        _validate_role_profile(profile)
        profiles = dict(current_document.role_profiles)
        profiles[role_name] = profile
        document = current_document.model_copy(
            update={
                "role_profiles": profiles,
                "updated_at": datetime.now(timezone.utc),
                "updated_by": update.actor_id,
            }
        )
        self._write_json(document.model_dump(mode="json"), owner=owner)
        auth_env = _role_primary_auth_env(current_document.to_defaults(), profile)
        if update.clear_api_key:
            self._clear_secret(auth_env, owner=owner)
        elif update.api_key:
            if not auth_env:
                raise ValueError("auth_env is required when api_key is provided")
            self._write_secret(auth_env, update.api_key, owner=owner)
        return self.get_role_status(role_name, owner=owner)

    def effective_environment(self, owner: str | None = None) -> dict[str, str]:
        env = dict(self.environ if self.environ is not None else os.environ)
        env.update(self.secret_environment(owner))
        return env

    def secret_environment(self, owner: str | None = None) -> dict[str, str]:
        _config_path, secret_path = self.paths_for(owner)
        if self.secret_store is not None and not owner:
            encrypted = {
                name: self.secret_store.get_secret(name)
                for name in self.secret_store.list_names()
            }
            legacy = (
                _parse_dotenv(secret_path.read_text(encoding="utf-8"))
                if secret_path.exists()
                else {}
            )
            if encrypted:
                # The encrypted store is normally updated together with the
                # plaintext mirror. An operator migration or a failed partial
                # write can still leave the two generations out of sync. The
                # worker-facing dotenv is the newer generation when its file
                # timestamp is greater; otherwise the encrypted store wins.
                # This prevents both H17 (stale worker key) and the inverse
                # failure where a newer dotenv is shadowed by an old vault.
                encrypted_path = getattr(self.secret_store, "data_path", None)
                try:
                    dotenv_is_newer = bool(
                        legacy
                        and secret_path.stat().st_mtime_ns
                        > encrypted_path.stat().st_mtime_ns
                    )
                except (AttributeError, OSError):
                    dotenv_is_newer = False
                return {**encrypted, **legacy} if dotenv_is_newer else encrypted
            # Migration fallback: an existing plaintext dotenv from before the
            # encrypted store is imported once so upgraded deployments keep
            # their model key without manual re-entry (G66).
            if legacy:
                for key, value in legacy.items():
                    self.secret_store.set_secret(key, value)
                return legacy
            return {}
        if not secret_path.exists():
            return {}
        return _parse_dotenv(secret_path.read_text(encoding="utf-8"))

    def _write_json(self, payload: dict, owner: str | None = None) -> None:
        config_path, _secret_path = self.paths_for(owner)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = config_path.with_suffix(config_path.suffix + ".tmp")
        temp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        temp_path.replace(config_path)

    def _write_secret(self, auth_env: str, api_key: str, owner: str | None = None) -> None:
        _config_path, secret_path = self.paths_for(owner)
        secret_path.parent.mkdir(parents=True, exist_ok=True)
        if self.secret_store is not None and not owner:
            self.secret_store.set_secret(auth_env, api_key)
        # The in-process (and external) Agent worker loads the key by reading
        # ``model_secret_path`` as a plaintext dotenv, not through the encrypted
        # store.  Keep that dotenv mirror in sync so a key saved from the Web
        # UI is actually the key the worker presents to the provider; otherwise
        # the encrypted store holds the new key while the worker keeps sending
        # the stale legacy key forever.
        secrets = _parse_dotenv(secret_path.read_text(encoding="utf-8")) if secret_path.exists() else {}
        secrets[auth_env] = api_key
        self._write_dotenv(secrets, owner=owner)

    def _write_dotenv(self, secrets: Mapping[str, str], owner: str | None = None) -> None:
        _config_path, secret_path = self.paths_for(owner)
        secret_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = secret_path.with_suffix(secret_path.suffix + ".tmp")
        content = "".join(f"{key}={_quote_dotenv(value)}\n" for key, value in sorted(secrets.items()))
        temp_path.write_text(content, encoding="utf-8")
        temp_path.replace(secret_path)

    def _clear_secret(self, auth_env: str | None = None, owner: str | None = None) -> None:
        if self.secret_store is not None and not owner:
            if not auth_env:
                for name in self.secret_store.list_names():
                    self.secret_store.delete(name)
                return
            self.secret_store.delete(auth_env)
            return
        _config_path, secret_path = self.paths_for(owner)
        if secret_path.exists():
            if not auth_env:
                secret_path.unlink()
                return
            secrets = self.secret_environment(owner)
            secrets.pop(auth_env, None)
            if secrets:
                self._write_dotenv(secrets, owner=owner)
            else:
                secret_path.unlink()


def model_defaults_from_env(environ: Mapping[str, str] | None = None) -> ModelProviderDefaults:
    env = environ if environ is not None else os.environ
    return ModelProviderDefaults(
        provider=env.get("NETSEC_V2_LLM_PROVIDER", "deepseek_official"),
        backend=env.get("NETSEC_V2_LLM_BACKEND", "auto"),
        model=env.get("NETSEC_V2_LLM_MODEL", "deepseek-v4-pro"),
        base_url=env.get("NETSEC_V2_LLM_BASE_URL", "https://api.deepseek.com"),
        api_path=env.get("NETSEC_V2_LLM_API_PATH", "/chat/completions"),
        auth_env=env.get("NETSEC_V2_LLM_AUTH_ENV", "DEEPSEEK_API_KEY"),
    )


def resolve_model_provider_status(
    defaults: ModelProviderDefaults,
    overrides: ModelProviderOverrides | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> ModelProviderStatus:
    env = environ if environ is not None else os.environ
    override = overrides or ModelProviderOverrides()
    auth_env = _coerce_optional(override.auth_env, defaults.auth_env)
    provider = override.provider or defaults.provider
    backend = override.backend or defaults.backend
    resolved_backend = resolve_provider_backend(provider=provider, backend=backend)
    base_url = _coerce_optional(override.base_url, defaults.base_url)
    api_path = _coerce_optional(override.api_path, defaults.api_path)
    return ModelProviderStatus(
        provider=provider,
        backend=backend,
        resolved_backend=resolved_backend,
        model=override.model or defaults.model,
        base_url=base_url,
        api_path=api_path,
        auth_env=auth_env,
        configured=_is_configured(
            provider=provider,
            resolved_backend=resolved_backend,
            base_url=base_url,
            api_path=api_path,
            auth_env=auth_env,
            environ=env,
        ),
        source="request_override" if _has_override(override) else "control_plane_default",
    )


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
    window_tokens = _context_window_hint(selected.model)
    budget_profile = (
        default_role_profile(profile.role)
        if profile.inherit_budget_default
        else profile
    )
    reasoning_effort = str(budget_profile.reasoning_effort or "").strip().lower() or None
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


def model_provider_capability_catalog(
    status: ModelProviderStatus,
    role_statuses: tuple[RoleModelProviderStatus, ...] = (),
) -> ModelProviderCapabilityCatalog:
    return ModelProviderCapabilityCatalog(
        litellm_available=litellm_available(),
        default_backend="auto",
        presets=provider_presets(),
        active_provider=model_provider_capability(status),
        role_capabilities=tuple(model_provider_capability(item) for item in role_statuses),
    )


def provider_presets() -> tuple[ModelProviderPreset, ...]:
    return (
        ModelProviderPreset(
            provider="openai",
            label="OpenAI",
            default_base_url="https://api.openai.com/v1",
            default_api_path="/chat/completions",
            default_auth_env="OPENAI_API_KEY",
            family="international_cloud",
            notes="Use model names from the selected account/project; LiteLLM handles OpenAI chat/tool calls.",
        ),
        ModelProviderPreset(
            provider="anthropic",
            label="Anthropic Claude",
            default_base_url=None,
            default_api_path="/chat/completions",
            default_auth_env="ANTHROPIC_API_KEY",
            family="international_cloud",
            notes="Claude models are routed through LiteLLM with Anthropic-compatible tool call normalization.",
        ),
        ModelProviderPreset(
            provider="google_gemini",
            label="Google Gemini",
            default_base_url=None,
            default_api_path="/chat/completions",
            default_auth_env="GEMINI_API_KEY",
            family="international_cloud",
            notes="Gemini routing uses LiteLLM; keep model names configurable instead of pinning a static list.",
        ),
        ModelProviderPreset(
            provider="deepseek_official",
            label="DeepSeek",
            default_base_url="https://api.deepseek.com",
            default_api_path="/chat/completions",
            default_auth_env="DEEPSEEK_API_KEY",
            family="domestic_cloud",
            notes="Default NetSec route; prefers LiteLLM and falls back to the built-in OpenAI-compatible client when LiteLLM is unavailable.",
        ),
        ModelProviderPreset(
            provider="dashscope",
            label="Alibaba Cloud DashScope / Qwen",
            default_base_url="https://dashscope.aliyuncs.com/compatible-mode/v1",
            default_api_path="/chat/completions",
            default_auth_env="DASHSCOPE_API_KEY",
            family="domestic_cloud",
            notes="Use Qwen/DashScope model identifiers supported by the configured account and LiteLLM.",
        ),
        ModelProviderPreset(
            provider="moonshot",
            label="Moonshot / Kimi",
            default_base_url="https://api.moonshot.ai/v1",
            default_api_path="/chat/completions",
            default_auth_env="MOONSHOT_API_KEY",
            family="domestic_cloud",
            notes="Kimi/Moonshot models stay configurable and route through the shared provider backend.",
        ),
        ModelProviderPreset(
            provider="zhipu",
            label="Zhipu / GLM",
            # Zhipu speaks the OpenAI wire protocol at this endpoint, and the installed
            # LiteLLM has no native `zhipu` provider: `auto` picks the direct client,
            # and a forced LiteLLM backend routes through its OpenAI passthrough with
            # this base URL.  Without a base URL the direct client had nowhere to call
            # and LiteLLM answered "LLM Provider NOT provided".
            backend="auto",
            default_base_url="https://open.bigmodel.cn/api/paas/v4",
            default_api_path="/chat/completions",
            default_auth_env="ZHIPUAI_API_KEY",
            family="domestic_cloud",
            notes="GLM-family routing through the OpenAI-compatible endpoint; model name remains operator controlled.",
        ),
        ModelProviderPreset(
            provider="siliconflow",
            label="SiliconFlow",
            default_base_url="https://api.siliconflow.cn/v1",
            default_api_path="/chat/completions",
            default_auth_env="SILICONFLOW_API_KEY",
            family="gateway",
            notes="Gateway provider for multiple hosted models; NetSec stores only route metadata and local secret env.",
        ),
        ModelProviderPreset(
            provider="openrouter",
            label="OpenRouter",
            default_base_url="https://openrouter.ai/api/v1",
            default_api_path="/chat/completions",
            default_auth_env="OPENROUTER_API_KEY",
            family="gateway",
            notes="Gateway route for international and open-weight models; use role budgets to control cost.",
        ),
        ModelProviderPreset(
            provider="doubao",
            label="Volcengine Doubao / Ark",
            default_base_url="https://ark.cn-beijing.volces.com/api/v3",
            default_api_path="/chat/completions",
            default_auth_env="ARK_API_KEY",
            family="domestic_cloud",
            notes="Volcengine/Doubao route through LiteLLM; keep concrete model identifiers operator controlled.",
        ),
        ModelProviderPreset(
            provider="groq",
            label="Groq",
            default_base_url="https://api.groq.com/openai/v1",
            default_api_path="/chat/completions",
            default_auth_env="GROQ_API_KEY",
            family="international_cloud",
            notes="Low-latency hosted model route through LiteLLM for tool-loop and summarization roles.",
        ),
        ModelProviderPreset(
            provider="mistral",
            label="Mistral",
            default_base_url="https://api.mistral.ai/v1",
            default_api_path="/chat/completions",
            default_auth_env="MISTRAL_API_KEY",
            family="international_cloud",
            notes="Mistral route through LiteLLM; useful as a configurable international cloud fallback.",
        ),
        ModelProviderPreset(
            provider="xai",
            label="xAI / Grok",
            default_base_url="https://api.x.ai/v1",
            default_api_path="/chat/completions",
            default_auth_env="XAI_API_KEY",
            family="international_cloud",
            notes="xAI route through LiteLLM with model names controlled by the operator.",
        ),
        ModelProviderPreset(
            provider="perplexity",
            label="Perplexity",
            default_base_url="https://api.perplexity.ai",
            default_api_path="/chat/completions",
            default_auth_env="PERPLEXITY_API_KEY",
            family="international_cloud",
            notes="Perplexity route through LiteLLM; useful for provider experiments and citation-oriented roles.",
        ),
        ModelProviderPreset(
            provider="together",
            label="Together AI",
            default_base_url="https://api.together.xyz/v1",
            default_api_path="/chat/completions",
            default_auth_env="TOGETHER_API_KEY",
            family="gateway",
            notes="Hosted open-weight model gateway through LiteLLM.",
        ),
        ModelProviderPreset(
            provider="openai_compatible",
            label="Custom OpenAI-compatible",
            default_base_url="http://127.0.0.1:8000/v1",
            default_api_path="/chat/completions",
            default_auth_env="MODEL_API_KEY",
            family="custom_endpoint",
            notes="Use for vLLM, LM Studio, corporate gateways or other OpenAI-compatible endpoints.",
        ),
        ModelProviderPreset(
            provider="ollama",
            label="Ollama",
            default_base_url="http://127.0.0.1:11434",
            default_api_path="/api/chat",
            default_auth_env=None,
            requires_api_key=False,
            family="local",
            notes="Local model route; useful for offline testing, fallback and low-risk summarization roles.",
        ),
        ModelProviderPreset(
            provider="vllm",
            label="vLLM",
            default_base_url="http://127.0.0.1:8000/v1",
            default_api_path="/chat/completions",
            default_auth_env=None,
            requires_api_key=False,
            family="local",
            notes="Self-hosted OpenAI-compatible runtime; configure base URL and model served by vLLM.",
        ),
    )


def model_provider_capability(status: ModelProviderStatus) -> ModelProviderCapability:
    provider = status.provider
    backend = status.backend or "auto"
    resolved_backend = status.resolved_backend or resolve_provider_backend(provider=provider, backend=backend)
    normalized = provider_key(provider)
    effective_provider = "recorded_replay" if resolved_backend == "recorded_replay" else normalized
    family = _provider_family(effective_provider)
    warnings: list[str] = []
    if resolved_backend == "litellm" and not litellm_available():
        warnings.append("LiteLLM backend selected but the Python package is not importable in this environment.")
    if not status.configured and resolved_backend == "recorded_replay":
        warnings.append("Recorded replay fixture is not configured or the selected file does not exist.")
    elif not status.configured:
        warnings.append("Provider route is not configured; set the referenced auth_env secret or choose a local route.")
    if resolved_backend != "recorded_replay" and normalized in {"openai_compatible", "vllm", "lmstudio"} and not status.base_url:
        warnings.append("OpenAI-compatible backends should define base_url so the worker can route requests.")
    supports_tool_calling = effective_provider not in {"recorded", "recorded_replay", "fixture"}
    return ModelProviderCapability(
        provider=provider,
        backend=backend,
        resolved_backend=resolved_backend,
        model=status.model,
        configured=status.configured,
        requires_api_key=not _local_no_key_provider(effective_provider),
        auth_env=status.auth_env,
        base_url=status.base_url,
        api_path=status.api_path,
        litellm_available=litellm_available(),
        litellm_model=litellm_model_name(provider, status.model),
        api_base_hint=litellm_api_base(status.base_url, status.api_path),
        custom_llm_provider=litellm_custom_provider(provider),
        supports_tool_calling=supports_tool_calling,
        supports_json_mode=supports_tool_calling,
        supports_streaming=supports_tool_calling,
        supports_prompt_cache=normalized
        in {"openai", "anthropic", "deepseek", "deepseek_official", "google", "google_gemini", "gemini"},
        supports_multimodal=normalized in {"openai", "anthropic", "google", "google_gemini", "gemini"},
        context_window_tokens=_context_window_hint(status.model),
        provider_family=family,
        warnings=tuple(warnings),
        recommended_backend=(
            "recorded_replay"
            if effective_provider in {"recorded", "recorded_replay", "fixture"}
            else "ollama"
            if normalized.startswith("ollama") or normalized in {"local", "deephat"}
            else "openai_compatible"
            if provider_prefers_direct_client(normalized)
            else "litellm"
        ),
    )


def resolve_provider_backend(*, provider: str, backend: str | None) -> str:
    normalized_backend = provider_key(backend or "auto")
    normalized_provider = provider_key(provider)
    if normalized_provider in {"recorded", "recorded_replay", "replay", "fixture"}:
        return "recorded_replay"
    if normalized_backend in {"litellm", "litellm_chat"}:
        return "litellm"
    if normalized_backend in {"legacy", "legacy_openai_compatible", "openai_compatible", "deepseek_legacy"}:
        return "openai_compatible"
    if normalized_backend in {"ollama", "ollama_legacy"}:
        return "ollama"
    if normalized_backend not in {"", "auto"}:
        return normalized_backend
    # Auto prefers the built-in direct client for OpenAI-compatible endpoints;
    # LiteLLM is reserved for wire protocols that need normalization.
    if provider_prefers_direct_client(normalized_provider):
        if normalized_provider.startswith("ollama") or normalized_provider in {"local", "deephat"}:
            return "ollama"
        return "openai_compatible"
    if litellm_available():
        return "litellm"
    if normalized_provider.startswith("ollama") or normalized_provider in {"local", "deephat"}:
        return "ollama"
    return "openai_compatible"


def litellm_available() -> bool:
    return importlib.util.find_spec("litellm") is not None


def default_role_profile(role: ModelAgentRole | str) -> ModelRoleProfileDocument:
    role_name = _validate_role(role)
    # ``max_tool_calls`` is the per-claim ceiling (a persistent Host/ASM
    # run-agent gets 3x that across its claims, and the engagement gets the
    # operator's ``global_tool_call_budget``).  The numbers below are sized from
    # recorded per-claim tool usage rather than picked round: measured p50/p90/
    # p95/max were host_pentest 7/119/140/213, web_asset_intelligence 8/19/29/35,
    # evidence_judge 21/-/-/24, knowledge 9/13/15/15.
    defaults: dict[str, dict[str, int | float | str | None]] = {
        "supervisor": {
            "temperature": 0.2,
            "max_context_tokens": 131072,
            "max_output_tokens": 4096,
            "per_run_token_budget": 1200000,
            "max_tool_calls": 32,
            "notes": "Plans phases, resolves gates, and should prefer concise coordination over raw tool output.",
        },
        "web_asset_intelligence": {
            "temperature": 0.15,
            # 75% of a 128k window.  Stage 1 prompts were already reaching
            # ~50k tokens in a short run, so the old 65k cap (0.8x = ~52k
            # compaction ceiling) would start discarding early observations on
            # any real mapping pass.  With the prefix cache working, the extra
            # window mostly re-sends cached bytes.
            "max_context_tokens": 98304,
            "max_output_tokens": 8192,
            "per_run_token_budget": 700000,
            "max_tool_calls": 160,
            "notes": "Prioritizes breadth, ownership reasoning, safe Web surface probes, and structured candidate findings.",
        },
        "host_pentest": {
            "temperature": 0.1,
            "max_context_tokens": 900_000,
            # Web verdict/judge contracts contain one structured row per
            # channel and consume hidden reasoning tokens before the final JSON.
            # Recorded Host runs exhausted a 6144-token cap four times before
            # emitting any verdict; 12288 leaves room for the contract without
            # changing the model's context window.
            "max_output_tokens": 12288,
            "per_run_token_budget": 1500000,
            "max_tool_calls": 256,
            "notes": "Consumes V2 handoff and drives the unified Host proof-loop, Command Primitive, L4/L5 gates, Evidence Judge feedback, and recovery.",
        },
        "knowledge": {
            "temperature": 0.0,
            # Must read several cited Knowledge chunks per call; 32k forced
            # section trimming before the answer was assembled.
            "max_context_tokens": 65536,
            "max_output_tokens": 2048,
            "per_run_token_budget": 250000,
            "max_tool_calls": 24,
            "notes": "Summarizes cited Knowledge/RAG hits and treats online material as untrusted context.",
        },
        "skill_distiller": {
            "temperature": 0.1,
            "max_context_tokens": 65536,
            "max_output_tokens": 4096,
            "per_run_token_budget": 350000,
            "max_tool_calls": 48,
            "notes": "Turns evidence-backed successful paths into sanitized reviewable Skill drafts.",
        },
        "skill_reviewer": {
            "temperature": 0.0,
            "max_context_tokens": 65536,
            "max_output_tokens": 3072,
            "per_run_token_budget": 250000,
            # No recorded claim has been capped here; 16 was arbitrary and the
            # sibling read-only role (evidence_judge) already outgrew the same
            # number, so this one starts with headroom instead of repeating it.
            "max_tool_calls": 32,
            "notes": "Independently reviews distilled Skills for evidence traceability, redaction, generalization and failure-path learning; never self-publishes.",
        },
        "evidence_judge": {
            "temperature": 0.0,
            # Reads the evidence dossier; 32k truncated the very refs it grades.
            "max_context_tokens": 65536,
            # Reasoning-capable providers can spend the completion budget before
            # emitting final JSON. R103 replay exhausted 8192 on a CSRF verdict
            # and returned empty content twice. Keep separate room for private
            # reasoning plus the complete structured judgement contract.
            "max_output_tokens": 16384,
            "per_run_token_budget": 300000,
            # Measured across recorded runs: 4 claims, max 24 tool calls -- i.e.
            # the old 16 silently truncated a real judging pass (the judge walks
            # the evidence dossier one artifact at a time).  48 keeps ~2x
            # headroom over the observed maximum.
            "max_tool_calls": 48,
            "notes": "Separates banner/attempted/candidate from proven Command Primitive, L4, and L5 evidence.",
        },
        "report_writer": {
            "temperature": 0.2,
            "max_context_tokens": 65536,
            "max_output_tokens": 16384,
            "per_run_token_budget": 400000,
            "max_tool_calls": 0,
            "notes": "Generates the mature results and process-audit reports from the evidence dossier using a strong model; never invents findings.",
        },
    }
    for values in defaults.values():
        values.setdefault("reasoning_effort", "low")
    defaults["report_writer"]["reasoning_effort"] = "high"
    if role_name == "main_agent":
        values = {
            **defaults["host_pentest"],
            "notes": "Primary Runtime V3 Agent. Understands the objective, plans, selects capabilities, delegates when useful and drives the run to an evidence-bound result.",
        }
    elif role_name == "objective_verifier":
        values = {
            **defaults["evidence_judge"],
            "notes": "Independent Runtime V3 objective verifier. Confirms the requested deliverable and external evaluator verdict without inventing evidence.",
        }
    elif role_name in runtime_v3_domain_model_role_names():
        values = {
            **defaults["host_pentest"],
            "notes": "Runtime V3 domain Agent. Applies domain guidance and Skills to the objective while choosing capabilities, delegation and evidence-backed conclusions.",
        }
    else:
        values = defaults[role_name]
    return ModelRoleProfileDocument(role=role_name, **values)


def _provider_family(normalized_provider: str) -> str:
    families = (
        ({"deepseek_official", "deepseek", "qwen", "qwen_dashscope", "dashscope", "alibaba_dashscope", "moonshot", "kimi", "zhipu", "glm", "doubao", "doubao_ark", "ark", "volcengine", "bytedance"}, "domestic_cloud"),
        ({"openai", "azure", "azure_openai", "anthropic", "claude", "google", "google_gemini", "gemini", "groq", "mistral", "cohere", "xai", "grok", "bedrock", "aws_bedrock", "replicate", "perplexity"}, "international_cloud"),
        ({"openrouter", "siliconflow", "together", "together_ai", "fireworks", "fireworks_ai"}, "gateway"),
        ({"ollama", "local", "local_ollama", "vllm", "lmstudio", "deephat"}, "local"),
        ({"recorded", "recorded_replay", "replay", "fixture"}, "offline_replay"),
    )
    for providers, family in families:
        if normalized_provider in providers:
            return family
    if normalized_provider.endswith("_compatible"):
        return "custom_endpoint"
    return "custom"


def _local_no_key_provider(normalized_provider: str) -> bool:
    return normalized_provider in {"ollama", "local", "local_ollama", "vllm", "lmstudio", "deephat", "recorded", "recorded_replay", "fixture"}


def _context_window_hint(model: str) -> int | None:
    normalized = str(model or "").lower()
    # DeepSeek Flash exposes a 1M-token window for this deployment.  Keep the
    # model-specific hint ahead of the generic deepseek=128K rule; otherwise a
    # valid role budget is silently capped back to 117,964 tokens.
    if normalized in {"deepseek-flash", "deepseek-flash-latest"}:
        return 1_000_000
    if "gpt-4.1" in normalized:
        return 400_000
    rules = (
        (("deepseek", "qwen", "kimi", "moonshot", "glm", "gpt-5", "gpt-4o"), 131_072),
        (("claude",), 200_000),
        (("gemini",), 1_000_000),
        (("doubao", "ark"), 256_000),
        (("1m", "1000000"), 1_000_000),
        (("256k", "250k"), 262_144),
        (("200k",), 200_000),
        (("128k", "131072"), 131_072),
        (("64k", "65536"), 65_536),
        (("32k", "32768"), 32_768),
    )
    for tokens, window in rules:
        if any(token in normalized for token in tokens):
            return window
    return None


def _coerce_optional(value: str | None, fallback: str | None) -> str | None:
    if value is None:
        return fallback
    stripped = value.strip()
    return stripped or None


def _has_override(overrides: ModelProviderOverrides) -> bool:
    return any(
        value is not None
        for value in (
            overrides.provider,
            overrides.backend,
            overrides.model,
            overrides.base_url,
            overrides.api_path,
            overrides.auth_env,
        )
    )


def _is_configured(
    *,
    provider: str,
    resolved_backend: str,
    base_url: str | None,
    api_path: str | None,
    auth_env: str | None,
    environ: Mapping[str, str],
) -> bool:
    if resolved_backend == "recorded_replay":
        fixture_path = str(base_url or api_path or "").strip()
        return bool(fixture_path and Path(fixture_path).expanduser().is_file())
    if not auth_env:
        return True
    if provider.lower() in {"ollama", "local", "local_ollama", "vllm", "lmstudio"} and not environ.get(auth_env):
        return True
    return bool(environ.get(auth_env))


def _with_default_role_profiles(document: ModelProviderConfigDocument) -> ModelProviderConfigDocument:
    profiles: dict[str, ModelRoleProfileDocument] = {
        role: default_role_profile(role)
        for role in (*MODEL_AGENT_ROLES, *runtime_v3_model_role_names())
    }
    persisted: dict[str, ModelRoleProfileDocument] = {}
    alias_candidates: dict[str, list[ModelRoleProfileDocument]] = {}
    for raw_role, profile in document.role_profiles.items():
        raw_value = str(raw_role or "").strip()
        if raw_value in MODEL_AGENT_ROLES or is_runtime_v3_model_role(raw_value):
            role = _validate_role(raw_value)
        else:
            replacements = runtime_v3_role_replacements(raw_value)
            if not replacements:
                raise ValueError(f"unsupported model role {raw_value!r}")
            for replacement in replacements:
                alias_candidates.setdefault(replacement, []).append(
                    profile.model_copy(update={"role": replacement})
                )
            continue
        if profile.role != role:
            profile = profile.model_copy(update={"role": role})
        persisted[role] = profile
    for replacement, candidates in alias_candidates.items():
        if replacement not in persisted and candidates:
            persisted[replacement] = candidates[0]
    # Runtime V3 previously bound its planner to the legacy host_pentest role
    # and its verifier to evidence_judge. Preserve explicit operator overrides
    # when migrating to the V3 role names, without overwriting a V3 profile.
    if "main_agent" not in persisted and "host_pentest" in persisted:
        profiles["main_agent"] = persisted["host_pentest"].model_copy(update={"role": "main_agent"})
    if "objective_verifier" not in persisted and "evidence_judge" in persisted:
        profiles["objective_verifier"] = persisted["evidence_judge"].model_copy(
            update={"role": "objective_verifier"}
        )
    profiles.update(persisted)
    return document.model_copy(update={"role_profiles": profiles})


def _validate_role(role: ModelAgentRole | str) -> str:
    normalized = str(role or "").strip()
    if normalized in MODEL_AGENT_ROLES or is_runtime_v3_model_role(normalized):
        return normalized
    expected = (*MODEL_AGENT_ROLES, *runtime_v3_model_role_names())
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


def _empty_to_none(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _quote_dotenv(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')
    return f'"{escaped}"'


def _parse_dotenv(content: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        parsed[key] = _unquote_dotenv(value.strip())
    return parsed


def _unquote_dotenv(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '"':
        body = value[1:-1]
        return body.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
    return value
