from __future__ import annotations

import json
import os
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

MODEL_CONFIG_SCHEMA_VERSION = "netsec-v2-model-provider/1"
ModelAgentRole = Literal[
    "supervisor",
    "web_asset_intelligence",
    "host_pentest",
    "knowledge",
    "skill_distiller",
    "evidence_judge",
]
MODEL_AGENT_ROLES: tuple[ModelAgentRole, ...] = (
    "supervisor",
    "web_asset_intelligence",
    "host_pentest",
    "knowledge",
    "skill_distiller",
    "evidence_judge",
)


class ModelProviderDefaults(BaseModel):
    """Operator-visible defaults for V2 model routing.

    The control plane only stores provider connection metadata and the name of
    the environment variable that contains a secret. It never exposes the
    secret value through API responses or Web UI rendering.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str = Field(default="deepseek_official", min_length=1)
    model: str = Field(default="deepseek-v4-pro", min_length=1)
    base_url: str | None = Field(default="https://api.deepseek.com")
    api_path: str | None = Field(default="/chat/completions")
    auth_env: str | None = Field(default="DEEPSEEK_API_KEY")


class ModelProviderOverrides(BaseModel):
    """Per-preview/prepare model routing overrides supplied by the operator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None


class ModelProviderRoute(BaseModel):
    """Non-secret provider route used by role profiles and fallback chains."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    label: str = ""
    reason: str = ""

    def to_defaults(self) -> ModelProviderDefaults:
        return ModelProviderDefaults(
            provider=self.provider,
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
    model: str
    base_url: str | None
    api_path: str | None
    auth_env: str | None
    configured: bool
    source: str
    config_path: str | None = None
    secret_path: str | None = None
    secret_configured_by: str | None = None


class ModelRoleProfileDocument(BaseModel):
    """Persisted role-level model policy.

    The profile stores routing and budget metadata only. Secret values remain in
    the local dotenv-style secret file under their configured auth_env name.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    role: ModelAgentRole
    inherit_default: bool = True
    provider: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_context_tokens: int | None = Field(default=None, ge=1024)
    max_output_tokens: int | None = Field(default=None, ge=128)
    per_run_token_budget: int | None = Field(default=None, ge=1024)
    max_tool_calls: int | None = Field(default=None, ge=0)
    fallback_chain: tuple[ModelProviderRoute, ...] = Field(default_factory=tuple)
    notes: str = ""
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = Field(default="system", min_length=1)

    def overrides(self) -> ModelProviderOverrides:
        return ModelProviderOverrides(
            provider=self.provider,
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
    provider: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_context_tokens: int | None = Field(default=None, ge=1024)
    max_output_tokens: int | None = Field(default=None, ge=128)
    per_run_token_budget: int | None = Field(default=None, ge=1024)
    max_tool_calls: int | None = Field(default=None, ge=0)
    fallback_chain: tuple[ModelProviderRoute, ...] = Field(default_factory=tuple)
    notes: str = ""
    api_key: str | None = Field(default=None, repr=False)
    clear_api_key: bool = False
    actor_id: str = Field(default="operator", min_length=1)


class RoleModelProviderStatus(ModelProviderStatus):
    """Safe resolved runtime model policy for one Agent role."""

    role: ModelAgentRole
    inherit_default: bool
    inherited_from_default: bool
    profile_provider: str | None = None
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
    per_run_token_budget: int | None = None
    max_tool_calls: int | None = None
    notes: str = ""


class ModelProviderUpdate(BaseModel):
    """User-supplied local model configuration.

    `api_key` is write-only. It is accepted by the API so the local operator can
    configure Kali from the Web console, but it is not persisted in JSON and is
    never returned in a response.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    api_key: str | None = Field(default=None, repr=False)
    clear_api_key: bool = False
    actor_id: str = Field(default="operator", min_length=1)


class ModelProviderConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = MODEL_CONFIG_SCHEMA_VERSION
    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    role_profiles: dict[str, ModelRoleProfileDocument] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = Field(default="operator", min_length=1)

    def to_defaults(self) -> ModelProviderDefaults:
        return ModelProviderDefaults(
            provider=self.provider,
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
    ) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        self.initial_defaults = defaults
        self.config_path = config_path or repo_root / "runtime" / "config" / "model-provider.json"
        self.secret_path = secret_path or repo_root / "runtime" / "secrets" / "model-provider.env"
        self.environ = environ

    def get_defaults(self) -> ModelProviderDefaults:
        return self.get_config_document().to_defaults()

    def get_config_document(self) -> ModelProviderConfigDocument:
        if not self.config_path.exists():
            return ModelProviderConfigDocument(
                provider=self.initial_defaults.provider,
                model=self.initial_defaults.model,
                base_url=self.initial_defaults.base_url,
                api_path=self.initial_defaults.api_path,
                auth_env=self.initial_defaults.auth_env,
                role_profiles={role: default_role_profile(role) for role in MODEL_AGENT_ROLES},
            )
        with self.config_path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        document = ModelProviderConfigDocument.model_validate(payload)
        if document.schema_version != MODEL_CONFIG_SCHEMA_VERSION:
            raise ValueError(
                f"unsupported model provider config schema {document.schema_version!r}; "
                f"expected {MODEL_CONFIG_SCHEMA_VERSION!r}"
            )
        return _with_default_role_profiles(document)

    def get_status(self, overrides: ModelProviderOverrides | None = None) -> ModelProviderStatus:
        env = self.effective_environment()
        status = resolve_model_provider_status(self.get_defaults(), overrides, environ=env)
        secret_env = self.secret_environment()
        process_env = self.environ if self.environ is not None else os.environ
        if status.auth_env and status.auth_env in secret_env:
            secret_configured_by = "runtime_secret_file"
        elif status.auth_env and process_env.get(status.auth_env):
            secret_configured_by = "process_environment"
        else:
            secret_configured_by = None
        return status.model_copy(
            update={
                "config_path": str(self.config_path),
                "secret_path": str(self.secret_path),
                "secret_configured_by": secret_configured_by,
            }
        )

    def get_role_status(
        self,
        role: ModelAgentRole | str,
        overrides: ModelProviderOverrides | None = None,
    ) -> RoleModelProviderStatus:
        return resolve_role_model_provider_status(
            self.get_defaults(),
            self.get_role_profile(role),
            overrides=overrides,
            environ=self.effective_environment(),
        )

    def list_role_statuses(self) -> tuple[RoleModelProviderStatus, ...]:
        return tuple(self.get_role_status(role) for role in MODEL_AGENT_ROLES)

    def get_role_profile(self, role: ModelAgentRole | str) -> ModelRoleProfileDocument:
        role_name = _validate_role(role)
        return self.get_config_document().role_profiles.get(role_name) or default_role_profile(role_name)

    def update(self, update: ModelProviderUpdate) -> ModelProviderStatus:
        current_document = self.get_config_document()
        current = current_document.to_defaults()
        auth_env = _coerce_optional(update.auth_env, current.auth_env)
        document = ModelProviderConfigDocument(
            provider=update.provider or current.provider,
            model=update.model or current.model,
            base_url=_coerce_optional(update.base_url, current.base_url),
            api_path=_coerce_optional(update.api_path, current.api_path),
            auth_env=auth_env,
            role_profiles=current_document.role_profiles,
            updated_by=update.actor_id,
        )
        self._write_json(document.model_dump(mode="json"))
        if update.clear_api_key:
            self._clear_secret(auth_env)
        elif update.api_key:
            if not auth_env:
                raise ValueError("auth_env is required when api_key is provided")
            self._write_secret(auth_env, update.api_key)
        return self.get_status()

    def update_role_profile(
        self,
        role: ModelAgentRole | str,
        update: ModelRoleProfileUpdate,
    ) -> RoleModelProviderStatus:
        role_name = _validate_role(role)
        current_document = self.get_config_document()
        profile = ModelRoleProfileDocument(
            role=role_name,
            inherit_default=update.inherit_default,
            provider=_empty_to_none(update.provider),
            model=_empty_to_none(update.model),
            base_url=_empty_to_none(update.base_url),
            api_path=_empty_to_none(update.api_path),
            auth_env=_empty_to_none(update.auth_env),
            temperature=update.temperature,
            max_context_tokens=update.max_context_tokens,
            max_output_tokens=update.max_output_tokens,
            per_run_token_budget=update.per_run_token_budget,
            max_tool_calls=update.max_tool_calls,
            fallback_chain=update.fallback_chain,
            notes=update.notes,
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
        self._write_json(document.model_dump(mode="json"))
        auth_env = _role_primary_auth_env(current_document.to_defaults(), profile)
        if update.clear_api_key:
            self._clear_secret(auth_env)
        elif update.api_key:
            if not auth_env:
                raise ValueError("auth_env is required when api_key is provided")
            self._write_secret(auth_env, update.api_key)
        return self.get_role_status(role_name)

    def effective_environment(self) -> dict[str, str]:
        env = dict(self.environ if self.environ is not None else os.environ)
        env.update(self.secret_environment())
        return env

    def secret_environment(self) -> dict[str, str]:
        if not self.secret_path.exists():
            return {}
        return _parse_dotenv(self.secret_path.read_text(encoding="utf-8"))

    def _write_json(self, payload: dict) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.config_path.with_suffix(self.config_path.suffix + ".tmp")
        temp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        temp_path.replace(self.config_path)

    def _write_secret(self, auth_env: str, api_key: str) -> None:
        self.secret_path.parent.mkdir(parents=True, exist_ok=True)
        secrets = self.secret_environment()
        secrets[auth_env] = api_key
        self._write_dotenv(secrets)

    def _write_dotenv(self, secrets: Mapping[str, str]) -> None:
        self.secret_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.secret_path.with_suffix(self.secret_path.suffix + ".tmp")
        content = "".join(f"{key}={_quote_dotenv(value)}\n" for key, value in sorted(secrets.items()))
        temp_path.write_text(content, encoding="utf-8")
        temp_path.replace(self.secret_path)

    def _clear_secret(self, auth_env: str | None = None) -> None:
        if self.secret_path.exists():
            if not auth_env:
                self.secret_path.unlink()
                return
            secrets = self.secret_environment()
            secrets.pop(auth_env, None)
            if secrets:
                self._write_dotenv(secrets)
            else:
                self.secret_path.unlink()


def model_defaults_from_env(environ: Mapping[str, str] | None = None) -> ModelProviderDefaults:
    env = environ if environ is not None else os.environ
    return ModelProviderDefaults(
        provider=env.get("NETSEC_V2_LLM_PROVIDER", "deepseek_official"),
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
    return ModelProviderStatus(
        provider=provider,
        model=override.model or defaults.model,
        base_url=_coerce_optional(override.base_url, defaults.base_url),
        api_path=_coerce_optional(override.api_path, defaults.api_path),
        auth_env=auth_env,
        configured=_is_configured(provider, auth_env, env),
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
    return RoleModelProviderStatus(
        **selected.model_dump(mode="python"),
        role=profile.role,
        inherit_default=profile.inherit_default,
        inherited_from_default=profile.inherit_default and not _has_override(profile.overrides()),
        profile_provider=profile.provider,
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
        max_context_tokens=profile.max_context_tokens,
        max_output_tokens=profile.max_output_tokens,
        per_run_token_budget=profile.per_run_token_budget,
        max_tool_calls=profile.max_tool_calls,
        notes=profile.notes,
    )


def default_role_profile(role: ModelAgentRole | str) -> ModelRoleProfileDocument:
    role_name = _validate_role(role)
    defaults: dict[ModelAgentRole, dict[str, int | float | str | None]] = {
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
            "max_context_tokens": 65536,
            "max_output_tokens": 4096,
            "per_run_token_budget": 700000,
            "max_tool_calls": 160,
            "notes": "Prioritizes breadth, ownership reasoning, safe Web surface probes, and structured candidate findings.",
        },
        "host_pentest": {
            "temperature": 0.1,
            "max_context_tokens": 131072,
            "max_output_tokens": 6144,
            "per_run_token_budget": 1500000,
            "max_tool_calls": 256,
            "notes": "Consumes V2 handoff and drives V1 proof loops, Command Primitive, L4/L5 gates, and recovery.",
        },
        "knowledge": {
            "temperature": 0.0,
            "max_context_tokens": 32768,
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
        "evidence_judge": {
            "temperature": 0.0,
            "max_context_tokens": 32768,
            "max_output_tokens": 2048,
            "per_run_token_budget": 300000,
            "max_tool_calls": 16,
            "notes": "Separates banner/attempted/candidate from proven Command Primitive, L4, and L5 evidence.",
        },
    }
    values = defaults[role_name]
    return ModelRoleProfileDocument(role=role_name, **values)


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
            overrides.model,
            overrides.base_url,
            overrides.api_path,
            overrides.auth_env,
        )
    )


def _is_configured(provider: str, auth_env: str | None, environ: Mapping[str, str]) -> bool:
    if not auth_env:
        return True
    if provider.lower() in {"ollama", "local", "local_ollama"} and not environ.get(auth_env):
        return True
    return bool(environ.get(auth_env))


def _with_default_role_profiles(document: ModelProviderConfigDocument) -> ModelProviderConfigDocument:
    profiles: dict[str, ModelRoleProfileDocument] = {role: default_role_profile(role) for role in MODEL_AGENT_ROLES}
    for raw_role, profile in document.role_profiles.items():
        role = _validate_role(raw_role)
        if profile.role != role:
            profile = profile.model_copy(update={"role": role})
        profiles[role] = profile
    return document.model_copy(update={"role_profiles": profiles})


def _validate_role(role: ModelAgentRole | str) -> ModelAgentRole:
    normalized = str(role or "").strip()
    if normalized not in MODEL_AGENT_ROLES:
        raise ValueError(f"unsupported model role {role!r}; expected one of {', '.join(MODEL_AGENT_ROLES)}")
    return normalized  # type: ignore[return-value]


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
