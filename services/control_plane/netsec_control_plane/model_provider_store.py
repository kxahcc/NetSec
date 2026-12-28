from __future__ import annotations

import json
import os
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from netsec_runtime_v3_contracts import discover_project_root

from .model_provider_types import (
    MODEL_CONFIG_SCHEMA_VERSION,
    ModelAgentRole,
    ModelProviderDefaults,
    ModelProviderOverrides,
    ModelProviderRoute,
    ModelProviderStatus,
    ModelProviderUpdate,
    _empty_to_none,
    resolve_model_provider_status,
)
from .runtime_v3_model_roles import runtime_v3_model_role_names
from .model_role_profiles import (
    ModelRoleProfileDocument,
    ModelRoleProfileUpdate,
    RoleModelProviderStatus,
    _role_primary_auth_env,
    _validate_role,
    _validate_role_profile,
    _with_default_role_profiles,
    default_role_profile,
    resolve_role_model_provider_status,
)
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
    configured_models: tuple[ModelProviderRoute, ...] = Field(default_factory=tuple)
    # Project/run-wide hard budgets. Zero means use the server/environment
    # default. These live on the model config document so the Web role-model
    # settings page can expose one global budget alongside per-role budgets.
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
        repo_root = discover_project_root(Path(__file__))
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
        source = status.source
        if source == "control_plane_default":
            source = "runtime_config" if config_path.exists() else "control_plane_default"
        return status.model_copy(
            update={
                "source": source,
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
        document = self.get_config_document(owner)
        status = resolve_role_model_provider_status(
            document.to_defaults(),
            self.get_role_profile(role, owner),
            overrides=overrides,
            environ=self.effective_environment(owner),
        )
        return status.model_copy(
            update={
                "config_path": str(config_path),
                "owner_user_id": owner,
                "global_uncached_token_budget": document.global_uncached_token_budget,
                "global_cost_budget_usd": document.global_cost_budget_usd,
                "global_tool_call_budget": document.global_tool_call_budget,
            }
        )

    def list_configured_routes(
        self,
        owner: str | None = None,
    ) -> tuple[ModelProviderRoute, ...]:
        """Return every installed model route project/session UI may select.

        The active global route, explicit configured models, role primary routes
        and role fallback routes all participate. Role routes stay capability
        defaults but no longer form the sole model catalog.
        """

        document = self.get_config_document(owner)
        routes: list[ModelProviderRoute] = []
        seen: set[tuple[str, str, str, str, str, str]] = set()

        def add(route: ModelProviderRoute) -> None:
            normalized = ModelProviderRoute(
                provider=route.provider.strip(),
                backend=(route.backend or "auto").strip() or "auto",
                model=route.model.strip(),
                base_url=_empty_to_none(route.base_url),
                api_path=_empty_to_none(route.api_path),
                auth_env=_empty_to_none(route.auth_env),
                label=(route.label or f"{route.provider} · {route.model}").strip(),
                reason=route.reason.strip(),
            )
            identity = _model_route_identity(normalized)
            if not normalized.provider or not normalized.model or identity in seen:
                return
            seen.add(identity)
            routes.append(normalized)

        add(
            ModelProviderRoute(
                provider=document.provider,
                backend=document.backend,
                model=document.model,
                base_url=document.base_url,
                api_path=document.api_path,
                auth_env=document.auth_env,
                label=f"{document.provider} · {document.model}",
                reason="global_default",
            )
        )
        for route in document.configured_models:
            add(route)
        for role, profile in sorted(document.role_profiles.items()):
            if not profile.inherit_default or any(
                value is not None
                for value in (
                    profile.provider,
                    profile.backend,
                    profile.model,
                    profile.base_url,
                    profile.api_path,
                    profile.auth_env,
                )
            ):
                add(
                    ModelProviderRoute(
                        provider=profile.provider or document.provider,
                        backend=profile.backend or document.backend,
                        model=profile.model or document.model,
                        base_url=(
                            profile.base_url
                            if profile.base_url is not None
                            else document.base_url
                        ),
                        api_path=(
                            profile.api_path
                            if profile.api_path is not None
                            else document.api_path
                        ),
                        auth_env=(
                            profile.auth_env
                            if profile.auth_env is not None
                            else document.auth_env
                        ),
                        label=(
                            f"{profile.provider or document.provider} · "
                            f"{profile.model or document.model}"
                        ),
                        reason=f"role_default:{role}",
                    )
                )
            for index, route in enumerate(profile.fallback_chain, start=1):
                add(
                    route.model_copy(
                        update={
                            "reason": route.reason
                            or f"role_fallback:{role}:{index}"
                        }
                    )
                )
        return tuple(routes)

    def get_route_status(
        self,
        route: ModelProviderRoute,
        role: str = "main_agent",
        owner: str | None = None,
    ) -> RoleModelProviderStatus:
        """Resolve an installed route with one role's default budgets."""

        requested = _model_route_identity(route)
        configured = next(
            (
                item
                for item in self.list_configured_routes(owner)
                if _model_route_identity(item) == requested
            ),
            None,
        )
        if configured is None:
            raise ValueError(
                "requested model route is not present in the configured model catalog"
            )
        document = self.get_config_document(owner)
        profile = default_role_profile(role)
        status = resolve_role_model_provider_status(
            document.to_defaults(),
            profile,
            overrides=ModelProviderOverrides(
                provider=configured.provider,
                backend=configured.backend,
                model=configured.model,
                base_url=configured.base_url,
                api_path=configured.api_path,
                auth_env=configured.auth_env,
            ),
            environ=self.effective_environment(owner),
        )
        config_path, _secret_path = self.paths_for(owner)
        return status.model_copy(
            update={
                "config_path": str(config_path),
                "owner_user_id": owner,
                "global_uncached_token_budget": document.global_uncached_token_budget,
                "global_cost_budget_usd": document.global_cost_budget_usd,
                "global_tool_call_budget": document.global_tool_call_budget,
            }
        )

    def list_role_statuses(self, owner: str | None = None) -> tuple[RoleModelProviderStatus, ...]:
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
            configured_models=current_document.configured_models,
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
                else 0
                if "global_tool_call_budget" in update.model_fields_set
                else current_document.global_tool_call_budget
            ),
            updated_by=update.actor_id,
        )
        routing_fields = {
            "provider",
            "backend",
            "model",
            "base_url",
            "api_path",
            "auth_env",
        }
        if update.model_fields_set & routing_fields:
            route = ModelProviderRoute(
                provider=document.provider,
                backend=document.backend,
                model=document.model,
                base_url=document.base_url,
                api_path=document.api_path,
                auth_env=document.auth_env,
                label=f"{document.provider} · {document.model}",
                reason="configured_by_operator",
            )
            existing = list(document.configured_models)
            if not any(
                _model_route_identity(item) == _model_route_identity(route)
                for item in existing
            ):
                existing.append(route)
            document = document.model_copy(
                update={"configured_models": tuple(existing)}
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
            "reasoning_effort",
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
            return {
                name: self.secret_store.get_secret(name)
                for name in self.secret_store.list_names()
            }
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
            return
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


def _model_route_identity(route: ModelProviderRoute) -> tuple[str, str, str, str, str, str]:
    return (
        str(route.provider or "").strip(),
        str(route.backend or "auto").strip() or "auto",
        str(route.model or "").strip(),
        str(route.base_url or "").strip(),
        str(route.api_path or "").strip(),
        str(route.auth_env or "").strip(),
    )

__all__ = [
    "ModelProviderConfigDocument",
    "LocalModelConfigStore",
    "_quote_dotenv",
    "_parse_dotenv",
    "_unquote_dotenv",
]
