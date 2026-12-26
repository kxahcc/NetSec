from __future__ import annotations

import hashlib
import os
from contextlib import contextmanager
from typing import Any

from fastapi import Query, Request
from pydantic import BaseModel, ConfigDict, Field
from agent.providers.llm.config import LLMConfig
from agent.providers.llm.base import usage_from_result
from agent.providers.llm.factory import build_provider
from agent.providers.llm.fallback import llm_route_metadata
from agent.providers.llm.reasoning import REASONING_EFFORT_LEVELS
from .control_plane_errors import ControlPlaneContractError as ContractViolation
from .route_health import ROUTE_HEALTH_REGISTRY
from .provider_capabilities import probe_provider_capabilities
from .model_catalog import ModelCatalogResponse, model_catalog
from .model_config import (
    ModelAgentRole,
    ModelProviderCapabilityCatalog,
    ModelProviderCheckRequest,
    ModelProviderCheckResponse,
    ModelProviderRoute,
    ModelProviderStatus,
    ModelProviderUpdate,
    RoleModelProviderStatus,
    ModelRoleProfileUpdate,
    model_provider_capability,
    model_provider_capability_catalog,
)
from .runtime_v3_model_roles import runtime_v3_model_role_definitions


class ModelProviderStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_provider: ModelProviderStatus
    role_profiles: tuple[RoleModelProviderStatus, ...] = Field(default_factory=tuple)


class ModelProviderUpdateRequest(ModelProviderUpdate):
    pass


class ModelRoleProfileUpdateRequest(ModelRoleProfileUpdate):
    pass


class ModelRoleProfileStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_provider: ModelProviderStatus
    role_profile: RoleModelProviderStatus
    role_profiles: tuple[RoleModelProviderStatus, ...] = Field(default_factory=tuple)


class ModelProviderChoice(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    choice_id: str
    label: str
    route: ModelProviderRoute
    configured: bool
    is_default: bool = False
    roles: tuple[str, ...] = Field(default_factory=tuple)
    sources: tuple[str, ...] = Field(default_factory=tuple)
    supports_reasoning: bool = False
    reasoning_effort_options: tuple[str, ...] = Field(default_factory=tuple)
    default_reasoning_effort: str = ""
    context_window_tokens: int | None = None
    max_output_tokens: int | None = None


class ModelProviderChoicesResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = "netsec.model_provider_choices/1"
    default_choice_id: str = ""
    choices: tuple[ModelProviderChoice, ...] = Field(default_factory=tuple)
    reasoning_effort_options: tuple[str, ...] = REASONING_EFFORT_LEVELS


def _model_choice_identity(status: Any) -> tuple[str, ...]:
    def value(key: str) -> str:
        raw = getattr(status, key, "")
        return str(raw or "").strip()

    return (
        value("provider"),
        value("backend") or "auto",
        value("model"),
        value("base_url"),
        value("api_path"),
        value("auth_env"),
    )


def _model_choice_id(identity: tuple[str, ...]) -> str:
    digest = hashlib.sha256("|".join(identity).encode("utf-8")).hexdigest()[:16]
    return f"model-{digest}"


def _model_provider_choices(
    status: ModelProviderStatus,
    role_statuses: tuple[RoleModelProviderStatus, ...],
    configured_statuses: tuple[RoleModelProviderStatus, ...] = (),
) -> ModelProviderChoicesResponse:
    entries: list[tuple[str, str, Any]] = [("default", "", status)]
    for index, configured in enumerate(configured_statuses, start=1):
        entries.append((f"configured:{index}", "", configured))
    for role_status in role_statuses:
        entries.append(("role", role_status.role, role_status))
        for index, fallback in enumerate(role_status.fallback_chain or (), start=1):
            entries.append((f"fallback:{role_status.role}:{index}", role_status.role, fallback))

    default_status = next(
        (item for item in role_statuses if item.role == "main_agent"),
        status,
    )
    default_choice_id = _model_choice_id(_model_choice_identity(default_status))
    merged: dict[str, dict[str, Any]] = {}
    for source, role, item in entries:
        identity = _model_choice_identity(item)
        choice_id = _model_choice_id(identity)
        capability = model_provider_capability(item)
        supports_reasoning = bool(capability.supports_reasoning)
        options = tuple(capability.reasoning_effort_options or ())
        if supports_reasoning and not options:
            options = REASONING_EFFORT_LEVELS
        reasoning_default = str(getattr(item, "reasoning_effort", "") or "").strip()
        context_window = (
            getattr(item, "context_window_tokens", None)
            or capability.context_window_tokens
        )
        max_output = getattr(item, "max_output_tokens", None) or capability.max_output_tokens
        label = f"{getattr(item, 'provider', '')} · {getattr(item, 'model', '')}"
        current = merged.get(choice_id)
        if current is None:
            merged[choice_id] = {
                "choice_id": choice_id,
                "label": label,
                "route": ModelProviderRoute(
                    provider=str(getattr(item, "provider", "") or ""),
                    backend=str(getattr(item, "backend", "") or "auto"),
                    model=str(getattr(item, "model", "") or ""),
                    base_url=getattr(item, "base_url", None),
                    api_path=getattr(item, "api_path", None),
                    auth_env=getattr(item, "auth_env", None),
                    label=label,
                    reason=source,
                ),
                "configured": bool(getattr(item, "configured", False)),
                "is_default": choice_id == default_choice_id,
                "roles": (role,) if role else (),
                "sources": (source,),
                "supports_reasoning": supports_reasoning,
                "reasoning_effort_options": options,
                "default_reasoning_effort": reasoning_default,
                "context_window_tokens": context_window,
                "max_output_tokens": max_output,
            }
            continue
        current["configured"] = bool(current["configured"] and getattr(item, "configured", False))
        current["is_default"] = bool(current["is_default"] or choice_id == default_choice_id)
        current["roles"] = tuple(sorted(set((*current["roles"], *((role,) if role else ())))))
        current["sources"] = tuple(sorted(set((*current["sources"], source))))
        if not current["default_reasoning_effort"] and reasoning_default:
            current["default_reasoning_effort"] = reasoning_default
        if current["context_window_tokens"] is None and context_window is not None:
            current["context_window_tokens"] = context_window
        if current["max_output_tokens"] is None and max_output is not None:
            current["max_output_tokens"] = max_output

    choices = tuple(
        ModelProviderChoice(**item)
        for item in sorted(
            merged.values(),
            key=lambda item: (
                not bool(item["is_default"]),
                not bool(item["configured"]),
                str(item["label"]).casefold(),
            ),
        )
    )
    return ModelProviderChoicesResponse(
        default_choice_id=default_choice_id,
        choices=choices,
    )


@contextmanager
def _temporary_model_provider_environment(env: dict[str, str]):
    previous: dict[str, str | None] = {}
    for key, value in env.items():
        previous[key] = os.environ.get(key)
        os.environ[key] = value
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _model_provider_probe_tools() -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": "netsec_probe_noop",
                "description": (
                    "No-op capability probe. Do not call unless the model "
                    "decides a tool call is needed."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "status": {"type": "string", "description": "Probe status."}
                    },
                    "required": ["status"],
                },
            },
        }
    ]


def register_model_provider_routes(
    app: Any,
    *,
    _resolve_model_owner: Any,
    _snapshot_config_before_change: Any,
    active_model_config_store: Any,
    _on_model_provider_changed: Any = None,
) -> None:
    @app.get("/model-provider", response_model=ModelProviderStatusResponse)
    def model_provider_status(
        request: Request,
        owner_user_id: str | None = Query(default=None, max_length=120),
    ) -> ModelProviderStatusResponse:
        owner = _resolve_model_owner(request, owner_user_id)
        try:
            status = active_model_config_store.get_status(owner=owner)
            role_profiles = active_model_config_store.list_role_statuses(owner=owner)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        return ModelProviderStatusResponse(model_provider=status, role_profiles=role_profiles)
    @app.get("/model-provider/capabilities", response_model=ModelProviderCapabilityCatalog)
    def model_provider_capabilities(
        request: Request,
        owner_user_id: str | None = Query(default=None, max_length=120),
    ) -> ModelProviderCapabilityCatalog:
        owner = _resolve_model_owner(request, owner_user_id)
        try:
            status = active_model_config_store.get_status(owner=owner)
            role_profiles = active_model_config_store.list_role_statuses(owner=owner)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        return model_provider_capability_catalog(status, role_profiles)

    @app.get("/model-provider/choices", response_model=ModelProviderChoicesResponse)
    def model_provider_choices(
        request: Request,
        owner_user_id: str | None = Query(default=None, max_length=120),
    ) -> ModelProviderChoicesResponse:
        owner = _resolve_model_owner(request, owner_user_id)
        try:
            status = active_model_config_store.get_status(owner=owner)
            role_profiles = active_model_config_store.list_role_statuses(owner=owner)
            configured_statuses = tuple(
                active_model_config_store.get_route_status(
                    route,
                    "main_agent",
                    owner=owner,
                )
                for route in active_model_config_store.list_configured_routes(
                    owner=owner
                )
            )
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        return _model_provider_choices(
            status,
            role_profiles,
            configured_statuses,
        )

    @app.get("/model-provider/models", response_model=ModelCatalogResponse)
    def model_provider_models(
        provider: str | None = Query(default=None, max_length=120),
        query: str = Query(default="", max_length=120),
        limit: int = Query(default=200, ge=1, le=500),
    ) -> ModelCatalogResponse:
        return model_catalog(provider, query=query, limit=limit)

    @app.get("/model-provider/v3-roles")
    def model_provider_v3_roles(
        request: Request,
        owner_user_id: str | None = Query(default=None, max_length=120),
    ) -> dict[str, Any]:
        owner = _resolve_model_owner(request, owner_user_id)
        try:
            role_profiles = active_model_config_store.list_role_statuses(owner=owner)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        return {
            "schema_version": "netsec.runtime_v3_model_roles/1",
            "roles": [
                definition.model_dump(mode="json")
                for definition in runtime_v3_model_role_definitions()
            ],
            "role_profiles": [
                profile.model_dump(mode="json")
                for profile in role_profiles
            ],
        }
    @app.get("/model-provider:probe")
    def probe_model_provider(
        request: Request,
        role: str | None = None,
        owner_user_id: str | None = Query(default=None, max_length=120),
        timeout_seconds: float = Query(default=5.0, ge=1.0, le=30.0),
    ) -> dict[str, Any]:
        owner = _resolve_model_owner(request, owner_user_id)
        try:
            if role:
                status = active_model_config_store.get_role_status(role, owner=owner)
            else:
                status = active_model_config_store.get_status(owner=owner)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        snapshot = probe_provider_capabilities(
            status.model_dump(mode="json"),
            timeout_seconds=timeout_seconds,
            environ=active_model_config_store.effective_environment(
                owner=owner
            ),
        )
        return {"model_provider": status.model_dump(mode="json"), "capabilities": snapshot}
    @app.get("/model-provider/routes:health")
    def model_route_health() -> dict[str, Any]:
        return {
            "schema_version": "netsec.route_health/1",
            "routes": ROUTE_HEALTH_REGISTRY.snapshot(),
        }
    @app.post("/model-provider:check", response_model=ModelProviderCheckResponse)
    def check_model_provider(request: ModelProviderCheckRequest) -> ModelProviderCheckResponse:
        try:
            if request.role:
                status = active_model_config_store.get_role_status(request.role, request.model_overrides)
            else:
                status = active_model_config_store.get_status(request.model_overrides)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        capability = model_provider_capability(status)
        response = ModelProviderCheckResponse(model_provider=status, capability=capability, live_probe=request.live_probe)
        if not request.live_probe:
            return response
        if not status.configured:
            return response.model_copy(
                update={
                    "probe_status": "skipped_unconfigured",
                    "probe_error": "Selected route is not configured; save a local secret or choose a no-key local provider.",
                }
            )
        try:
            with _temporary_model_provider_environment(active_model_config_store.effective_environment()):
                provider = build_provider(
                    LLMConfig(
                        provider=status.provider,
                        backend=status.backend,
                        base_url=status.base_url or "",
                        api_path=status.api_path or "/chat/completions",
                        model=status.model,
                        auth_env=status.auth_env or "",
                    )
                )
                chat_arguments: dict[str, Any] = {
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are a NetSec Agent model connectivity probe. Reply with compact JSON.",
                        },
                        {
                            "role": "user",
                            "content": '{"probe":"netsec_model_provider_check","response":"ok"}',
                        },
                    ],
                    "tools": _model_provider_probe_tools() if request.include_tools else None,
                    "temperature": 0,
                }
                if bool(getattr(provider, "supports_json_object", False)):
                    chat_arguments["response_format"] = {"type": "json_object"}
                result = provider.chat(**chat_arguments)
        except Exception as exc:  # noqa: BLE001 - live provider checks must return safe diagnostics, not crash UI.
            return response.model_copy(
                update={
                    "probe_status": "failed",
                    "probe_error_type": type(exc).__name__,
                    "probe_error": str(exc)[:800],
                }
            )
        return response.model_copy(
            update={
                "probe_status": "ok",
                "usage": usage_from_result(result),
                "route_metadata": llm_route_metadata(result),
            }
        )
    @app.put("/model-provider", response_model=ModelProviderStatusResponse)
    def update_model_provider(
        request: Request,
        body: ModelProviderUpdateRequest,
    ) -> ModelProviderStatusResponse:
        owner = _resolve_model_owner(request)
        _snapshot_config_before_change()
        try:
            status = active_model_config_store.update(
                ModelProviderUpdate.model_validate(body.model_dump(exclude_unset=True)),
                owner=owner,
            )
            if _on_model_provider_changed is not None:
                _on_model_provider_changed(status)
            role_profiles = active_model_config_store.list_role_statuses(owner=owner)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        return ModelProviderStatusResponse(model_provider=status, role_profiles=role_profiles)
    @app.put("/model-provider/roles/{role}", response_model=ModelRoleProfileStatusResponse)
    def update_model_role_profile(
        role: str,
        request: ModelRoleProfileUpdateRequest,
    ) -> ModelRoleProfileStatusResponse:
        try:
            role_profile = active_model_config_store.update_role_profile(
                role,
                ModelRoleProfileUpdate.model_validate(request.model_dump(exclude_unset=True)),
            )
            status = active_model_config_store.get_status()
            role_profiles = active_model_config_store.list_role_statuses()
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        return ModelRoleProfileStatusResponse(
            model_provider=status,
            role_profile=role_profile,
            role_profiles=role_profiles,
        )
