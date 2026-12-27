"""Versioned task/session execution defaults and narrowing bounds."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from agent.providers.llm.reasoning import normalize_reasoning_effort
from .runtime_v3_product_base import ProductModel
from .model_provider_types import ModelProviderRoute


def _normalize_ids(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted({str(item).strip() for item in values if str(item).strip()}))


def _model_route_identity(route: ModelProviderRoute) -> tuple[str, str, str, str, str, str]:
    return (
        route.provider.strip(),
        (route.backend or "auto").strip() or "auto",
        route.model.strip(),
        (route.base_url or "").strip(),
        (route.api_path or "").strip(),
        (route.auth_env or "").strip(),
    )


class MemoryExecutionPolicy(ProductModel):
    """Optional session/Run memory narrowing applied to the project ceiling."""

    mode: Literal["disabled", "read", "read_write"] | None = None
    max_records: int | None = Field(default=None, ge=0, le=100)
    working_ttl_seconds: int | None = Field(default=None, ge=60, le=31_536_000)
    work_session_ttl_seconds: int | None = Field(
        default=None,
        ge=60,
        le=31_536_000,
    )
    project_ttl_seconds: int | None = Field(
        default=None,
        ge=60,
        le=31_536_000,
    )


class WorkSessionExecutionDefaults(ProductModel):
    """Versioned task/session defaults and optional narrowing bounds."""

    model_route: ModelProviderRoute | None = None
    reasoning_effort: str = Field(default="", max_length=32)
    environment_profile: str = Field(default="", max_length=160)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    max_steps: int | None = Field(default=None, ge=1, le=10000)
    max_cost_usd: float | None = Field(default=None, ge=0.0)
    max_uncached_tokens: int | None = Field(default=None, ge=1)
    max_tool_calls: int | None = Field(default=None, ge=1)
    allowed_model_routes: tuple[ModelProviderRoute, ...] = Field(
        default_factory=tuple
    )
    allowed_environment_profiles: tuple[str, ...] = Field(default_factory=tuple)
    allowed_capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    memory_policy: MemoryExecutionPolicy = Field(
        default_factory=MemoryExecutionPolicy
    )

    @field_validator("reasoning_effort")
    @classmethod
    def normalize_reasoning(cls, value: str) -> str:
        return normalize_reasoning_effort(value)

    @field_validator("capability_packs", "allowed_capability_packs", mode="before")
    @classmethod
    def normalize_pack_lists(cls, value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        return _normalize_ids(tuple(value))

    @field_validator("allowed_environment_profiles", mode="before")
    @classmethod
    def normalize_environment_lists(cls, value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        return tuple(
            dict.fromkeys(
                str(item).strip() for item in value if str(item).strip()
            )
        )

    @field_validator("allowed_model_routes", mode="before")
    @classmethod
    def normalize_model_routes(cls, value: Any) -> tuple[ModelProviderRoute, ...]:
        if value is None:
            return ()
        routes = tuple(ModelProviderRoute.model_validate(item) for item in value)
        deduplicated: dict[tuple[str, str, str, str, str, str], ModelProviderRoute] = {}
        for route in routes:
            deduplicated.setdefault(_model_route_identity(route), route)
        return tuple(deduplicated.values())

    @model_validator(mode="after")
    def validate_narrowing_bounds(self) -> WorkSessionExecutionDefaults:
        if self.model_route is not None and self.allowed_model_routes:
            allowed = {
                _model_route_identity(route)
                for route in self.allowed_model_routes
            }
            if _model_route_identity(self.model_route) not in allowed:
                raise ValueError(
                    "session model_route must be inside allowed_model_routes"
                )
        if (
            self.environment_profile
            and self.allowed_environment_profiles
            and self.environment_profile
            not in set(self.allowed_environment_profiles)
        ):
            raise ValueError(
                "session environment_profile must be inside "
                "allowed_environment_profiles"
            )
        if self.allowed_capability_packs:
            outside = tuple(
                pack
                for pack in self.capability_packs
                if pack not in set(self.allowed_capability_packs)
            )
            if outside:
                raise ValueError(
                    "session capability_packs must be inside "
                    "allowed_capability_packs"
                )
        return self
