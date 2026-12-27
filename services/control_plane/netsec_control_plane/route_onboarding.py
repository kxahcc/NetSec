"""Runtime V3 first-run onboarding status and dismissal routes."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request

from .runtime_v3_onboarding import (
    OnboardingCompleteRequest,
    OnboardingStore,
    OnboardingView,
    build_onboarding_view,
)


def register_onboarding_routes(
    app: Any,
    *,
    settings: Any,
    model_config_store: Any,
    environment_profile_store: Any,
    product_store: Any,
) -> None:
    marker_path = Path(settings.system_config_path).parent / "onboarding.json"
    store = OnboardingStore(marker_path)

    def current_view() -> OnboardingView:
        marker, marker_valid = store.read()
        return build_onboarding_view(
            marker=marker,
            marker_valid=marker_valid,
            auth_enabled=bool(getattr(settings, "auth_enabled", False)),
            model_config_store=model_config_store,
            environment_profile_store=environment_profile_store,
            product_store=product_store,
        )

    @app.get("/runtime-v3/onboarding", response_model=OnboardingView)
    def get_onboarding_status() -> OnboardingView:
        return current_view()

    @app.post(
        "/runtime-v3/onboarding:complete",
        response_model=OnboardingView,
    )
    def complete_onboarding(
        request: OnboardingCompleteRequest,
        http_request: Request,
    ) -> OnboardingView:
        view = current_view()
        if not request.skipped and not view.model_configured:
            raise HTTPException(
                status_code=409,
                detail="configure a model provider before completing onboarding, or skip for now",
            )
        if not request.skipped and view.environment_profile_count <= 0:
            raise HTTPException(
                status_code=409,
                detail="an execution environment profile is required before completing onboarding",
            )
        current = getattr(http_request.state, "current_user", None)
        actor = (
            str(current.get("username") or "admin")
            if isinstance(current, Mapping)
            else "admin"
        )
        store.mark(skipped=request.skipped, actor_id=actor)
        return current_view()


__all__ = ["register_onboarding_routes"]
