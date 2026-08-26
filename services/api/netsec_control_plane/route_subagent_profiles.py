from __future__ import annotations

from netsec_v2_contracts import (
    ContractViolation,
)
from .subagent_profile_config import (
    SubagentProfileOverride,
    SubagentProfileListResponse,
    SubagentProfileUpdate,
    SubagentProfileUpdateResponse,
    effective_subagent_profiles,
    merge_profile_override,
)

from typing import Any

from .app_helpers import *  # noqa: F403,F405
from .app_models import *  # noqa: F403,F405


def register_subagent_profiles_routes(
    app: Any,
    *,
    _snapshot_config_before_change: Any,
    active_subagent_profile_config_store: Any,
) -> None:
    @app.get("/subagent-profiles", response_model=SubagentProfileListResponse)
    def list_subagent_profiles() -> SubagentProfileListResponse:
        profiles = effective_subagent_profiles(
            _subagent_profile_registry().list(),
            active_subagent_profile_config_store,
        )
        return SubagentProfileListResponse(
            profiles=profiles,
            enabled_count=sum(1 for profile in profiles if profile.enabled),
            disabled_count=sum(1 for profile in profiles if not profile.enabled),
            config_path=str(active_subagent_profile_config_store.config_path),
        )
    @app.put("/subagent-profiles/{profile_id}", response_model=SubagentProfileUpdateResponse)
    def update_subagent_profile(
        profile_id: str,
        request: SubagentProfileUpdate,
    ) -> SubagentProfileUpdateResponse:
        _snapshot_config_before_change()
        default = _subagent_profile_registry().get(profile_id)
        if default is None:
            raise ContractViolation(f"unknown subagent profile {profile_id!r}")
        saved = active_subagent_profile_config_store.update(profile_id, request)
        effective = merge_profile_override(default, saved.saved)
        return saved.model_copy(update={"effective": effective.model_dump(mode="json")})
    @app.delete("/subagent-profiles/{profile_id}", response_model=SubagentProfileUpdateResponse)
    def reset_subagent_profile(profile_id: str) -> SubagentProfileUpdateResponse:
        default = _subagent_profile_registry().get(profile_id)
        if default is None:
            raise ContractViolation(f"unknown subagent profile {profile_id!r}")
        active_subagent_profile_config_store.reset(profile_id)
        effective = merge_profile_override(default, None)
        return SubagentProfileUpdateResponse(
            profile_id=profile_id,
            saved=SubagentProfileOverride(),
            effective=effective.model_dump(mode="json"),
        )
