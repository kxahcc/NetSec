"""Global Skill catalog, availability and draft review routes."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from fastapi import Query

from netsec_skill_service import SkillStatus, active_skill_user_id

from .control_plane_errors import ControlPlaneContractError
from .skill_route_models import (
    SkillAvailabilityRequest,
    SkillAvailabilityResponse,
    SkillDetailResponse,
    SkillListResponse,
    SkillPluginCreateRequest,
    SkillPluginCreateResponse,
    SkillResourceContentResponse,
    SkillSearchResponse,
    skill_resource_summaries,
    skill_resource_summary,
    skill_summary,
)


def register_skills_routes(
    app: Any,
    *,
    active_skill_registry: Any,
) -> None:
    skills_list_cache: dict[tuple[bool, str], tuple[Any, float]] = {}

    def invalidate_cache() -> None:
        skills_list_cache.clear()

    @app.get("/skills", response_model=SkillListResponse)
    def list_skills(include_non_production: bool = False) -> SkillListResponse:
        import time

        cache_key = (include_non_production, active_skill_user_id())
        now = time.monotonic()
        cached = skills_list_cache.get(cache_key)
        if cached is not None and now - cached[1] < 60.0:
            return cached[0]
        statuses = (
            tuple(SkillStatus) if include_non_production else (SkillStatus.APPROVED,)
        )
        skills = active_skill_registry.list_skills(
            statuses=statuses,
            include_disabled=True,
        )
        result = SkillListResponse(
            skills=tuple(
                skill_summary(
                    skill,
                    enabled=active_skill_registry.is_enabled(skill.name),
                )
                for skill in skills
            ),
            total_skills=active_skill_registry.library_total(),
        )
        skills_list_cache[cache_key] = (result, now)
        return result

    @app.get("/skills:search", response_model=SkillSearchResponse)
    def search_skills(
        q: str = Query(default="", min_length=1, max_length=200),
        limit: int = Query(default=30, ge=1, le=100),
    ) -> SkillSearchResponse:
        query = q.strip()
        if not query:
            return SkillSearchResponse(query=query, total=0, skills=())
        ranked = active_skill_registry.search(query, max_results=limit)
        return SkillSearchResponse(
            query=query,
            total=len(ranked),
            skills=tuple(
                skill_summary(
                    skill,
                    enabled=active_skill_registry.is_enabled(skill.name),
                )
                for skill, _score, _reasons in ranked
            ),
        )

    @app.post("/skills", response_model=SkillPluginCreateResponse)
    def create_skill_plugin(
        request: SkillPluginCreateRequest,
    ) -> SkillPluginCreateResponse:
        try:
            skill, path = active_skill_registry.create_plugin(
                name=request.name,
                description=request.description,
                body=request.body,
                replace_existing=request.replace_existing,
            )
        except (FileExistsError, OSError, TypeError, ValueError) as exc:
            raise ControlPlaneContractError(str(exc)) from exc
        active_skill_registry.set_enabled(skill.name, True)
        invalidate_cache()
        return SkillPluginCreateResponse(
            skill=skill_summary(skill, enabled=True),
            path=str(path),
        )

    @app.get("/skills/{skill_name}/detail", response_model=SkillDetailResponse)
    def get_skill_detail(skill_name: str) -> SkillDetailResponse:
        try:
            skill = active_skill_registry.get_skill(
                skill_name,
                include_disabled=True,
            )
            enabled = active_skill_registry.is_enabled(skill.name)
        except FileNotFoundError as exc:
            raise ControlPlaneContractError(str(exc)) from exc
        return SkillDetailResponse(
            skill=skill_summary(skill, enabled=enabled),
            body=skill.body,
            resource_uri=f"netsec://skills/{quote(skill.name, safe='')}",
            resources=skill_resource_summaries(active_skill_registry, skill.name),
            metadata=dict(skill.metadata),
        )

    @app.get(
        "/skills/{skill_name}/resources/{resource_path:path}",
        response_model=SkillResourceContentResponse,
    )
    def get_skill_resource(
        skill_name: str,
        resource_path: str,
    ) -> SkillResourceContentResponse:
        try:
            metadata, content = active_skill_registry.read_resource(
                skill_name,
                resource_path,
                allow_disabled=True,
            )
        except (FileNotFoundError, OSError, UnicodeError, ValueError) as exc:
            raise ControlPlaneContractError(str(exc)) from exc
        return SkillResourceContentResponse(
            skill_name=skill_name,
            resource=skill_resource_summary(skill_name, metadata),
            content=content,
            truncated=bool(metadata.get("truncated")),
        )

    @app.put(
        "/skills/{skill_name}:availability",
        response_model=SkillAvailabilityResponse,
    )
    def update_skill_availability(
        skill_name: str,
        request: SkillAvailabilityRequest,
    ) -> SkillAvailabilityResponse:
        try:
            skill = active_skill_registry.set_enabled(
                skill_name,
                request.enabled,
            )
        except FileNotFoundError as exc:
            raise ControlPlaneContractError(str(exc)) from exc
        invalidate_cache()
        return SkillAvailabilityResponse(
            skill=skill_summary(skill, enabled=request.enabled)
        )
