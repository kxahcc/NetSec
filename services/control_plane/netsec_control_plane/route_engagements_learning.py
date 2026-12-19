from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from typing import Any
from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .app_helpers import (
    _skill_name_from_failure_mode,
)
from .app_models import (
    SkillDraftDistillationResponse,
)




def register_engagement_learning_routes(
    app: Any,
    *,
    _distill_skill_draft_from_web_assessment: Any,
    _regenerate_learning_recommendations: Any,
    active_learning_loop_store: Any,
    active_store: Any,
) -> None:
    @app.post("/engagements/{engagement_id}/learning:generate")
    def generate_learning_recommendations(
        engagement_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        stored = _regenerate_learning_recommendations(engagement_id, actor_id)
        return {
            "engagement_id": engagement_id,
            "recommendations": [
                recommendation.model_dump(mode="json")
                for recommendation in stored
            ],
            "count": len(stored),
        }
    @app.get("/engagements/{engagement_id}/learning")
    def list_learning_recommendations(engagement_id: str) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        recommendations = active_learning_loop_store.list(engagement_id)
        return {
            "engagement_id": engagement_id,
            "recommendations": [
                recommendation.model_dump(mode="json")
                for recommendation in recommendations
            ],
            "count": len(recommendations),
        }
    @app.post(
        "/engagements/{engagement_id}/learning/{recommendation_id}:ignore",
    )
    def ignore_learning_recommendation(
        engagement_id: str,
        recommendation_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        recommendation = active_learning_loop_store.ignore(
            engagement_id,
            recommendation_id,
        )
        if recommendation is None:
            raise ContractViolation("learning recommendation not found")
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="learning_loop.ignored",
            actor=actor_id,
            payload={
                "schema_version": "netsec.learning_loop_event/1",
                "recommendation_id": recommendation_id,
                "failure_mode": recommendation.failure_mode,
            },
        )
        return {
            "engagement_id": engagement_id,
            "recommendation": recommendation.model_dump(mode="json"),
        }
    @app.post(
        "/engagements/{engagement_id}/learning/{recommendation_id}:queue",
    )
    def queue_learning_recommendation(
        engagement_id: str,
        recommendation_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        recommendation = active_learning_loop_store.queue(
            engagement_id,
            recommendation_id,
        )
        if recommendation is None:
            raise ContractViolation("learning recommendation not found")
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="learning_loop.queued",
            actor=actor_id,
            payload={
                "schema_version": "netsec.learning_loop_event/1",
                "recommendation_id": recommendation_id,
                "failure_mode": recommendation.failure_mode,
                "suggested_skill_ids": list(recommendation.suggested_skill_ids),
            },
        )
        return {
            "engagement_id": engagement_id,
            "recommendation": recommendation.model_dump(mode="json"),
        }
    @app.post(
        "/engagements/{engagement_id}/learning/{recommendation_id}:distill",
        response_model=SkillDraftDistillationResponse,
    )
    def distill_learning_recommendation(
        engagement_id: str,
        recommendation_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> SkillDraftDistillationResponse:
        active_store.get_engagement(engagement_id)
        recommendation = active_learning_loop_store.list(engagement_id)
        recommendation = next(
            (
                item
                for item in recommendation
                if item.recommendation_id == recommendation_id
                and item.status in {"recommended", "queued"}
            ),
            None,
        )
        if recommendation is None:
            raise ContractViolation("learning recommendation not found or not distillable")
        safe_name = _skill_name_from_failure_mode(recommendation.failure_mode)
        response = _distill_skill_draft_from_web_assessment(
            engagement_id,
            actor_id=actor_id,
            name=safe_name,
            title=f"Learning loop skill: {recommendation.failure_mode}",
            source_run_id="",
            success_level="l3_candidate",
            include_host_runs=False,
            event_type_prefix="skill.learning_loop_draft",
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="learning_loop.distilled",
            actor=actor_id,
            payload={
                "schema_version": "netsec.learning_loop_event/1",
                "recommendation_id": recommendation_id,
                "failure_mode": recommendation.failure_mode,
                "skill_name": safe_name,
                "draft_path": response.draft_path,
                "ready_for_review": response.ready_for_review,
            },
        )
        return response
