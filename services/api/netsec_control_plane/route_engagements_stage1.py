from __future__ import annotations


from typing import Any
from .app_helpers import (
    _build_stage1_correlations,
    _build_stage1_recommendations,
)
from .app_models import (
    Stage1CorrelationResponse,
    Stage1RecommendationResponse,
)



def register_engagement_stage1_routes(
    app: Any,
    *,
    active_store: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/stage1/recommendations", response_model=Stage1RecommendationResponse)
    def get_stage1_recommendations(engagement_id: str) -> Stage1RecommendationResponse:
        active_store.get_engagement(engagement_id)
        return _build_stage1_recommendations(active_store, engagement_id)
    @app.get("/engagements/{engagement_id}/stage1/correlations", response_model=Stage1CorrelationResponse)
    def get_stage1_correlations(engagement_id: str) -> Stage1CorrelationResponse:
        active_store.get_engagement(engagement_id)
        return _build_stage1_correlations(active_store, engagement_id)
