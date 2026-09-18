from __future__ import annotations


from typing import Any
from pydantic import BaseModel, ConfigDict, Field

from .app_helpers import (
    _build_stage1_correlations,
    _build_stage1_recommendations,
)
from .app_models import (
    Stage1CorrelationResponse,
    Stage1RecommendationResponse,
)
from .stage1_prioritisation import evaluate_prioritisation


class Stage1PrioritisationRequest(BaseModel):
    """The mapping agent's own priority for what it found (C.46)."""

    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="web_asset_agent", min_length=1, max_length=120)
    items: tuple[dict[str, Any], ...] = Field(default_factory=tuple)


class Stage1PrioritisationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    accepted: int = Field(ge=0)
    rejected: tuple[dict[str, str], ...] = Field(default_factory=tuple)
    event_id: str = ""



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

    @app.post(
        "/engagements/{engagement_id}/stage1/prioritisation:record",
        response_model=Stage1PrioritisationResponse,
    )
    def record_stage1_prioritisation(
        engagement_id: str,
        request: Stage1PrioritisationRequest,
    ) -> Stage1PrioritisationResponse:
        """Record the agent's priority, and say which items the platform refused and why.

        Refused items are returned rather than silently dropped: a priority with no reason, or
        one resting on an evidence id that does not exist, must not reach the console as if the
        model had judged it.
        """

        active_store.get_engagement(engagement_id)
        events = active_store.list_events(engagement_id)
        known_evidence: set[str] = set()
        for event in events:
            for ref in getattr(event, "evidence_refs", ()) or ():
                evidence_id = getattr(ref, "evidence_id", "")
                if evidence_id:
                    known_evidence.add(str(evidence_id))
        assessment = active_store.get_web_assessment(engagement_id)
        if assessment is not None:
            for ref in getattr(assessment, "evidence_refs", ()) or ():
                evidence_id = getattr(ref, "evidence_id", "")
                if evidence_id:
                    known_evidence.add(str(evidence_id))
            for finding in getattr(assessment, "candidate_findings", ()) or ():
                for ref in getattr(finding, "evidence_refs", ()) or ():
                    evidence_id = getattr(ref, "evidence_id", "")
                    if evidence_id:
                        known_evidence.add(str(evidence_id))
        decision = evaluate_prioritisation(
            request.items,
            known_evidence_ids=known_evidence,
        )
        event_id = ""
        if decision.accepted:
            event = active_store.append_event(
                engagement_id,
                event_type="stage1.prioritisation.recorded",
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.stage1_prioritisation/1",
                    "items": [item.as_payload() for item in decision.accepted],
                    "rejected": list(decision.rejected),
                },
            )
            event_id = str(getattr(event, "event_id", "") or "")
        return Stage1PrioritisationResponse(
            engagement_id=engagement_id,
            accepted=len(decision.accepted),
            rejected=decision.rejected,
            event_id=event_id,
        )
