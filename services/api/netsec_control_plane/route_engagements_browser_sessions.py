from __future__ import annotations

from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .browser_sessions import (
    BrowserSessionCreateRequest,
    BrowserSessionListResponse,
    BrowserSessionMutationResponse,
    BrowserSessionObserveRequest,
    detect_challenge,
)

from typing import Any

from .app_helpers import *  # noqa: F403,F405
from .app_models import *  # noqa: F403,F405


def register_engagement_browser_session_routes(
    app: Any,
    *,
    active_browser_session_store: Any,
    active_store: Any,
) -> None:
    @app.get(
        "/engagements/{engagement_id}/browser-sessions",
        response_model=BrowserSessionListResponse,
    )
    def list_browser_sessions(
        engagement_id: str,
        solved_only: bool = Query(default=False),
    ) -> BrowserSessionListResponse:
        active_store.get_engagement(engagement_id)
        sessions = tuple(
            session.model_dump(mode="json")
            for session in active_browser_session_store.list(
                engagement_id,
                solved_only=solved_only,
            )
        )
        return BrowserSessionListResponse(
            engagement_id=engagement_id,
            sessions=sessions,
            count=len(sessions),
        )
    @app.post(
        "/engagements/{engagement_id}/browser-sessions",
        response_model=BrowserSessionMutationResponse,
    )
    def create_browser_session(
        engagement_id: str,
        request: BrowserSessionCreateRequest,
    ) -> BrowserSessionMutationResponse:
        active_store.get_engagement(engagement_id)
        session = active_browser_session_store.create(engagement_id, request)
        active_store.append_event(
            engagement_id,
            event_type="browser_session.created",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.browser_session_event/1",
                "session_id": session.session_id,
                "target": session.target,
                "correlation_group": session.correlation_group,
                "source": session.source,
            },
        )
        return BrowserSessionMutationResponse(
            engagement_id=engagement_id,
            session_id=session.session_id,
            session=session.model_dump(mode="json"),
        )
    @app.post(
        "/engagements/{engagement_id}/browser-sessions/{session_id}:observe",
        response_model=BrowserSessionMutationResponse,
    )
    def observe_browser_session(
        engagement_id: str,
        session_id: str,
        request: BrowserSessionObserveRequest,
    ) -> BrowserSessionMutationResponse:
        active_store.get_engagement(engagement_id)
        session = active_browser_session_store.get(engagement_id, session_id)
        if session is None:
            raise ContractViolation("browser session not found")
        challenge = detect_challenge(
            response_status=request.response_status,
            response_headers=request.response_headers,
            response_body_preview=request.response_body_preview,
        )
        challenge_solved = (
            challenge["challenge_kind"] == "none"
            or bool(session.challenge_solved)
            or (challenge["recommended_action"] == "none" and request.response_status not in {403, 429, 503})
        )
        updated = active_browser_session_store.update_from_observation(
            engagement_id,
            session_id,
            cookies=request.cookies,
            challenge_kind=challenge["challenge_kind"],  # type: ignore[arg-type]
            challenge_solved=challenge_solved,
        )
        final = updated or session
        active_store.append_event(
            engagement_id,
            event_type="browser_session.observed",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.browser_session_event/1",
                "session_id": session_id,
                "challenge_kind": challenge["challenge_kind"],
                "challenge_solved": final.challenge_solved,
                "recommended_action": challenge["recommended_action"],
            },
        )
        return BrowserSessionMutationResponse(
            engagement_id=engagement_id,
            session_id=session_id,
            session=final.model_dump(mode="json"),
            challenge=challenge,
        )
    @app.post(
        "/engagements/{engagement_id}/browser-sessions/{session_id}:mark-solved",
        response_model=BrowserSessionMutationResponse,
    )
    def mark_browser_session_solved(
        engagement_id: str,
        session_id: str,
        actor_id: str = Query(default="agent_worker", min_length=1, max_length=120),
    ) -> BrowserSessionMutationResponse:
        active_store.get_engagement(engagement_id)
        updated = active_browser_session_store.mark_solved(
            engagement_id,
            session_id,
            actor_id,
        )
        if updated is None:
            raise ContractViolation("browser session not found")
        active_store.append_event(
            engagement_id,
            event_type="browser_session.solved",
            actor=actor_id,
            payload={
                "schema_version": "netsec.browser_session_event/1",
                "session_id": session_id,
            },
        )
        return BrowserSessionMutationResponse(
            engagement_id=engagement_id,
            session_id=session_id,
            session=updated.model_dump(mode="json"),
        )
