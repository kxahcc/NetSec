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
from .web_login import (
    WebLoginAttemptRequest,
    WebLoginAttemptResponse,
    attempt_budget,
    attempt_form_login,
    origin_of,
)

from typing import Any
# NOTE: no names from the wildcard imports are used by this module.



def register_engagement_browser_session_routes(
    app: Any,
    *,
    active_browser_session_store: Any,
    active_store: Any,
) -> None:
    @app.post(
        "/engagements/{engagement_id}/web-login:attempt",
        response_model=WebLoginAttemptResponse,
    )
    def attempt_web_login(
        engagement_id: str,
        request: WebLoginAttemptRequest,
    ) -> WebLoginAttemptResponse:
        """One bounded form-login attempt; a success records the session (F80).

        The crawler and every later channel only reuse a *recorded* session, so
        this endpoint does both halves: try the credentials, and -- when the
        response proves a session -- hand the cookies to the durable browser
        session store, which is what closes the login wall for the rest of the
        run.  Attempts are bounded per origin (review 10 §10 decision 2) and a
        lockout answer stops immediately.
        """

        active_store.get_engagement(engagement_id)
        origin = origin_of(request.target)
        attempts_by_origin: dict[str, int] = {}
        for event in active_store.list_events(engagement_id):
            if event.event_type != "web_surface.auth_attempt":
                continue
            payload = event.payload if isinstance(event.payload, dict) else {}
            event_origin = str(payload.get("origin") or "")
            if event_origin:
                attempts_by_origin[event_origin] = attempts_by_origin.get(event_origin, 0) + 1
        allowed, used = attempt_budget(attempts_by_origin, origin=origin)
        if not allowed:
            outcome = WebLoginAttemptResponse(
                engagement_id=engagement_id,
                origin=origin,
                outcome="budget_exhausted",
                reason="attempt_budget_exhausted",
                attempts_used=used,
                attempts_allowed=used,
                detail="bounded attempts per origin reached; ask the operator for a credential or another route",
            )
            return outcome

        try:
            attempt = attempt_form_login(
                target=request.target,
                username=request.username,
                password=request.password,
                username_field=request.username_field,
                password_field=request.password_field,
                extra_fields=request.extra_fields,
            )
        except Exception as exc:  # noqa: BLE001 - the outcome is the reading
            attempt_outcome = "error"
            attempt_reason = f"{type(exc).__name__}"
            cookies: dict[str, str] = {}
            post_login_url = ""
        else:
            attempt_outcome = attempt.outcome
            attempt_reason = attempt.reason
            cookies = dict(attempt.session_cookies)
            post_login_url = attempt.post_login_url

        session_id = ""
        if attempt_outcome == "established" and cookies:
            session = active_browser_session_store.create(
                engagement_id,
                BrowserSessionCreateRequest(
                    actor_id=request.actor_id,
                    target=origin or request.target,
                    correlation_group="",
                    cookies=cookies,
                    headers={},
                    source="browser_verify",
                ),
            )
            session_id = session.session_id
            active_store.append_event(
                engagement_id,
                event_type="web_surface.auth_session_established",
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.web_surface_auth_session/1",
                    "origin": origin,
                    "session_id": session_id,
                    "cookie_names": sorted(cookies),
                    "post_login_url": post_login_url,
                },
            )
        active_store.append_event(
            engagement_id,
            event_type="web_surface.auth_attempt",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.web_surface_auth_attempt/1",
                "origin": origin,
                "target": request.target,
                "outcome": attempt_outcome,
                "reason": attempt_reason,
                "username_present": bool(request.username),
                "post_login_url": post_login_url,
                "session_id": session_id,
                "reason_asked": request.reason,
            },
        )
        return WebLoginAttemptResponse(
            engagement_id=engagement_id,
            origin=origin,
            outcome=attempt_outcome,
            reason=attempt_reason,
            attempts_used=used + 1,
            attempts_allowed=used + 1,
            session_id=session_id,
            cookie_names=tuple(sorted(cookies)),
            post_login_url=post_login_url,
        )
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
