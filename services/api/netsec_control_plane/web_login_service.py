"""One bounded form-login capability, served to whoever asks for it.

Two callers need to get through a login wall: the operator route (a human asks) and the
prove loop (the model asks, mid-obligation).  If each kept its own counter, "how many
attempts has this origin already had" would have two answers and the bound would mean
whatever the caller last wrote.  So the counting, the attempt, the lockout stop and the
session record live here once.

The bound is not a policy about *which* credentials are worth trying -- that is the
caller's (the model's) decision.  It is the anti-loop ceiling: a proof must not become a
denial-of-service, and a lockout answer is handed back to the caller to change strategy
rather than being ground through.
"""

from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from collections.abc import Mapping, Sequence
from typing import Any

from .web_login import (
    MAX_ATTEMPTS_PER_ORIGIN,
    attempt_budget,
    attempt_form_login,
    origin_of,
)

WEB_LOGIN_ATTEMPT_EVENT = "web_surface.auth_attempt"
WEB_LOGIN_SESSION_EVENT = "web_surface.auth_session_established"


def attempts_used_by_origin(store: Any, engagement_id: str) -> dict[str, int]:
    """How many form-login attempts each origin has already had, from the events."""

    counts: dict[str, int] = {}
    for event in store.list_events(engagement_id):
        if event.event_type != WEB_LOGIN_ATTEMPT_EVENT:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        origin = str(payload.get("origin") or "")
        if origin:
            counts[origin] = counts.get(origin, 0) + 1
    return counts


def run_form_login(
    *,
    store: Any,
    engagement_id: str,
    target: str,
    credentials: Sequence[Mapping[str, Any]],
    actor_id: str = "agent_worker",
    reason: str = "",
    session_store: Any | None = None,
    username_field: str = "username",
    password_field: str = "password",
    extra_fields: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Try the caller's credentials, in order, inside the per-origin attempt budget.

    Stops at the first ``established`` (the wall is down; the rest of the run reuses the
    session) or when the per-origin budget runs out.  It does *not* stop on a word in the
    answer: what the page said about throttling is recorded as an observation on each
    attempt and the model decides whether to keep asking -- the platform's own bound is
    the budget.  Every attempt is one ``web_surface.auth_attempt`` event, so the count
    survives across turns and callers.

    The password is never written to an event; the reading names the credential by its
    username and by the reason the caller gave for believing in it.
    """

    origin = origin_of(target)
    counted = attempts_used_by_origin(store, engagement_id)
    used = int(counted.get(origin, 0))
    attempted: list[dict[str, Any]] = []
    session_id = ""
    outcome = "budget_exhausted"
    outcome_reason = "attempt_budget_exhausted"
    cookie_names: tuple[str, ...] = ()
    post_login_url = ""
    outcome_observations: dict[str, Any] = {}

    for credential in credentials:
        allowed, used = attempt_budget(counted, origin=origin)
        if not allowed:
            outcome = "budget_exhausted"
            outcome_reason = "attempt_budget_exhausted"
            break
        username = str(credential.get("username") or "")
        password = str(credential.get("password") or "")
        why = str(credential.get("why") or "")[:200]
        try:
            attempt = attempt_form_login(
                target=target,
                username=username,
                password=password,
                username_field=username_field or "username",
                password_field=password_field or "password",
                extra_fields=dict(extra_fields or {}),
            )
        except Exception as exc:  # noqa: BLE001 - the outcome is the reading
            attempt_outcome = "error"
            attempt_reason = f"{type(exc).__name__}"
            cookies: dict[str, str] = {}
            attempt_post_url = ""
            attempt_observations: dict[str, Any] = {}
        else:
            attempt_outcome = attempt.outcome
            attempt_reason = attempt.reason
            cookies = dict(attempt.session_cookies)
            attempt_post_url = attempt.post_login_url
            attempt_observations = dict(getattr(attempt, "observations", {}) or {})

        used += 1
        counted[origin] = counted.get(origin, 0) + 1

        established_session_id = ""
        established_cookies: dict[str, str] = {}
        if attempt_outcome == "established" and cookies and session_store is not None:
            session = session_store.create(
                engagement_id,
                _browser_session_request(
                    actor_id=actor_id,
                    target=origin or target,
                    cookies=cookies,
                ),
            )
            established_session_id = session.session_id
            established_cookies = dict(cookies)

        emit_control_plane_event(store,
            engagement_id,
            event_type=WEB_LOGIN_ATTEMPT_EVENT,
            actor=actor_id,
            payload={
                "schema_version": "netsec.web_surface_auth_attempt/1",
                "origin": origin,
                "target": target,
                "outcome": attempt_outcome,
                "reason": attempt_reason,
                # The credential is named by its username and by *why the caller believed
                # in it*; the password never leaves the caller's answer.
                "username_present": bool(username),
                "why": why,
                "post_login_url": attempt_post_url,
                "session_id": established_session_id,
                "reason_asked": reason,
                # What the answer showed (status, cookie, whether the form was still
                # served, and any throttling words quoted in context).  The model reads
                # this to decide whether to keep trying; the budget is the hard bound.
                "observations": attempt_observations,
            },
        )
        if established_session_id:
            # The attempt is recorded first and the session it proved second: reading the
            # history in order, the attempt is what establishes the session, not the other
            # way round.
            emit_control_plane_event(store,
                engagement_id,
                event_type=WEB_LOGIN_SESSION_EVENT,
                actor=actor_id,
                payload={
                    "schema_version": "netsec.web_surface_auth_session/1",
                    "origin": origin,
                    "session_id": established_session_id,
                    "authenticated": True,
                    "cookie_names": sorted(established_cookies),
                    "post_login_url": attempt_post_url,
                },
            )
        attempted.append(
            {
                "username": username,
                "why": why,
                "outcome": attempt_outcome,
                "reason": attempt_reason,
                "session_id": established_session_id,
                "observations": attempt_observations,
            }
        )
        outcome = attempt_outcome
        outcome_reason = attempt_reason
        post_login_url = attempt_post_url
        outcome_observations = attempt_observations
        if attempt_outcome == "established":
            session_id = established_session_id
            cookie_names = tuple(sorted(cookies))
            break

    return {
        "origin": origin,
        "outcome": outcome,
        "reason": outcome_reason,
        "attempts_used": used,
        "attempts_allowed": MAX_ATTEMPTS_PER_ORIGIN,
        "attempted": attempted,
        "session_id": session_id,
        "cookie_names": list(cookie_names),
        "post_login_url": post_login_url,
        "observations": outcome_observations,
    }


def _browser_session_request(*, actor_id: str, target: str, cookies: Mapping[str, str]) -> Any:
    from .browser_sessions import BrowserSessionCreateRequest  # noqa: PLC0415

    return BrowserSessionCreateRequest(
        actor_id=actor_id,
        target=target,
        correlation_group="",
        cookies=dict(cookies),
        headers={},
        authenticated=True,
        source="browser_verify",
    )
