"""Proving one obligation: the model chooses the experiment, the platform runs it.

An obligation names a unit and a class; the disposal lane supplies the equipment.  What
was missing is the step in between -- a run that proves a web obligation by *asking the
model what to try* and then showing it the raw answer, instead of handing the whole
question to the legacy pipeline and hoping the verdict comes back.

The platform keeps what it must: the request stays inside the obligation's own origin,
methods and payloads are bounded, the observation is recorded as an artifact, and the
*verdict* is still the judge's.  The model owns the experiment and the reading of it.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Mapping, Sequence

#: How many experiments one obligation may run before the loop gives up and says what it
#: is missing.  Bounded so "prove" cannot become an unbounded search.
MAX_EXPERIMENTS = 3

#: Requests the prover may make.  Reading a target is the proof's default; a POST is how
#: a parameter that lives in a form is exercised at all.
ALLOWED_METHODS = frozenset({"GET", "POST"})

#: How much of a response body is kept as the observation.  The raw artifact keeps the
#: whole thing; the event carries a bounded view of it.
OBSERVATION_CHARS = 4000

EXPERIMENT_EVENT_TYPE = "agent_runtime.obligation_experiment"


def obligation_unit(obligation: Mapping[str, Any]) -> str:
    """The unit an obligation payload is about, whichever spelling it uses.

    One reader for one fact: the ledger's payload calls it ``unit_id``, the hypothesis
    rows call it ``endpoint``, and a caller that reads only one of them silently gets an
    empty unit -- which is how the first live experiment came back as "the plan has no
    target" while the model had answered fine.
    """

    for key in ("unit_id", "endpoint", "unit", "target"):
        text = str(obligation.get(key) or "").strip()
        if text:
            return text
    return ""


def obligation_class(obligation: Mapping[str, Any]) -> str:
    """The class an obligation payload is about, whichever spelling it uses."""

    for key in ("class", "claim_class", "category"):
        text = str(obligation.get(key) or "").strip()
        if text:
            return text
    return ""


def obligation_origin(obligation: Mapping[str, Any]) -> str:
    """``scheme://host[:port]`` of the unit an obligation is about."""

    endpoint = obligation_unit(obligation)
    match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*://[^/]+)", endpoint)
    return match.group(1) if match else ""


def validate_plan(plan: Any, *, obligation: Mapping[str, Any]) -> dict[str, Any]:
    """Keep the experiment inside the obligation's origin, or say why it cannot be run.

    The scope guard is the platform's job (I2): a plan that names another host is not a
    proof of this unit, and running it would reach outside what the engagement approved.
    """

    if not isinstance(plan, Mapping):
        return {"ok": False, "reason": "plan_not_an_object"}
    method = str(plan.get("method") or "GET").strip().upper()
    if method not in ALLOWED_METHODS:
        return {"ok": False, "reason": f"method_not_allowed:{method or 'empty'}"}
    target = str(plan.get("url") or plan.get("path") or "").strip()
    if not target:
        return {"ok": False, "reason": "plan_has_no_target"}
    origin = obligation_origin(obligation)
    if "://" in target:
        url = target
    else:
        if not origin:
            return {"ok": False, "reason": "obligation_has_no_origin"}
        url = origin + (target if target.startswith("/") else f"/{target}")
    expected_origin = obligation_origin({"endpoint": url})
    if not origin or expected_origin != origin:
        return {"ok": False, "reason": f"target_outside_the_obligation_origin:{expected_origin}"}
    data = plan.get("data") if isinstance(plan.get("data"), Mapping) else {}
    return {
        "ok": True,
        "reason": "",
        "method": method,
        "url": url,
        "data": {str(key): str(value) for key, value in data.items()},
        "expectation": str(plan.get("expectation") or plan.get("what_would_confirm") or "").strip()[:600],
        "rationale": str(plan.get("rationale") or plan.get("why") or "").strip()[:600],
        "evidence_shape": str(plan.get("evidence_shape") or "").strip()[:120],
    }


def plan_experiment(
    *,
    model_hook: Callable[[Mapping[str, Any]], Any] | None,
    obligation: Mapping[str, Any],
    attempts: int = 2,
) -> dict[str, Any]:
    """Ask the model for the experiment, and hand back its own mistakes once.

    A plan that fails validation is not a dead end: the reason goes back to the model
    ("your answer had no target"), which is the cheapest repair there is and it is the
    model's to make.  The loop is bounded (``attempts``), and the reading keeps the last
    raw answer so a failure can be diagnosed instead of guessed at.
    """

    if model_hook is None:
        return {"ok": False, "reason": "no_model_hook"}
    carried: dict[str, Any] = dict(obligation)
    last: dict[str, Any] = {"ok": False, "reason": "no_model_hook"}
    for attempt in range(1, max(1, int(attempts)) + 1):
        try:
            proposed = model_hook(dict(carried)) or {}
        except Exception as exc:  # noqa: BLE001 - a failed plan is a recorded reason
            return {"ok": False, "reason": f"model_hook_failed:{type(exc).__name__}", "attempts": attempt}
        validated = validate_plan(proposed, obligation=obligation)
        if validated["ok"]:
            validated["planned_by"] = "model"
            validated["attempts"] = attempt
            validated["raw_plan"] = (
                json.loads(json.dumps(proposed, default=str)) if isinstance(proposed, Mapping) else {}
            )
            return validated
        last = dict(validated)
        last["attempts"] = attempt
        last["raw_answer"] = (
            json.loads(json.dumps(proposed, default=str)) if isinstance(proposed, Mapping) else {}
        )
        carried = {
            **dict(obligation),
            "previous_answer": last["raw_answer"],
            "validation_error": str(validated.get("reason") or ""),
        }
    return last


def run_experiment(
    plan: Mapping[str, Any],
    *,
    http_fn: Callable[..., Any] | None = None,
    timeout: float = 15.0,
    session: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run the planned request and keep the raw answer.

    ``http_fn`` is the platform's bounded HTTP call
    (``capability_probe_executor._http_request`` by default), so tests can drive the
    loop without a network and production uses the same executor the deterministic
    probes already use.

    ``session`` is the platform's recorded browser session for the plan's origin (the
    same one the deterministic Web probe binds).  The answer carries back whether it
    ran authenticated, because an answer read through a login gate is the gate's
    behaviour, not the unit's: measured 2026-09-18, an experiment whose planned URL sat
    behind a login gate recorded the gate's own login page with ``ok: true``.
    """

    if not plan.get("ok"):
        return {"ok": False, "reason": plan.get("reason") or "plan_not_runnable"}
    if http_fn is None:
        from .capability_probe_executor import _http_request as http_fn  # noqa: PLC0415
    session = session or {}
    cookies = tuple(session.get("cookies") or ())
    session_id = str(session.get("session_id") or "")
    session_reason = str(session.get("reason") or "")
    session_state = "authenticated" if session_id else "unauthenticated"
    data = plan.get("data") or None
    try:
        status, _headers, _cookies, body = http_fn(
            str(plan["url"]),
            data=data or None,
            method=str(plan["method"]),
            timeout=timeout,
            cookie_jar=_cookie_jar(cookies) if cookies else None,
        )
    except Exception as exc:  # noqa: BLE001 - a failed experiment is an observation too
        return {
            "ok": False,
            "reason": f"request_failed:{type(exc).__name__}",
            "url": str(plan.get("url") or ""),
            "method": str(plan.get("method") or ""),
            "session_state": session_state,
            "session_reason": session_reason,
        }
    text = str(body or "")
    return {
        "ok": True,
        "reason": "",
        "url": str(plan.get("url") or ""),
        "method": str(plan.get("method") or ""),
        "status": int(status),
        "body_chars": len(text),
        "observation": text[:OBSERVATION_CHARS],
        "truncated": len(text) > OBSERVATION_CHARS,
        "session_state": session_state,
        "session_id": session_id,
        "session_reason": session_reason,
    }


def _cookie_jar(cookies: Sequence[tuple[str, str]]) -> Any:
    """A cookie jar carrying the recorded session's cookies into one request."""

    import http.cookiejar  # noqa: PLC0415 - only needed when a session exists

    jar = http.cookiejar.CookieJar()
    for name, value in cookies:
        jar.set_cookie(
            http.cookiejar.Cookie(
                version=0,
                name=str(name),
                value=str(value),
                port=None,
                port_specified=False,
                domain="",
                domain_specified=False,
                domain_initial_dot=False,
                path="/",
                path_specified=True,
                secure=False,
                expires=None,
                discard=True,
                comment=None,
                comment_url=None,
                rest={},
            )
        )
    return jar


def record_experiment(
    *,
    store: Any,
    engagement_id: str,
    obligation: Mapping[str, Any],
    plan: Mapping[str, Any],
    observation: Mapping[str, Any],
    actor: str = "agent_worker",
) -> dict[str, Any]:
    """Record the experiment and its raw answer as the obligation's evidence.

    The event carries the obligation id, so "which experiment was run for which
    obligation, and what came back" is one fact in one place -- the run's own history.
    """

    obligation_id = str(obligation.get("obligation_id") or obligation.get("id") or "")
    evidence_ref = (
        f"netsec://obligation-experiment/{obligation_id or 'unidentified'}"
        f"/{abs(hash((str(plan.get('url')), str(observation.get('status')), str(observation.get('observation'))[:200]))):x}"
    )
    store.append_event(
        engagement_id,
        event_type=EXPERIMENT_EVENT_TYPE,
        actor=actor,
        payload={
            "schema_version": "netsec.obligation_experiment/1",
            "obligation_id": obligation_id,
            "unit": obligation_unit(obligation),
            "claim_class": obligation_class(obligation),
            "plan": {
                "method": str(plan.get("method") or ""),
                "url": str(plan.get("url") or ""),
                "data_keys": sorted((plan.get("data") or {}).keys()),
                "expectation": str(plan.get("expectation") or ""),
                "rationale": str(plan.get("rationale") or ""),
                "evidence_shape": str(plan.get("evidence_shape") or ""),
                "planned_by": str(plan.get("planned_by") or ""),
            },
            "observation": {
                "ok": bool(observation.get("ok")),
                "reason": str(observation.get("reason") or ""),
                "status": observation.get("status"),
                "body_chars": observation.get("body_chars"),
                "truncated": bool(observation.get("truncated")),
                "excerpt": str(observation.get("observation") or "")[:OBSERVATION_CHARS],
                # C57: which session produced this answer.  An answer read through the
                # login gate is the gate's behaviour, and saying so structurally keeps
                # "we saw the login page" from being read as "we saw the target".
                "session_state": str(observation.get("session_state") or ""),
                "session_id": str(observation.get("session_id") or ""),
                "session_reason": str(observation.get("session_reason") or ""),
            },
            "evidence_refs": [evidence_ref],
        },
    )
    return {
        "obligation_id": obligation_id,
        "executed": bool(observation.get("ok")),
        "status": observation.get("status"),
        "reason": str(observation.get("reason") or ""),
        "evidence_ref": evidence_ref,
    }
