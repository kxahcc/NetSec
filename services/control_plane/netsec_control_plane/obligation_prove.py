"""Proving one obligation: the model acts, the platform runs it, the model sees it.

An obligation names a unit and a class; the disposal lane supplies the equipment.  What
was missing is the step in between -- a run that proves a web obligation by *asking the
model what to try* and then showing it the raw answer.

This is a loop, not a single question.  A single shot could only work when the first
request the model named was the right one; a unit behind a login wall, or one whose first
probe reads back a redirect, needs the model to *see what happened and act again*.  So a
proof is a bounded sequence of actions:

* ``request``  -- run this HTTP request; its answer is evidence for the judge;
* ``login``    -- try these credentials through the platform's bounded form-login
                   capability, then keep going with the session it establishes;
* ``conclude`` -- stop and record what is missing, with the model's own reason.

The bound is the platform's (``MAX_EXPERIMENTS`` actions, and the per-origin attempt
budget inside the login capability); the choice of action, request and credential is the
model's.  The platform never invents a credential and never keeps its own password list.

The platform keeps what it must: the request stays inside the obligation's own origin,
methods and payloads are bounded, the observation is recorded as an artifact, and the
*verdict* is still the judge's.  The model owns the experiment and the reading of it.
"""

from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import json
import re
from typing import Any, Callable, Mapping, Sequence

from .obligation_consult import CONSULT_KINDS, CONSULT_QUERY_CHARS

#: How many actions one obligation may take before the loop gives up and says what it is
#: missing.  Bounded so "prove" cannot become an unbounded search -- the loop lets the
#: model react to what it saw, and this is the ceiling that keeps that honest.
MAX_EXPERIMENTS = 6

#: How many credential candidates one login action may carry.  The real ceiling is the
#: per-origin attempt budget inside the login capability; this only keeps one answer from
#: carrying an unbounded list.
MAX_LOGIN_CANDIDATES = 8

#: Requests the prover may make.  Reading a target is the proof's default; a POST is how
#: a parameter that lives in a form is exercised at all.
ALLOWED_METHODS = frozenset({"GET", "POST"})

#: How much of a response body is kept as the observation.  The raw artifact keeps the
#: whole thing; the event carries a bounded view of it.
OBSERVATION_CHARS = 4000

EXPERIMENT_EVENT_TYPE = "agent_runtime.obligation_experiment"

#: Who planned an experiment.  The prover's plans are the model's answer, and the record
#: says so; a platform-shaped fallback would carry its own name here instead of being
#: indistinguishable from a model plan.
PLANNED_BY_MODEL = "model"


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

    A request also has to say what it expects to see.  An experiment whose author did not
    state what would count is a blind request: the judge then has nothing to compare the
    answer against, and the transcript cannot show the model why its last move told it
    nothing.  The answer to a plan without one is the reason it was unusable, handed back
    to the model so it can answer again inside the same bound (measured on the first full
    acceptance run: most recorded plans carried a URL and no expectation at all).

    ``planned_by`` is stamped here rather than read from the answer: who planned the
    experiment is a fact the platform knows, and a hook that never recorded it made the run
    read as if the platform had planned every experiment the model in fact chose.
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
    expectation = str(plan.get("expectation") or plan.get("what_would_confirm") or "").strip()
    if not expectation:
        return {"ok": False, "reason": "plan_states_no_expectation"}
    data = plan.get("data") if isinstance(plan.get("data"), Mapping) else {}
    return {
        "ok": True,
        "reason": "",
        "action": "request",
        "method": method,
        "url": url,
        "data": {str(key): str(value) for key, value in data.items()},
        "expectation": expectation[:600],
        "rationale": str(plan.get("rationale") or plan.get("why") or "").strip()[:600],
        "evidence_shape": str(plan.get("evidence_shape") or "").strip()[:120],
        "planned_by": PLANNED_BY_MODEL,
    }


def _validated_login(raw: Any, *, origin: str) -> dict[str, Any]:
    """The ``login`` action, or why it was refused.

    A unit behind a login form cannot be proved by a request that reads the gate back --
    measured on the 2026-09-18 closure run, where every web verdict was "the response is
    the login form".  Credentials are the model's call; what the platform owns is the
    *bound*: one list per action, inside the unit's own origin, spent against the
    per-origin attempt budget the login capability already keeps.  Nothing here decides
    which credentials are right for this product -- that would be the platform guessing
    with a table, which is the thing the model is for.
    """

    if raw in (None, "", {}):
        return {}
    if not isinstance(raw, Mapping):
        return {"ok": False, "reason": "login_not_an_object"}
    credentials = _credential_candidates(raw)
    if not credentials:
        return {"ok": False, "reason": "login_missing_credentials"}
    page = str(raw.get("url") or raw.get("path") or "").strip()
    if not page:
        return {"ok": False, "reason": "login_has_no_url"}
    if "://" in page:
        login_url = page
    elif origin:
        login_url = origin + (page if page.startswith("/") else f"/{page}")
    else:
        return {"ok": False, "reason": "obligation_has_no_origin"}
    if obligation_origin({"endpoint": login_url}) != origin:
        return {
            "ok": False,
            "reason": f"login_outside_the_obligation_origin:{obligation_origin({'endpoint': login_url})}",
        }
    extra = raw.get("extra_fields") if isinstance(raw.get("extra_fields"), Mapping) else {}
    return {
        "ok": True,
        "reason": "",
        "action": "login",
        "url": login_url,
        "credentials": credentials,
        "rationale": str(raw.get("rationale") or raw.get("why") or "").strip()[:600],
        "username_field": str(raw.get("username_field") or "username").strip() or "username",
        "password_field": str(raw.get("password_field") or "password").strip() or "password",
        "extra_fields": {str(key): str(value) for key, value in extra.items()},
    }


def _credential_candidates(raw: Mapping[str, Any]) -> list[dict[str, str]]:
    """The pairs the model named, in order, capped for the loop's transcript.

    A list of candidates is how a model says "I believe these are likely, most likely
    first" -- the platform does not rank them and does not add any of its own.
    """

    pairs: list[dict[str, str]] = []
    candidates = raw.get("credentials")
    if isinstance(candidates, Sequence) and not isinstance(candidates, (str, bytes)):
        for entry in candidates:
            if not isinstance(entry, Mapping):
                continue
            username = str(entry.get("username") or "").strip()
            password = str(entry.get("password") or "")
            if username and password:
                pairs.append(
                    {
                        "username": username,
                        "password": password,
                        "why": str(entry.get("why") or entry.get("reason") or "").strip()[:200],
                    }
                )
    if not pairs:
        # One credential named directly on the action is the same fact spelled shorter.
        username = str(raw.get("username") or "").strip()
        password = str(raw.get("password") or "")
        if username and password:
            pairs.append(
                {
                    "username": username,
                    "password": password,
                    "why": str(raw.get("why") or "").strip()[:200],
                }
            )
    return pairs[:MAX_LOGIN_CANDIDATES]


#: The actions a proof may take.  Named so the loop, the prompt and the reading all say
#: the same word for the same thing.  ``consult`` is how the model reaches the run's own
#: skills and knowledge *before* it chooses a request -- the equipment hangs on the
#: obligation (I3), and what it read is part of the obligation's history.  ``load`` is the
#: second half of that: a search returns rows and the method is the body, so without it a
#: proof could find the right skill and never read it (measured on
#: eng_8de26749375f4715b088: six skill searches, zero bodies loaded).
PROVE_ACTIONS = ("request", "login", "consult", "load", "conclude")
_CONCLUDE_WORDS = frozenset({"conclude", "stop", "give_up", "done"})
_CONSULT_WORDS = frozenset({"consult", "lookup", "read"})
_LOAD_WORDS = frozenset({"load", "skill_load", "open"})

#: How long a name may be in a load action.  Skill names are slugs; anything longer is a
#: sentence, and a named refusal is cheaper than a registry lookup over one.
MAX_LOAD_NAME_CHARS = 120


def _with_action_payload(answer: Mapping[str, Any]) -> Mapping[str, Any]:
    """The action's arguments, whether they are nested under its name or spread flat.

    The prompt documents the nested form; older answers use the flat one.  One reader for
    both keeps "the model did not answer" and "the platform read a different key" apart.
    """

    action = str(answer.get("action") or "").strip().lower()
    if not action:
        return answer
    nested = answer.get(action)
    if not isinstance(nested, Mapping):
        return answer
    merged = {**answer, **nested}
    # The nested block is the same fact said once; keeping the wrapper would only make the
    # merged answer carry an empty ``login``/``request`` key beside its own arguments.
    merged.pop(action, None)
    return merged


def validate_action(answer: Any, *, obligation: Mapping[str, Any]) -> dict[str, Any]:
    """Read one model answer as a prove-loop action, or say why it is not one.

    The model chooses the action; the platform checks its *shape* and keeps it inside the
    unit's origin.  An answer with no ``action`` is read as a ``request``, because that is
    what the first version of this loop asked for and a plan that omits the word should
    not become a refusal.

    Two shapes are accepted for the action's arguments, and the prompt is why: its schema
    hint shows them nested under the action's own name (``{"action": "login", "login":
    {"url": ..., "credentials": [...]}}``), while older answers put them flat on the object.
    Reading only the flat form refused every answer the documented shape describes --
    measured on the second acceptance run, 48 of 59 obligations ended
    ``action_budget_exhausted`` after six refusals each (``login_missing_credentials``,
    ``plan_has_no_target``, ``consult_unknown_corpus:empty``) while the answers were exactly
    what the hint asked for.
    """

    if not isinstance(answer, Mapping):
        return {"ok": False, "reason": "answer_not_an_object"}
    answer = _with_action_payload(answer)
    action = str(answer.get("action") or "").strip().lower()
    if not action or action == "request":
        return validate_plan(answer, obligation=obligation)
    if action == "login":
        origin = obligation_origin(obligation)
        if not origin:
            return {"ok": False, "reason": "obligation_has_no_origin"}
        return _validated_login(answer, origin=origin)
    if action in _LOAD_WORDS or (action == "read" and _load_name(answer)):
        # The method, not the index: the name has to be one the corpus holds, and a name it
        # does not hold comes back as a named miss from the reader rather than a refusal the
        # model cannot act on.
        name = _load_name(answer)
        if not name:
            return {"ok": False, "reason": "load_without_a_name"}
        kind = str(answer.get("kind") or answer.get("corpus") or "skill").strip().lower()
        if kind not in CONSULT_KINDS:
            return {"ok": False, "reason": f"load_unknown_corpus:{kind or 'empty'}"}
        return {
            "ok": True,
            "reason": "",
            "action": "load",
            "kind": kind,
            "name": name[:MAX_LOAD_NAME_CHARS],
        }
    if action in _CONSULT_WORDS:
        # What the run already knows is equipment like any other: the model asks, the
        # platform reads the corpora it already has, and either way the answer is the
        # model's to use.  No corpus knowledge is hard-coded here.
        kind = str(answer.get("kind") or answer.get("corpus") or "").strip().lower()
        query = " ".join(str(answer.get("query") or answer.get("q") or "").split())
        if kind not in CONSULT_KINDS:
            return {"ok": False, "reason": f"consult_unknown_corpus:{kind or 'empty'}"}
        if not query:
            return {"ok": False, "reason": "consult_without_a_query"}
        return {
            "ok": True,
            "reason": "",
            "action": "consult",
            "kind": kind,
            "query": query[:CONSULT_QUERY_CHARS],
        }
    if action in _CONCLUDE_WORDS:
        reason = str(answer.get("reason") or answer.get("why") or "").strip()[:600]
        if not reason:
            return {"ok": False, "reason": "conclude_without_a_reason"}
        missing = answer.get("missing")
        return {
            "ok": True,
            "reason": "",
            "action": "conclude",
            "rationale": reason,
            "missing": [str(entry)[:200] for entry in missing if str(entry).strip()]
            if isinstance(missing, Sequence) and not isinstance(missing, (str, bytes))
            else [],
        }
    return {"ok": False, "reason": f"unknown_action:{action}"}


def _load_name(answer: Mapping[str, Any]) -> str:
    """The row a load action names, however the answer spells it."""

    for key in ("name", "skill", "skill_name", "id", "skill_id"):
        value = " ".join(str(answer.get(key) or "").split())
        if value:
            return value
    return ""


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
    # What the platform can attest is that a session will be carried, and how that
    # session came to exist -- never that the origin accepted it.  Reading "a session
    # exists" as "we are authenticated" is how a login form served with a stale cookie
    # jar became an observation of the unit itself (measured on r25, 2026-09-20).
    session_state = "session_present" if session_id else "no_session"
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
            "session_source": str(session.get("source") or ""),
            "session_verified_at": str(session.get("verified_at") or ""),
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
        "session_source": str(session.get("source") or ""),
        "session_verified_at": str(session.get("verified_at") or ""),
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
    evidence_ref = _evidence_ref(plan, observation, obligation)
    emit_control_plane_event(store,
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
                # What the login step proved, when the plan carried one: "established" is
                # the difference between "the class is not there" and "we never got in".
                "login": dict(observation.get("login") or {}),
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


def run_prove_loop(
    *,
    model_hook: Callable[[Mapping[str, Any]], Any] | None,
    obligation: Mapping[str, Any],
    session: Mapping[str, Any] | None = None,
    session_refresh: Callable[[], Mapping[str, Any] | None] | None = None,
    http_fn: Callable[..., Any] | None = None,
    login_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    consult_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    load_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    login_recorder: Callable[[Mapping[str, Any], Mapping[str, Any]], Any] | None = None,
    max_actions: int = MAX_EXPERIMENTS,
) -> dict[str, Any]:
    """Work one obligation as a bounded loop of model-chosen actions.

    The model is shown the obligation, the session state and everything it tried so far,
    and answers with one action.  The platform runs that action and appends the *reading*
    -- not a paraphrase of it -- to the transcript, then asks again.  That is the whole
    point: a model that can see why its last move failed can make a better next one, and
    a single question cannot offer that.

    Stops when an action produces evidence for the judge, when the model concludes, or
    when the action budget runs out -- and it says which of those happened.
    """

    transcript: list[dict[str, Any]] = []
    current_session = dict(session or {})
    last_invalid: dict[str, Any] = {}
    actions = max(1, int(max_actions))
    for turn in range(1, actions + 1):
        if model_hook is None:
            return _loop_reading(
                False, "no_model_hook", transcript=transcript, turns=turn - 1
            )
        carried = {
            **dict(obligation),
            "session_state": _session_line(current_session),
            "transcript": transcript,
            **last_invalid,
        }
        try:
            answer = model_hook(carried) or {}
        except Exception as exc:  # noqa: BLE001 - a failed call is a named reason
            return _loop_reading(
                False,
                f"model_hook_failed:{type(exc).__name__}",
                transcript=transcript,
                turns=turn,
            )
        action = validate_action(answer, obligation=obligation)
        if not action.get("ok"):
            # The repair is the model's to make: hand back exactly what was unusable and
            # what it said, then let it answer again inside the same bound.
            transcript.append(
                {
                    "turn": turn,
                    "action": "invalid",
                    "reason": str(action.get("reason") or ""),
                    "answer": _readable(answer),
                }
            )
            last_invalid = {
                "previous_answer": _readable(answer),
                "validation_error": str(action.get("reason") or ""),
            }
            continue
        last_invalid = {}
        if action["action"] == "conclude":
            return _loop_reading(
                False,
                str(action.get("rationale") or "concluded"),
                transcript=transcript,
                turns=turn,
                missing=list(action.get("missing") or ()),
            )
        if action["action"] == "login":
            if login_runner is None:
                transcript.append(
                    {
                        "turn": turn,
                        "action": "login",
                        "outcome": "unavailable",
                        "reason": "no_login_capability",
                    }
                )
                continue
            sweep = dict(login_runner(action) or {})
            transcript.append(
                {
                    "turn": turn,
                    "action": "login",
                    "url": str(action.get("url") or ""),
                    "outcome": str(sweep.get("outcome") or ""),
                    "reason": str(sweep.get("reason") or ""),
                    "attempts_used": sweep.get("attempts_used"),
                    "attempts_allowed": sweep.get("attempts_allowed"),
                    "attempted": list(sweep.get("attempted") or ()),
                }
            )
            if session_refresh is not None:
                current_session = dict(session_refresh() or {})
            # A login that established a session is the proof of some classes -- the class
            # standard for ``default_credentials`` and ``brute_force`` is literally
            # ``credential_accepted``.  Leaving it in the transcript only meant the judge
            # never saw it: measured on r25 (2026-09-20), the platform established a session
            # with a shipped default pair three times (``post_login_url`` /index.php,
            # cookies PHPSESSID+security) while every one of the obligation's 18 recorded
            # experiments was a GET readback -- and the verdict for ``default_credentials``
            # came back "no credential pair was ever submitted", which was true of the
            # evidence it was shown and false of the run.
            if login_recorder is not None:
                try:
                    login_recorder(action, sweep)
                except Exception as exc:  # noqa: BLE001 - the reading says so, the loop goes on
                    transcript.append(
                        {
                            "turn": turn,
                            "action": "login",
                            "outcome": "not_recorded",
                            "reason": f"login_recording_failed:{type(exc).__name__}",
                        }
                    )
            continue
        if action["action"] == "consult":
            if consult_runner is None:
                transcript.append(
                    {
                        "turn": turn,
                        "action": "consult",
                        "kind": str(action.get("kind") or ""),
                        "query": str(action.get("query") or ""),
                        "outcome": "unavailable",
                        "reason": "no_corpus_available",
                    }
                )
                continue
            reading = dict(consult_runner(action) or {})
            transcript.append(
                {
                    "turn": turn,
                    "action": "consult",
                    "kind": str(reading.get("kind") or action.get("kind") or ""),
                    "query": str(reading.get("query") or action.get("query") or ""),
                    # The rows the model asked for, bounded: enough to inform the next
                    # action, not the whole library pasted into the transcript.
                    "hits": [
                        {
                            "id": str(row.get("id") or ""),
                            "title": str(row.get("title") or ""),
                            "summary": str(row.get("summary") or ""),
                            # The ranking signal travels with the row: the model can tell a
                            # library that answered it from one that returned its nearest
                            # neighbours because there was nothing closer.  Rank is inside
                            # this one query; the scores are not comparable across queries.
                            "rank": int(row.get("rank") or 0),
                            "score": int(row.get("score") or 0),
                        }
                        for row in (reading.get("hits") or ())
                        if isinstance(row, Mapping)
                    ],
                    "hit_count": int(reading.get("hit_count") or 0),
                    # A miss is a reading too: "we looked and there was nothing" must not
                    # look like "nobody looked".
                    "miss": str(reading.get("miss") or ""),
                }
            )
            continue
        if action["action"] == "load":
            if load_runner is None:
                transcript.append(
                    {
                        "turn": turn,
                        "action": "load",
                        "kind": str(action.get("kind") or ""),
                        "name": str(action.get("name") or ""),
                        "outcome": "unavailable",
                        "reason": "no_corpus_available",
                    }
                )
                continue
            reading = dict(load_runner(action) or {})
            transcript.append(
                {
                    "turn": turn,
                    "action": "load",
                    "kind": str(reading.get("kind") or action.get("kind") or ""),
                    "name": str(reading.get("name") or action.get("name") or ""),
                    "title": str(reading.get("title") or ""),
                    # The method itself, bounded.  This is the step a search cannot replace:
                    # a row says a skill exists, the body says what to try.
                    "body": str(reading.get("body") or ""),
                    "body_chars": int(reading.get("body_chars") or 0),
                    # "The library has no such skill" is a reading the model can act on.
                    "miss": str(reading.get("miss") or ""),
                }
            )
            continue
        # A request: run it.  A request that could not run leaves its reason in the
        # transcript and the model gets the next move; a request that ran is evidence.
        observation = run_experiment(action, http_fn=http_fn, session=current_session)
        transcript.append(
            {
                "turn": turn,
                "action": "request",
                "method": str(action.get("method") or ""),
                "url": str(action.get("url") or ""),
                "executed": bool(observation.get("ok")),
                "status": observation.get("status"),
                "reason": str(observation.get("reason") or ""),
                "session_state": str(observation.get("session_state") or ""),
                "excerpt": str(observation.get("observation") or "")[:OBSERVATION_CHARS],
            }
        )
        if observation.get("ok"):
            reading = _loop_reading(True, "", transcript=transcript, turns=turn)
            reading["plan"] = action
            reading["observation"] = observation
            reading["evidence_ref"] = _evidence_ref(action, observation, obligation)
            return reading

    return _loop_reading(
        False,
        "action_budget_exhausted",
        transcript=transcript,
        turns=actions,
    )


def _loop_reading(
    ok: bool,
    reason: str,
    *,
    transcript: Sequence[Mapping[str, Any]],
    turns: int,
    missing: Sequence[str] = (),
) -> dict[str, Any]:
    return {
        "ok": ok,
        "reason": reason,
        "turns": turns,
        "transcript": [dict(entry) for entry in transcript],
        "missing": [str(entry) for entry in missing],
    }


def _session_line(session: Mapping[str, Any]) -> str:
    """The one line the model is told about the session its next action will use."""

    session_id = str(session.get("session_id") or "").strip()
    if session_id:
        # "authenticated" claimed more than the platform knows: it holds a cookie jar
        # for this origin, and whether the origin accepted it is what the model is
        # there to find out.  The source of the session is a fact the platform does
        # have, so it travels instead.
        source = str(session.get("source") or "").strip()
        return f"session_present ({session_id}{', ' + source if source else ''})"
    reason = str(session.get("reason") or "").strip()
    return f"no_session ({reason})" if reason else "no_session"


def _readable(answer: Any) -> Any:
    try:
        return json.loads(json.dumps(answer, default=str))
    except Exception:  # noqa: BLE001 - a reading must never crash the loop
        return str(answer)[:600]


def _evidence_ref(
    plan: Mapping[str, Any],
    observation: Mapping[str, Any],
    obligation: Mapping[str, Any],
) -> str:
    obligation_id = str(obligation.get("obligation_id") or obligation.get("id") or "")
    fingerprint = abs(
        hash(
            (
                str(plan.get("url")),
                str(observation.get("status")),
                str(observation.get("observation"))[:200],
            )
        )
    )
    return f"netsec://obligation-experiment/{obligation_id or 'unidentified'}/{fingerprint:x}"
