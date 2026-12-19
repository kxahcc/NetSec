"""Proving one obligation: the model acts, the platform runs it, the model sees it.

Proof used to be a single shot -- one question, one request, one answer -- which could
only work when the model's first guess was already the right one.  A unit behind a login
wall needed a *second* move after the first one showed the gate, so a proof is now a
bounded loop of model-chosen actions and the platform's job is to show the model exactly
what each move returned.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.obligation_prove import (  # noqa: E402
    EXPERIMENT_EVENT_TYPE,
    MAX_EXPERIMENTS,
    MAX_LOGIN_CANDIDATES,
    record_experiment,
    run_experiment,
    run_prove_loop,
    validate_action,
    validate_plan,
)


def _obligation() -> dict:
    # The production spelling: the ledger's payload calls the unit ``unit_id`` and the
    # class ``class``.  The first version of this fixture used spellings the product never
    # emits, so the tests passed while the live loop planned nothing.
    return {
        "obligation_id": "obligation:web:endpoint:http://h/vulnerabilities/sqli::::sqli",
        "unit_id": "http://h/vulnerabilities/sqli",
        "class": "sqli",
    }


def _run_ok(url, **kwargs):  # noqa: ANN001, ANN202, ARG001
    return 200, [], [], "You have an error in your SQL syntax near '1'''"


def test_both_spellings_of_a_payload_are_read() -> None:
    """One reader for one fact: the ledger and the hypothesis rows name it differently."""

    from netsec_control_plane.obligation_prove import obligation_class, obligation_unit

    ledger_payload = {"unit_id": "http://h/item", "class": "sqli"}
    hypothesis_payload = {"endpoint": "http://h/item", "claim_class": "sqli"}

    assert obligation_unit(ledger_payload) == obligation_unit(hypothesis_payload) == "http://h/item"
    assert obligation_class(ledger_payload) == obligation_class(hypothesis_payload) == "sqli"


def test_the_proof_loop_hands_the_model_the_judge_s_last_verdict() -> None:
    """The feedback edge that was missing (r25, 2026-09-20).

    The judge's verdict is the most specific instruction the model can get; without it the
    proof loop can only repeat what it already tried.  This pins the wiring: whatever the
    bridge puts on the obligation as ``judge_verdict`` reaches the model's own turn.
    """

    seen: list[dict] = []

    def hook(carried):  # noqa: ANN001, ANN202
        seen.append(dict(carried))
        return {"action": "conclude", "reason": "the judge's gap says what is missing"}

    verdict = {
        "status": "inconclusive",
        "missing": ["a recorded login attempt (POST of username/password)"],
        "reason": "no credential pair was ever submitted",
    }
    reading = run_prove_loop(
        model_hook=hook,
        obligation={**_obligation(), "judge_verdict": verdict},
    )

    assert seen and seen[0]["judge_verdict"] == verdict
    # ``conclude`` is a legal move that produces no evidence, so the loop ends with the
    # model's own words as the reason and stops asking -- it does not spin.
    assert reading["ok"] is False
    assert reading["reason"] == "the judge's gap says what is missing"
    assert reading["turns"] == 1


def test_a_plan_outside_the_units_origin_is_refused() -> None:
    """The scope guard is the platform's (I2): another host is not this unit's proof."""

    refused = validate_plan(
        {"url": "http://elsewhere.example/x", "method": "GET"},
        obligation=_obligation(),
    )
    assert refused["ok"] is False
    assert refused["reason"].startswith("target_outside_the_obligation_origin")

    # A write verb is not a reading, and the loop only runs bounded readings.
    assert validate_plan(
        {"path": "/vulnerabilities/sqli", "method": "DELETE"},
        obligation=_obligation(),
    )["reason"] == "method_not_allowed:DELETE"


def test_a_plan_on_the_unit_is_accepted_and_keeps_its_reasoning() -> None:
    plan = validate_plan(
        {
            "path": "/vulnerabilities/sqli/?id=1'",
            "method": "get",
            "expectation": "a database error appears",
            "rationale": "the parameter is reflected into a query",
            "evidence_shape": "error_signature",
        },
        obligation=_obligation(),
    )

    assert plan["ok"] is True
    assert plan["action"] == "request"
    assert plan["method"] == "GET"
    assert plan["url"] == "http://h/vulnerabilities/sqli/?id=1'"
    assert plan["evidence_shape"] == "error_signature"
    assert "query" in plan["rationale"]


def test_a_plan_that_states_no_expectation_is_handed_back_not_run() -> None:
    """A blind request is not an experiment: the judge would have nothing to compare.

    Measured on the first full acceptance run: most recorded plans carried a URL and an
    empty expectation, so the model was never told what its own answer had to show, and the
    judge was asked to settle a class from a request nobody had a reading for.
    """

    refused = validate_plan(
        {"path": "/vulnerabilities/sqli/?id=1'", "method": "GET"},
        obligation=_obligation(),
    )

    assert refused["ok"] is False
    assert refused["reason"] == "plan_states_no_expectation"


def test_the_plan_says_the_model_planned_it() -> None:
    """Who planned the experiment is the platform's fact to write down, not the model's."""

    plan = validate_plan(
        {
            "path": "/vulnerabilities/sqli/?id=1'",
            "method": "GET",
            "expectation": "a database error appears",
            # A hook that names somebody else does not get to answer for the platform.
            "planned_by": "platform",
        },
        obligation=_obligation(),
    )

    assert plan["planned_by"] == "model"


def test_the_platform_runs_a_request_action_and_keeps_the_evidence() -> None:
    seen_urls: list[str] = []

    def fake_http(url, **kwargs):  # noqa: ANN001, ANN202, ARG001
        seen_urls.append(url)
        return 200, [], [], "SQL syntax error"

    reading = run_prove_loop(
        model_hook=lambda carried: {  # noqa: ARG005
            "action": "request",
            "path": "/vulnerabilities/sqli/?id=1'",
            "method": "GET",
            "expectation": "SQL error",
        },
        obligation=_obligation(),
        http_fn=fake_http,
    )

    assert reading["ok"] is True
    assert reading["turns"] == 1
    assert seen_urls == ["http://h/vulnerabilities/sqli/?id=1'"]
    assert reading["plan"]["method"] == "GET"
    assert reading["evidence_ref"].startswith("netsec://obligation-experiment/")
    # The transcript is what the model would see if it took another turn.
    assert reading["transcript"][0]["action"] == "request"
    assert reading["transcript"][0]["executed"] is True


def test_a_login_action_is_handed_to_the_platforms_login_capability() -> None:
    """The credentials are the model's; the counting and the bound are the platform's."""

    calls: list[dict] = []

    def fake_login(action):  # noqa: ANN001, ANN202
        calls.append(dict(action))
        return {
            "outcome": "established",
            "reason": "",
            "attempts_used": 1,
            "attempts_allowed": 5,
            "attempted": [{"username": "admin", "outcome": "established", "reason": ""}],
            "session_id": "bs-1",
        }

    refreshed: list[int] = []
    turns: list[dict] = []

    def model(carried):  # noqa: ANN001, ANN202
        turns.append(dict(carried))
        if len(turns) == 1:
            return {
                "action": "login",
                "url": "/login.php",
                "credentials": [
                    {"username": "admin", "password": "admin", "why": "product default"},
                    {"username": "gordonb", "password": "abc123", "why": "second guess"},
                ],
            }
        return {
            "action": "request",
            "path": "/vulnerabilities/sqli/?id=1'",
            "method": "GET",
            "expectation": "the page comes back with the profile row for id 1",
        }

    reading = run_prove_loop(
        model_hook=model,
        obligation=_obligation(),
        http_fn=_run_ok,
        login_runner=fake_login,
        session_refresh=lambda: (refreshed.append(1), {"session_id": "bs-1"})[1],
    )

    assert reading["ok"] is True and reading["turns"] == 2
    assert calls and calls[0]["url"] == "http://h/login.php"
    # The model's own list, in its own order, with its own reasons -- nothing added.
    assert [entry["username"] for entry in calls[0]["credentials"]] == ["admin", "gordonb"]
    assert calls[0]["credentials"][0]["why"] == "product default"
    assert refreshed, "the session the login established has to be picked up before the request"
    # The second turn is told a session is now carried: that is the loop.  It is not
    # told the origin "is authenticated" -- the platform holds a cookie jar, and
    # whether the unit accepted it is what the response has to show.
    assert turns[1]["session_state"].startswith("session_present")
    assert reading["transcript"][0]["action"] == "login"
    assert reading["transcript"][0]["outcome"] == "established"


def test_a_locked_out_login_is_reported_and_does_not_end_the_loop() -> None:
    """A lockout is a reading the model reacts to, not a silent dead end."""

    turns: list[dict] = []

    def model(carried):  # noqa: ANN001, ANN202
        turns.append(dict(carried))
        if len(turns) == 1:
            return {
                "action": "login",
                "url": "/login.php",
                "username": "admin",
                "password": "wrong",
            }
        return {"action": "conclude", "reason": "the target locks accounts", "missing": ["a credential"]}

    reading = run_prove_loop(
        model_hook=model,
        obligation=_obligation(),
        http_fn=_run_ok,
        login_runner=lambda action: {"outcome": "locked", "reason": "too many attempts", "attempts_used": 1},
    )

    assert reading["ok"] is False
    assert reading["reason"] == "the target locks accounts"
    assert reading["missing"] == ["a credential"]
    assert reading["transcript"][0]["outcome"] == "locked"
    # The model saw the lockout before it concluded -- the transcript is the feedback.
    assert turns[1]["transcript"][0]["outcome"] == "locked"


def test_a_second_request_is_allowed_when_the_first_one_could_not_run() -> None:
    """A request that never reached the unit is not evidence; the model gets to try again."""

    attempts: list[str] = []

    def fake_http(url, **kwargs):  # noqa: ANN001, ANN202, ARG001
        attempts.append(url)
        if len(attempts) == 1:
            raise TimeoutError("slow")
        return 200, [], [], "SQL syntax error"

    reading = run_prove_loop(
        model_hook=lambda carried: {
            "action": "request",
            "path": f"/vulnerabilities/sqli/?id={len(attempts) + 1}",
            "method": "GET",
            "expectation": "a SQL error for one of the two ids",
        },
        obligation=_obligation(),
        http_fn=fake_http,
    )

    assert reading["ok"] is True and reading["turns"] == 2
    assert reading["transcript"][0]["executed"] is False
    assert reading["transcript"][0]["reason"] == "request_failed:TimeoutError"
    assert reading["transcript"][1]["executed"] is True


def test_an_unusable_answer_is_handed_back_with_its_own_reason() -> None:
    """The repair is the model's to make; the reading keeps what it actually said."""

    seen: list[dict] = []

    def confused(carried):  # noqa: ANN001, ANN202
        seen.append(dict(carried))
        if "validation_error" in carried:
            return {
                "path": "/vulnerabilities/sqli/?id=1",
                "method": "GET",
                "expectation": "the id is reflected back into the profile row",
            }
        return {"method": "GET", "note": "no target in this answer"}

    reading = run_prove_loop(
        model_hook=confused, obligation=_obligation(), http_fn=_run_ok
    )

    assert reading["ok"] is True
    assert seen[-1]["validation_error"] == "plan_has_no_target"
    assert seen[-1]["previous_answer"]["note"] == "no target in this answer"


def test_the_loop_stops_at_its_action_budget_and_says_so() -> None:
    """The bound is real and it is the platform's: a stuck model cannot loop forever."""

    calls = {"n": 0}

    def stuck(carried):  # noqa: ANN001, ANN202, ARG001
        calls["n"] += 1
        return {"method": "GET"}  # always unusable: no target

    reading = run_prove_loop(
        model_hook=stuck, obligation=_obligation(), http_fn=_run_ok, max_actions=3
    )

    assert reading["ok"] is False
    assert reading["reason"] == "action_budget_exhausted"
    assert reading["turns"] == 3
    assert calls["n"] == 3, "the model is not asked a fourth time"
    assert MAX_EXPERIMENTS >= 1


def test_every_failure_mode_leaves_a_named_reason() -> None:
    no_model = run_prove_loop(model_hook=None, obligation=_obligation())
    assert no_model["ok"] is False and no_model["reason"] == "no_model_hook"

    def broken(_obligation):  # noqa: ANN001, ANN202
        raise RuntimeError("provider down")

    failed = run_prove_loop(model_hook=broken, obligation=_obligation())
    assert failed["reason"] == "model_hook_failed:RuntimeError"

    network = run_experiment(
        {"ok": True, "url": "http://h/x", "method": "GET"},
        http_fn=lambda url, **kwargs: (_ for _ in ()).throw(TimeoutError("slow")),  # noqa: ARG005
    )
    assert network["ok"] is False
    assert network["reason"] == "request_failed:TimeoutError"


def test_an_experiment_says_which_session_produced_its_answer() -> None:
    """C57: a login page read back through the gate is the gate's behaviour.

    Measured 2026-09-18: an experiment on ``/vulnerabilities/exec/`` recorded the
    1523-byte login page with ``ok: true`` and no indication that nobody was
    logged in, so "the class is not there" and "we never reached the unit" looked
    identical.  The observation now carries the session that produced it.
    """

    plan = validate_plan(
        {
            "path": "/vulnerabilities/exec/",
            "method": "POST",
            "expectation": "the marker is echoed back",
        },
        obligation={
            "obligation_id": "obligation:web:endpoint:http://h/vulnerabilities/exec::::command_execution",
            "unit_id": "http://h/vulnerabilities/exec",
            "class": "command_execution",
        },
    )
    assert plan["ok"] is True

    jars: list[object] = []

    def fake_http(url, **kwargs):  # noqa: ANN001, ANN202, ARG001
        jars.append(kwargs.get("cookie_jar"))
        return 200, {}, [], "<title>Login :: DVWA</title>"

    anonymous = run_experiment(
        plan,
        http_fn=fake_http,
        session={
            "cookies": (),
            "session_id": "",
            "origin": "http://h",
            "reason": "no recorded browser session with cookies matches this target",
        },
    )
    assert anonymous["session_state"] == "no_session"
    assert "no recorded browser session" in anonymous["session_reason"]
    assert jars[-1] is None, "without a session the request must not invent one"

    authenticated = run_experiment(
        plan,
        http_fn=fake_http,
        session={
            "cookies": (("PHPSESSID", "abc123"), ("security", "low")),
            "session_id": "bs-1",
            "origin": "http://h",
            "reason": "",
        },
    )
    assert authenticated["session_state"] == "session_present"
    assert authenticated["session_id"] == "bs-1"
    sent = jars[-1]
    assert sent is not None, "the recorded session must reach the request"
    assert {cookie.name: cookie.value for cookie in sent} == {
        "PHPSESSID": "abc123",
        "security": "low",
    }


def test_the_recorded_experiment_carries_the_session_it_ran_with() -> None:
    class _Store:
        def __init__(self) -> None:
            self.events: list[dict] = []

        def append_event(self, engagement_id, *, event_type, actor, payload, **kwargs):  # noqa: ANN001, ANN202, ARG002
            self.events.append({"event_type": event_type, "payload": payload, "actor": actor})

    plan = validate_plan(
        {
            "path": "/login.php",
            "method": "GET",
            "expectation": "the login form comes back",
        },
        obligation=_obligation(),
    )
    observation = run_experiment(
        plan,
        http_fn=lambda url, **kwargs: (200, {}, [], "ok"),  # noqa: ARG005
        session={"cookies": (), "session_id": "", "reason": "no session"},
    )
    store = _Store()
    record_experiment(
        store=store,
        engagement_id="eng-session-1",
        obligation=_obligation(),
        plan=plan,
        observation=observation,
    )
    recorded = store.events[0]["payload"]["observation"]
    assert recorded["session_state"] == "no_session"
    assert recorded["session_reason"] == "no session"
    assert store.events[0]["event_type"] == EXPERIMENT_EVENT_TYPE


def test_the_login_action_reads_the_models_candidates_and_refuses_the_rest() -> None:
    """One action, one origin, a bounded list, and the model's own reasons kept."""

    accepted = validate_action(
        {
            "action": "login",
            "path": "/login.php",
            "credentials": [
                {"username": "admin", "password": "password", "why": "documented default"},
                {"username": "", "password": "x", "why": "nameless"},
            ],
        },
        obligation=_obligation(),
    )
    assert accepted["ok"] is True and accepted["action"] == "login"
    assert accepted["url"] == "http://h/login.php"
    assert [entry["username"] for entry in accepted["credentials"]] == ["admin"]
    assert accepted["credentials"][0]["why"] == "documented default"

    capped = validate_action(
        {
            "action": "login",
            "path": "/login.php",
            "credentials": [
                {"username": f"u{index}", "password": "p"} for index in range(MAX_LOGIN_CANDIDATES + 4)
            ],
        },
        obligation=_obligation(),
    )
    assert len(capped["credentials"]) == MAX_LOGIN_CANDIDATES

    elsewhere = validate_action(
        {
            "action": "login",
            "url": "http://elsewhere.example/login.php",
            "username": "a",
            "password": "b",
        },
        obligation=_obligation(),
    )
    assert elsewhere["ok"] is False
    assert elsewhere["reason"].startswith("login_outside_the_obligation_origin")

    nameless = validate_action(
        {"action": "login", "path": "/login.php", "username": "admin"},
        obligation=_obligation(),
    )
    assert nameless["reason"] == "login_missing_credentials"


def test_the_conclude_action_needs_a_reason_and_an_unknown_action_is_named() -> None:
    concluded = validate_action(
        {"action": "give_up", "reason": "no route past the gate", "missing": ["a credential"]},
        obligation=_obligation(),
    )
    assert concluded["ok"] is True and concluded["action"] == "conclude"
    assert concluded["missing"] == ["a credential"]

    silent = validate_action({"action": "conclude"}, obligation=_obligation())
    assert silent["reason"] == "conclude_without_a_reason"

    unknown = validate_action({"action": "escalate"}, obligation=_obligation())
    assert unknown["reason"] == "unknown_action:escalate"


def test_a_request_action_is_still_the_default_when_the_word_is_absent() -> None:
    """The first version of this loop never said ``action``; those answers must keep working."""

    read = validate_action(
        {
            "path": "/vulnerabilities/sqli/",
            "method": "GET",
            "expectation": "the module page comes back",
        },
        obligation=_obligation(),
    )
    assert read["ok"] is True and read["action"] == "request"


def test_the_model_may_consult_a_corpus_before_it_chooses_a_request() -> None:
    """Skills and knowledge are equipment on the obligation: ask, read, then act."""

    turns: list[dict] = []
    consulted: list[dict] = []

    def model(carried):  # noqa: ANN001, ANN202
        turns.append(dict(carried))
        if len(turns) == 1:
            return {"action": "consult", "kind": "skill", "query": "sqli"}
        return {
            "action": "request",
            "path": "/vulnerabilities/sqli/?id=1'",
            "method": "GET",
            "expectation": "the response carries what the consulted skill says to look for",
        }

    def fake_consult(action):  # noqa: ANN001, ANN202
        consulted.append(dict(action))
        return {
            "kind": "skill",
            "query": "sqli",
            "hits": [
                {"id": "wstg-inpv-05", "title": "SQL injection", "summary": "quote the parameter"}
            ],
            "hit_count": 1,
            "miss": "",
        }

    reading = run_prove_loop(
        model_hook=model,
        obligation=_obligation(),
        http_fn=_run_ok,
        consult_runner=fake_consult,
    )

    assert reading["ok"] is True and reading["turns"] == 2
    assert consulted == [{"ok": True, "reason": "", "action": "consult", "kind": "skill", "query": "sqli"}]
    entry = reading["transcript"][0]
    assert entry["action"] == "consult"
    assert entry["hit_count"] == 1
    assert entry["hits"][0]["id"] == "wstg-inpv-05"
    # The second turn is handed what the library said -- that is what makes it a loop.
    assert turns[1]["transcript"][0]["hits"][0]["id"] == "wstg-inpv-05"


def test_a_consultation_that_finds_nothing_is_handed_back_as_a_miss() -> None:
    turns: list[dict] = []

    def model(carried):  # noqa: ANN001, ANN202
        turns.append(dict(carried))
        if len(turns) == 1:
            return {"action": "consult", "kind": "knowledge", "query": "nonexistent technology"}
        return {"action": "conclude", "reason": "the library had nothing", "missing": ["a source"]}

    reading = run_prove_loop(
        model_hook=model,
        obligation=_obligation(),
        http_fn=_run_ok,
        consult_runner=lambda action: {
            "kind": "knowledge",
            "query": action["query"],
            "hits": [],
            "hit_count": 0,
            "miss": "no_match",
        },
    )

    assert reading["ok"] is False
    assert reading["transcript"][0]["miss"] == "no_match"
    assert turns[1]["transcript"][0]["miss"] == "no_match"


def test_a_consultation_with_no_corpus_is_named_rather_than_silent() -> None:
    reading = run_prove_loop(
        model_hook=lambda carried: (
            {"action": "consult", "kind": "skill", "query": "sqli"}
            if not carried.get("transcript")
            else {"action": "conclude", "reason": "no library here", "missing": ["a library"]}
        ),
        obligation=_obligation(),
        http_fn=_run_ok,
    )

    assert reading["transcript"][0]["reason"] == "no_corpus_available"


def test_the_consult_action_is_validated_by_name() -> None:
    good = validate_action(
        {"action": "consult", "kind": "knowledge", "query": "  sql   injection "},
        obligation=_obligation(),
    )
    assert good["ok"] is True and good["action"] == "consult"
    assert good["query"] == "sql injection"

    assert (
        validate_action({"action": "consult", "kind": "intel", "query": "x"}, obligation=_obligation())[
            "reason"
        ]
        == "consult_unknown_corpus:intel"
    )
    assert (
        validate_action({"action": "consult", "kind": "skill"}, obligation=_obligation())["reason"]
        == "consult_without_a_query"
    )


def test_the_documented_nested_action_shape_is_read() -> None:
    """The prompt's own schema hint nests the arguments; the validator has to read that.

    Measured on the second acceptance run (r24): 59 obligations recorded a plan reading, 48
    of them ``action_budget_exhausted`` -- six refusals each -- while the answers were exactly
    the shape the hint documents:
    ``{"action": "login", "login": {"url": "/login.php", "credentials": [...]}}`` was read as
    ``login_missing_credentials`` (the validator looked for a top-level ``credentials``),
    ``{"consult": {"kind": "knowledge", "query": "..."}}`` as ``consult_unknown_corpus:empty``,
    and ``{"request": {"method": "GET", "path": "/login.php", ...}}`` as
    ``plan_has_no_target``.
    """

    login = validate_action(
        {
            "action": "login",
            "login": {
                "url": "/login.php",
                "username_field": "username",
                "password_field": "password",
                "credentials": [{"username": "admin", "password": "password", "why": "documented default"}],
            },
        },
        obligation=_obligation(),
    )
    consult = validate_action(
        {"action": "consult", "consult": {"kind": "knowledge", "query": "generic default credentials"}},
        obligation=_obligation(),
    )
    request = validate_action(
        {
            "action": "request",
            "request": {
                "method": "GET",
                "path": "/vulnerabilities/sqli/?id=1'",
                "expectation": "a database error appears",
                "evidence_shape": "error_signature",
            },
        },
        obligation=_obligation(),
    )
    conclude = validate_action(
        {"action": "conclude", "conclude": {"reason": "no session is available", "missing": ["a session"]}},
        obligation=_obligation(),
    )

    assert login["ok"] is True and login["action"] == "login", login
    assert login["url"] == "http://h/login.php"
    assert [entry["username"] for entry in login["credentials"]] == ["admin"]
    assert consult["ok"] is True and consult["kind"] == "knowledge", consult
    assert request["ok"] is True and request["url"] == "http://h/vulnerabilities/sqli/?id=1'", request
    assert conclude["ok"] is True and conclude["action"] == "conclude", conclude
    assert conclude["missing"] == ["a session"]


def test_the_flat_shape_still_reads() -> None:
    """The older spelling must keep working: one reader, two accepted shapes."""

    plan = validate_action(
        {"action": "request", "path": "/x", "method": "GET", "expectation": "the page comes back"},
        obligation=_obligation(),
    )
    assert plan["ok"] is True and plan["url"] == "http://h/x"

    login = validate_action(
        {"action": "login", "url": "/login.php", "username": "admin", "password": "password"},
        obligation=_obligation(),
    )
    assert login["ok"] is True and login["action"] == "login"


def test_an_established_login_is_recorded_as_the_obligation_s_own_observation() -> None:
    """r25 (2026-09-20): the platform logged in with a default pair three times and the
    judge never saw it.

    The class standard for ``default_credentials`` is literally ``credential_accepted``: the
    proof is that the target accepted the credential.  The login action's result used to
    reach the transcript only -- which the next *proof* turn reads and the *judge* does not
    -- so all 18 of the obligation's recorded experiments were GET readbacks and the verdict
    answered "no credential pair was ever submitted".
    """

    from netsec_control_plane.obligation_prove import run_prove_loop

    recorded: list[tuple[dict, dict]] = []
    answers = [
        {"action": "login", "url": "/login.php", "credentials": [
            {"username": "admin", "password": "hunter2", "why": "shipped default"}]},
        {"action": "conclude", "reason": "nothing else to try", "missing": []},
    ]

    def hook(_carried):  # noqa: ANN001, ANN202
        return answers.pop(0) if answers else {"action": "conclude", "reason": "done"}

    sweep = {
        "outcome": "established",
        "reason": "",
        "attempts_used": 1,
        "attempts_allowed": 6,
        "attempted": [{"username": "admin", "why": "shipped default", "outcome": "established", "reason": ""}],
        "post_login_url": "http://h/index.php",
        "cookie_names": ["PHPSESSID", "security"],
        "session_id": "bs-1",
    }
    reading = run_prove_loop(
        model_hook=hook,
        obligation=_obligation(),
        login_runner=lambda _action: sweep,
        login_recorder=lambda action, result: recorded.append((dict(action), dict(result))),
    )

    assert len(recorded) == 1, "the login attempt must reach the evidence, not just the transcript"
    action, result = recorded[0]
    assert action["action"] == "login" and result["outcome"] == "established"
    assert reading["transcript"][0]["outcome"] == "established"


def test_the_recorded_login_observation_is_credential_accepted_and_keeps_no_password() -> None:
    """The three things the standard needs, and the one thing it forbids.

    ``credential_accepted`` is the shape the class standard accepts; the landing URL and the
    session cookies are what make the reading checkable; the password is never written.
    """

    import json as _json
    from types import SimpleNamespace

    from netsec_control_plane import agent_framework_bridge as bridge
    from netsec_control_plane import web_login_service

    class _Store:
        def __init__(self) -> None:
            self.events: list[dict] = []

        def append_event(self, engagement_id, *, event_type, actor, payload, **kwargs):  # noqa: ANN001, ANN202, ARG002
            self.events.append({"event_type": event_type, "payload": payload, "actor": actor})

        def list_events(self, _engagement_id: str):  # noqa: ANN202
            return list(self.events)

    sweep = {
        "outcome": "established",
        "reason": "",
        "attempts_used": 1,
        "attempts_allowed": 6,
        "attempted": [
            {
                "username": "admin",
                "why": "shipped default",
                "outcome": "established",
                "reason": "",
                "session_id": "bs-1",
            }
        ],
        "post_login_url": "http://h/index.php",
        "cookie_names": ["PHPSESSID", "security"],
        "session_id": "bs-1",
        "observations": [],
    }
    original = web_login_service.run_form_login
    web_login_service.run_form_login = lambda **_kwargs: dict(sweep)  # type: ignore[assignment]
    answers = [
        {"action": "login", "url": "/login.php", "credentials": [
            {"username": "admin", "password": "hunter2", "why": "shipped default"}]},
        {"action": "conclude", "reason": "done"},
    ]
    try:
        store = _Store()
        bridge._prove_obligation_by_experiment(
            store=store,
            engagement_id="eng-login-1",
            obligation=_obligation(),
            model_hook=lambda _carried: answers.pop(0),
            actor="test",
        )
    finally:
        web_login_service.run_form_login = original  # type: ignore[assignment]

    experiments = [
        event["payload"]
        for event in store.events
        if event["event_type"] == "agent_runtime.obligation_experiment"
    ]
    assert experiments, "the login attempt must be recorded as this obligation's experiment"
    payload = experiments[0]
    assert payload["plan"]["method"] == "POST"
    assert payload["plan"]["evidence_shape"] == "credential_accepted"
    assert payload["observation"]["login"]["outcome"] == "established"
    assert payload["observation"]["login"]["post_login_url"] == "http://h/index.php"
    assert payload["observation"]["login"]["cookie_names"] == ["PHPSESSID", "security"]
    assert payload["observation"]["session_id"] == "bs-1"
    assert payload["observation"]["ok"] is True
    # The password is never recorded -- only the username and the caller's own reason.
    blob = _json.dumps(store.events, ensure_ascii=False, default=str)
    assert "hunter2" not in blob
    assert payload["observation"]["login"]["attempted"][0]["username"] == "admin"
