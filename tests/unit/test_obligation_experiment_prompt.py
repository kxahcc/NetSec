"""A retry that repeats the same question gets the same answer.

The experiment loop's first live attempt came back with no target at all
(``plan_has_no_target``). Handing that back is the cheapest repair there is -- but only
if the model is actually told what was wrong, so the prompt has to carry the previous
answer and the reason the platform could not use it.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.app_helpers import obligation_experiment_prompt  # noqa: E402


def test_the_first_prompt_asks_for_an_experiment() -> None:
    prompt = obligation_experiment_prompt(unit="http://h/item", claim_class="sqli")

    assert "http://h/item" in prompt and "sqli" in prompt
    assert "previous_answer" not in prompt


def test_the_repair_prompt_carries_the_mistake_and_the_reason() -> None:
    prompt = obligation_experiment_prompt(
        unit="http://h/item",
        claim_class="sqli",
        previous_answer={"method": "GET", "note": "no target"},
        validation_error="plan_has_no_target",
    )

    assert "plan_has_no_target" in prompt
    assert "no target" in prompt
    assert "previous_answer" in prompt
    assert "same origin" in prompt or "own origin" in prompt


def test_the_model_is_told_what_concluding_actually_does() -> None:
    """The escape hatch has to be visible, or the model will not use it.

    Proving one obligation in this loop allows one bounded HTTP request, a credential
    attempt, a consultation or a conclusion; the specialised validators (and the recorded
    session) live in the host lane the platform enters when the experiment cannot be run.
    A model that reads "conclude: stop and say why" as *giving up* keeps sending requests
    that cannot settle the class -- measured on r22: 46 of 88 tool calls were the plain HTTP
    probe, while sqlmap/nuclei/browser verification were never used at all.
    """

    prompt = obligation_experiment_prompt(unit="http://h/item", claim_class="sqli")

    assert "Concluding is not giving up" in prompt
    assert "host lane" in prompt
    # The lane's value is named in the model's own terms: session, instrument, budget.
    for word in ("session", "instrument"):
        assert word in prompt


def test_an_experiment_without_a_session_is_told_which_answer_is_the_gate() -> None:
    """C57: the platform knows whether it holds a session, so it says so.

    Without this the model planned a POST to ``/vulnerabilities/exec/`` on a DVWA it
    was not logged into, the login page came back with HTTP 200, and the run carried on
    as if the unit had answered -- read back later as "all observations return the same
    1523-byte login page".
    """

    prompt = obligation_experiment_prompt(
        unit="http://h/vulnerabilities/exec",
        claim_class="command_execution",
        session_state=(
            "no_session (no recorded browser session with cookies matches this target)"
        ),
    )

    assert "session: no_session" in prompt
    assert "no recorded browser session" in prompt
    assert "login" in prompt
    assert "not the unit's own behaviour" in prompt


def test_a_recorded_session_is_reported_as_a_fact_not_as_authentication() -> None:
    """r25 (2026-09-20): "session_state: authenticated" was written whenever a session id
    existed, and the verdict model repeated it as fact while the response was DVWA's own
    login form.  The prompt now says what the platform holds and no more."""

    prompt = obligation_experiment_prompt(
        unit="http://h/vulnerabilities/exec",
        claim_class="command_execution",
        session_state="session_present",
    )

    assert "session: session_present" in prompt
    assert "No session is available" not in prompt
    assert "says nothing about whether the origin accepted the session" in prompt


def test_the_prompt_offers_the_three_actions_and_hands_back_the_transcript() -> None:
    """A loop that does not show the model its own last result is a single shot again.

    The three actions are the vocabulary the loop validates; naming them here is what
    makes "log in first, then try the request" something the model can actually ask for.
    """

    prompt = obligation_experiment_prompt(
        unit="http://h/vulnerabilities/sqli",
        claim_class="sqli",
        session_state="no_session (no session)",
        transcript=[
            {
                "turn": 1,
                "action": "login",
                "url": "http://h/login.php",
                "outcome": "failed",
                "reason": "login_form_still_served",
                "attempts_used": 1,
            }
        ],
    )

    assert "`request`" in prompt and "`login`" in prompt and "`conclude`" in prompt
    assert "`consult`" in prompt
    assert "already tried" in prompt
    assert "login_form_still_served" in prompt
    assert "you decide whether to try more" in prompt


def test_a_prompt_without_a_transcript_says_nothing_about_one() -> None:
    prompt = obligation_experiment_prompt(unit="http://h/item", claim_class="sqli")

    assert "already tried" not in prompt


def test_the_proof_prompt_carries_the_judge_s_verdict_on_the_last_evidence() -> None:
    """r25 (2026-09-20): the judge's named gap never reached the role that does the work.

    ``_previous_verdict_for_obligation`` already existed and its own docstring says a retry
    asked blind gets the same answer -- but it was handed only to the *judge*, never to the
    proof loop.  So one obligation collected 15 experiments and three identical verdicts,
    and 10 of the run's 13 graph advances ended at ``decide`` with nothing decided.  The
    judge's ``missing`` list is the most specific instruction the model can be given; it has
    to travel to the next proof turn.
    """

    prompt = obligation_experiment_prompt(
        unit="http://h/login.php",
        claim_class="default_credentials",
        session_state="session_present",
        transcript=[{"turn": 1, "action": "request", "status": 200}],
        judge_verdict={
            "status": "inconclusive",
            "missing": ["a recorded login attempt (POST of username/password)"],
            "reason": "no credential pair was ever submitted",
        },
    )

    assert "already been judged" in prompt
    assert "inconclusive" in prompt
    assert "a recorded login attempt (POST of username/password)" in prompt
    assert "The same observation will be judged the same way" in prompt
    assert "Do not repeat the request" in prompt
    # The repair is still the model's to choose: this is an instruction, not a gate.
    assert "`conclude`" in prompt


def test_a_first_proof_turn_is_not_told_about_a_verdict_that_does_not_exist() -> None:
    prompt = obligation_experiment_prompt(unit="http://h/item", claim_class="sqli")

    assert "already been judged" not in prompt
