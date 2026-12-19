"""Form login is structural, bounded, and reports rather than concludes.

Nothing in the loop could log in and hand the cookies back, so a target behind a login
wall stayed unmapped.  These tests pin the pure half of that action: parse the form
(CSRF hidden fields included), decide from the response whether a session was
established, report anything the answer said about throttling, and keep attempts
bounded per origin.

The verdict used to be a word list: any of "too many failed", "rate limit", "captcha"
anywhere in the body meant "the account is locked", and the caller then dropped the
session cookie, broke the credential loop and reported the attempt as failed.  A real
target's own post-login navigation links a page called "Insecure CAPTCHA", so a
*successful* login was read as a lockout.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.web_login import (  # noqa: E402
    MAX_ATTEMPTS_PER_ORIGIN,
    attempt_budget,
    classify_login_answer,
    parse_login_form,
    session_cookie_pairs,
)

LOGIN_PAGE = """
<html><body>
  <form action="login.php" method="post" id="login">
    <input type="hidden" name="user_token" value="abc123" />
    <input type="text" name="username" value="" />
    <input type="password" name="password" value="" />
    <input type="submit" value="Login" />
  </form>
</body></html>
"""


def test_the_login_form_and_its_hidden_token_are_parsed() -> None:
    form = parse_login_form(LOGIN_PAGE, base_url="http://host/")

    assert form is not None
    assert form.action == "http://host/login.php"
    assert form.method == "post"
    assert form.fields["user_token"] == "abc123"
    assert set(form.fields) == {"user_token", "username", "password"}


def test_a_page_without_a_password_field_is_not_a_login_form() -> None:
    assert parse_login_form("<form action='/search'><input name='q'></form>", base_url="http://host/") is None


def test_a_session_cookie_and_no_login_form_means_established() -> None:
    outcome, reason, _observations = classify_login_answer(
        status=302,
        body="",
        set_cookie="PHPSESSID=deadbeef; path=/",
        login_form_still_served=False,
    )

    assert (outcome, reason) == ("established", "")


def test_a_200_that_still_serves_the_form_is_a_failed_login() -> None:
    outcome, reason, _observations = classify_login_answer(
        status=200,
        body=LOGIN_PAGE,
        set_cookie="PHPSESSID=deadbeef; path=/",
        login_form_still_served=True,
    )

    assert (outcome, reason) == ("failed", "login_form_still_served")


def test_no_cookie_is_a_failed_login() -> None:
    outcome, reason, _observations = classify_login_answer(status=200, body="", set_cookie="")

    assert (outcome, reason) == ("failed", "no_session_cookie")


def test_a_page_that_merely_mentions_a_challenge_does_not_undo_a_session() -> None:
    """The word is not a verdict -- this is the shape that broke a real login."""

    home_page = (
        '<html><body><nav><a href="vulnerabilities/captcha/">Insecure CAPTCHA</a></nav>'
        "<h1>Welcome to the application</h1></body></html>"
    )
    outcome, reason, observations = classify_login_answer(
        status=200,
        body=home_page,
        set_cookie="PHPSESSID=deadbeef; path=/",
        login_form_still_served=False,
    )

    assert (outcome, reason) == ("established", "")
    assert observations["session_cookie_set"] is True
    # The mention is still reported, in its own words, so the caller can weigh it.
    assert [signal["marker"] for signal in observations["page_signals"]] == ["captcha"]
    assert "Insecure CAPTCHA" in observations["page_signals"][0]["context"]


def test_a_lockout_notice_is_reported_rather_than_concluded() -> None:
    outcome, reason, observations = classify_login_answer(
        status=200,
        body="Account has been locked due to too many failed logins.",
        set_cookie="",
    )

    # The platform states what it observed (no session) and quotes the notice; whether to
    # back off is the model's call, and the attempt cap is the bound.
    assert outcome == "failed"
    assert reason == "no_session_cookie"
    markers = [signal["marker"] for signal in observations["page_signals"]]
    assert "too many failed" in markers
    assert any("locked" in signal["context"] for signal in observations["page_signals"])


def test_an_http_refusal_is_a_fact_not_a_word_guess() -> None:
    outcome, reason, observations = classify_login_answer(status=429, body="", set_cookie="")

    assert (outcome, reason) == ("failed", "http_429")
    assert observations["http_status_is_throttle"] is True


def test_attempts_are_bounded_per_origin() -> None:
    allowed, used = attempt_budget({}, origin="http://host")
    assert (allowed, used) == (True, 0)

    allowed, used = attempt_budget(
        {"http://host": MAX_ATTEMPTS_PER_ORIGIN}, origin="http://host"
    )
    assert (allowed, used) == (False, MAX_ATTEMPTS_PER_ORIGIN)

    # a different origin has its own budget
    allowed, _ = attempt_budget({"http://host": MAX_ATTEMPTS_PER_ORIGIN}, origin="http://other")
    assert allowed is True


def test_only_the_cookie_pair_is_recorded() -> None:
    cookies = session_cookie_pairs(
        ["PHPSESSID=abc; path=/; HttpOnly", "security=low; path=/"]
    )

    assert cookies == {"PHPSESSID": "abc", "security": "low"}
