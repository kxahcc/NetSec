"""Form login is structural, bounded and honest about the outcome (F80).

r22's blocker was not a missing credential: it was that nothing in the loop
could log in and hand the cookies back.  These tests pin the pure half of that
action -- parse the form (CSRF hidden fields included), decide the outcome from
the response, recognise a lockout, and keep attempts bounded per origin.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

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
    outcome, reason = classify_login_answer(
        status=302,
        body="",
        set_cookie="PHPSESSID=deadbeef; path=/",
        login_form_still_served=False,
    )

    assert (outcome, reason) == ("established", "")


def test_a_200_that_still_serves_the_form_is_a_failed_login() -> None:
    outcome, reason = classify_login_answer(
        status=200,
        body=LOGIN_PAGE,
        set_cookie="PHPSESSID=deadbeef; path=/",
        login_form_still_served=True,
    )

    assert (outcome, reason) == ("failed", "login_form_still_served")


def test_no_cookie_is_a_failed_login() -> None:
    outcome, reason = classify_login_answer(status=200, body="", set_cookie="")

    assert (outcome, reason) == ("failed", "no_session_cookie")


def test_a_lockout_answer_stops_the_attempts() -> None:
    outcome, reason = classify_login_answer(
        status=200,
        body="Account has been locked due to too many failed logins.",
        set_cookie="",
    )

    assert outcome == "locked"
    assert reason.startswith("response_marker:")

    status_outcome, status_reason = classify_login_answer(status=429, body="", set_cookie="")
    assert (status_outcome, status_reason) == ("locked", "http_429")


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
