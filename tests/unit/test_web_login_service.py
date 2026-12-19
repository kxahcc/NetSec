"""One bounded login capability, served to the operator route and the prove loop alike.

The count of attempts an origin has already had must have one answer, so both callers go
through this service: it reads the count from the events, spends it against the bound,
reports what each answer showed, and records the session when the response proves one.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

import netsec_control_plane.web_login_service as service  # noqa: E402
from netsec_control_plane.web_login import MAX_ATTEMPTS_PER_ORIGIN  # noqa: E402
from netsec_control_plane.web_login import LoginAttemptOutcome  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


class _Store:
    def __init__(self) -> None:
        self.events: list[_Event] = []

    def list_events(self, engagement_id: str) -> list[_Event]:  # noqa: ARG002
        return list(self.events)

    def append_event(self, engagement_id, *, event_type, actor, payload, **kwargs):  # noqa: ANN001, ANN202, ARG002
        self.events.append(_Event(event_type, payload))


class _Sessions:
    def __init__(self) -> None:
        self.created: list[dict] = []

    def create(self, engagement_id, request):  # noqa: ANN001, ANN202, ARG002
        self.created.append(
            {
                "target": request.target,
                "cookies": dict(request.cookies),
                "authenticated": request.authenticated,
            }
        )
        return type("S", (), {"session_id": f"bs-{len(self.created)}"})()


def _outcome(
    outcome: str,
    *,
    cookies: dict | None = None,
    reason: str = "",
    observations: dict | None = None,
) -> LoginAttemptOutcome:
    return LoginAttemptOutcome(
        outcome=outcome,
        reason=reason,
        attempts_used=1,
        session_cookies=dict(cookies or {}),
        post_login_url="http://h/index.php",
        observations=dict(observations or {}),
    )


def test_the_sweep_stops_at_the_first_established_pair(monkeypatch) -> None:  # noqa: ANN001
    tried: list[str] = []

    def fake_login(*, target, username, password, **kwargs):  # noqa: ANN001, ANN003, ANN202, ARG001
        tried.append(username)
        if username == "gordonb":
            return _outcome("established", cookies={"PHPSESSID": "s"})
        return _outcome("failed", reason="login_form_still_served")

    monkeypatch.setattr(service, "attempt_form_login", fake_login)
    store, sessions = _Store(), _Sessions()

    reading = service.run_form_login(
        store=store,
        engagement_id="eng-1",
        target="http://h/login.php",
        credentials=[
            {"username": "admin", "password": "wrong", "why": "first guess"},
            {"username": "gordonb", "password": "abc123", "why": "second guess"},
            {"username": "never", "password": "tried", "why": "should not be reached"},
        ],
        session_store=sessions,
    )

    assert tried == ["admin", "gordonb"], "an established pair ends the sweep"
    assert reading["outcome"] == "established"
    assert reading["attempts_used"] == 2
    assert reading["attempts_allowed"] == MAX_ATTEMPTS_PER_ORIGIN
    assert reading["session_id"] == "bs-1"
    assert sessions.created == [
        {
            "target": "http://h",
            "cookies": {"PHPSESSID": "s"},
            "authenticated": True,
        }
    ]
    assert [event.event_type for event in store.events] == [
        service.WEB_LOGIN_ATTEMPT_EVENT,
        service.WEB_LOGIN_ATTEMPT_EVENT,
        service.WEB_LOGIN_SESSION_EVENT,
    ]


def test_throttling_is_reported_and_the_bound_is_what_stops_the_sweep(monkeypatch) -> None:  # noqa: ANN001
    """The platform's bound is the attempt budget, not a word in the answer.

    Stopping because a page said "captcha" is the platform deciding for the model -- and
    the word also appears in the navigation of a page a *successful* login lands on, so
    the decision could destroy a session the run had already established.  Each attempt
    now carries what the answer showed; the budget is the only hard stop.
    """

    tried: list[str] = []
    signals = {"page_signals": [{"marker": "too many attempts", "context": "try again later"}]}

    def fake_login(*, target, username, password, **kwargs):  # noqa: ANN001, ANN003, ANN202, ARG001
        tried.append(username)
        return _outcome("failed", reason="no_session_cookie", observations=signals)

    monkeypatch.setattr(service, "attempt_form_login", fake_login)
    store = _Store()

    reading = service.run_form_login(
        store=store,
        engagement_id="eng-1",
        target="http://h/login.php",
        credentials=[
            {"username": "admin", "password": "a"},
            {"username": "admin", "password": "b"},
            {"username": "admin", "password": "c"},
        ],
    )

    assert tried == ["admin", "admin", "admin"]
    assert reading["outcome"] == "failed"
    assert reading["attempts_used"] == 3
    assert reading["observations"] == signals
    assert all(item["observations"] == signals for item in reading["attempted"])


def test_the_bound_is_read_from_the_events_so_callers_share_one_count(monkeypatch) -> None:  # noqa: ANN001
    store = _Store()
    for index in range(MAX_ATTEMPTS_PER_ORIGIN):
        store.events.append(
            _Event(service.WEB_LOGIN_ATTEMPT_EVENT, {"origin": "http://h", "outcome": "failed"})
        )

    def must_not_run(**kwargs):  # noqa: ANN003, ANN202
        raise AssertionError("the bound is spent; nothing should be tried")

    monkeypatch.setattr(service, "attempt_form_login", must_not_run)

    reading = service.run_form_login(
        store=store,
        engagement_id="eng-1",
        target="http://h/login.php",
        credentials=[{"username": "admin", "password": "password"}],
    )

    assert reading["outcome"] == "budget_exhausted"
    assert reading["reason"] == "attempt_budget_exhausted"
    assert reading["attempts_used"] == MAX_ATTEMPTS_PER_ORIGIN


def test_another_origins_attempts_do_not_spend_this_ones_budget(monkeypatch) -> None:  # noqa: ANN001
    store = _Store()
    for _ in range(MAX_ATTEMPTS_PER_ORIGIN):
        store.events.append(
            _Event(service.WEB_LOGIN_ATTEMPT_EVENT, {"origin": "http://other", "outcome": "failed"})
        )
    monkeypatch.setattr(
        service, "attempt_form_login", lambda **kwargs: _outcome("failed", reason="x")
    )

    reading = service.run_form_login(
        store=store,
        engagement_id="eng-1",
        target="http://h/login.php",
        credentials=[{"username": "admin", "password": "password"}],
    )

    assert reading["outcome"] == "failed"
    assert reading["attempts_used"] == 1


def test_the_password_never_reaches_an_event(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        service, "attempt_form_login", lambda **kwargs: _outcome("failed", reason="x")
    )
    store = _Store()

    service.run_form_login(
        store=store,
        engagement_id="eng-1",
        target="http://h/login.php",
        credentials=[{"username": "admin", "password": "hunter2", "why": "guess"}],
    )

    payload = store.events[0].payload
    assert payload["username_present"] is True
    assert payload["why"] == "guess"
    assert "hunter2" not in repr(payload)
