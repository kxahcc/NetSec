"""Form login as a first-class action (F80, r22 2026-09-17).

r22 mapped 58 input units and probed six.  The surface crawler only binds a
session that is *already recorded* for the origin, the run recorded
``web_surface.auth_session_unavailable``, and nothing in the loop turned that
wall into an action: the model's own next-action named the login step
(credentials plus a CSRF-token form post) while no tool could log in and hand
the cookies back.

This module is the pure half of that tool:

* parse the login form and carry its hidden fields (CSRF tokens are the norm);
* decide whether the exchange *established a session* -- structurally, from the
  response (session cookie + the login form no longer being served), never from
  the target's name;
* recognise a lockout/challenge answer and stop;
* keep attempts per origin bounded.

Credentials themselves are never invented here: the caller supplies them, and
they come from the operator's registered identities, the platform's generic
candidate set, or the model's own proposal (review 10 §10 decisions 1/2/4).
"""

from __future__ import annotations

import http.cookiejar
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

#: Answers that mean "stop trying": asking again is how accounts get locked.
_LOCKOUT_MARKERS: tuple[str, ...] = (
    "too many failed",
    "too many attempts",
    "account has been locked",
    "account is locked",
    "temporarily locked",
    "try again later",
    "rate limit",
    "captcha",
)
_LOCKOUT_STATUS = frozenset({423, 429})

#: Bounded attempts per origin (review 10 §10 decision 2).
MAX_ATTEMPTS_PER_ORIGIN = 5

_FORM_RE = re.compile(r"<form\b(?P<attrs>[^>]*)>(?P<body>.*?)</form>", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_INPUT_RE = re.compile(r"<input\b(?P<attrs>[^>]*)>", re.IGNORECASE)
_PASSWORD_RE = re.compile(r'type\s*=\s*["\']?password', re.IGNORECASE)


def _attrs(fragment: str) -> dict[str, str]:
    return {
        match.group(1).lower(): (match.group(2) if match.group(2) is not None else match.group(3) or "")
        for match in _ATTR_RE.finditer(fragment)
    }


@dataclass(frozen=True)
class LoginForm:
    """The first password form the page serves."""

    action: str
    method: str
    fields: dict[str, str] = field(default_factory=dict)


def parse_login_form(html: str, *, base_url: str) -> LoginForm | None:
    """Return the first form that has a password input (hidden fields included).

    Structure only: no target, module or framework is named anywhere.
    """

    for form in _FORM_RE.finditer(html or ""):
        body = form.group("body") or ""
        if not _PASSWORD_RE.search(body):
            continue
        attributes = _attrs(form.group("attrs") or "")
        fields: dict[str, str] = {}
        for raw_input in _INPUT_RE.finditer(body):
            input_attributes = _attrs(raw_input.group("attrs") or "")
            name = str(input_attributes.get("name") or "").strip()
            if not name:
                continue
            fields[name] = str(input_attributes.get("value") or "")
        action = str(attributes.get("action") or "").strip() or base_url
        return LoginForm(
            action=urllib.parse.urljoin(base_url, action),
            method=str(attributes.get("method") or "post").strip().lower() or "post",
            fields=fields,
        )
    return None


def classify_login_answer(
    *,
    status: int,
    body: str,
    set_cookie: str = "",
    login_form_still_served: bool = False,
) -> tuple[str, str]:
    """``(outcome, reason)`` for one exchange, from the response alone.

    ``established`` requires a session cookie *and* the login form no longer
    being served: a 200 that still shows the login form is a failed login, and a
    cookie alone can be a CSRF/session id handed out before authentication.
    """

    haystack = f"{body or ''}".lower()
    if status in _LOCKOUT_STATUS:
        return "locked", f"http_{status}"
    for marker in _LOCKOUT_MARKERS:
        if marker in haystack:
            return "locked", f"response_marker:{marker}"
    if not set_cookie.strip():
        return "failed", "no_session_cookie"
    if login_form_still_served:
        return "failed", "login_form_still_served"
    return "established", ""


def attempt_budget(
    attempts_by_origin: dict[str, int],
    *,
    origin: str,
    max_attempts: int = MAX_ATTEMPTS_PER_ORIGIN,
) -> tuple[bool, int]:
    """``(allowed, attempts_used)`` for the next attempt on this origin."""

    used = int(attempts_by_origin.get(origin, 0))
    return used < max_attempts, used


def session_cookie_pairs(set_cookie_headers: list[str]) -> dict[str, str]:
    """Cookie jar content from raw ``Set-Cookie`` header values."""

    cookies: dict[str, str] = {}
    for header in set_cookie_headers or ():
        first = str(header or "").split(";", 1)[0]
        if "=" not in first:
            continue
        name, _, value = first.partition("=")
        name = name.strip()
        if name:
            cookies[name] = value.strip()
    return cookies


@dataclass(frozen=True)
class LoginAttemptOutcome:
    outcome: str
    reason: str
    attempts_used: int
    session_cookies: dict[str, str] = field(default_factory=dict)
    post_login_url: str = ""

    def as_payload(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "attempts_used": self.attempts_used,
            "cookie_names": sorted(self.session_cookies),
            "post_login_url": self.post_login_url,
        }


class WebLoginAttemptRequest(BaseModel):
    """One bounded form-login attempt.  The caller supplies the credential."""

    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    target: str = Field(min_length=1, max_length=2048)
    username: str = Field(default="", max_length=512)
    password: str = Field(default="", max_length=4096)
    #: Field names are hints, not assumptions: the form's own hidden fields are
    #: always carried, and the two named fields are filled from the credential.
    username_field: str = Field(default="username", max_length=120)
    password_field: str = Field(default="password", max_length=120)
    extra_fields: dict[str, str] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=600)


class WebLoginAttemptResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    origin: str
    outcome: str
    reason: str
    attempts_used: int
    attempts_allowed: int
    session_id: str = ""
    cookie_names: tuple[str, ...] = ()
    post_login_url: str = ""
    detail: str = ""


def attempt_form_login(
    *,
    target: str,
    username: str,
    password: str,
    username_field: str = "username",
    password_field: str = "password",
    extra_fields: dict[str, str] | None = None,
    timeout_seconds: float = 20.0,
) -> LoginAttemptOutcome:
    """Log in through the page's own form and return what the response proved.

    Raises ``urllib`` errors upward: the caller turns them into a recorded
    outcome instead of a crash.
    """

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    with opener.open(urllib.request.Request(target, method="GET"), timeout=timeout_seconds) as response:
        landing_url = str(response.geturl() or target)
        landing_body = response.read().decode("utf-8", "replace")
    form = parse_login_form(landing_body, base_url=landing_url)
    if form is None:
        return LoginAttemptOutcome(
            outcome="no_login_form",
            reason="password_form_not_found",
            attempts_used=0,
            post_login_url=landing_url,
        )
    payload = dict(form.fields)
    payload[username_field] = username
    payload[password_field] = password
    for key, value in (extra_fields or {}).items():
        if str(key).strip():
            payload[str(key)] = str(value)
    request = urllib.request.Request(
        form.action,
        data=urllib.parse.urlencode(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with opener.open(request, timeout=timeout_seconds) as response:
        status = int(getattr(response, "status", 200) or 200)
        post_url = str(response.geturl() or form.action)
        body = response.read().decode("utf-8", "replace")
    cookies = {cookie.name: cookie.value for cookie in jar}
    still_served = parse_login_form(body, base_url=post_url) is not None
    outcome, reason = classify_login_answer(
        status=status,
        body=body,
        set_cookie="; ".join(f"{name}={value}" for name, value in cookies.items()),
        login_form_still_served=still_served,
    )
    if status >= 400 and outcome == "failed":
        reason = f"http_{status}"
    return LoginAttemptOutcome(
        outcome=outcome,
        reason=reason,
        attempts_used=1,
        session_cookies=cookies if outcome == "established" else {},
        post_login_url=post_url,
    )


def origin_of(url: str) -> str:
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
