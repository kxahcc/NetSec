"""Form login as a first-class action.

The surface crawler only binds a session that is *already recorded* for the
origin, so a target behind a login wall stays unmapped: the run records
``web_surface.auth_session_unavailable`` and nothing turns that wall into an
action.  A real run showed the model naming the login step itself (credentials
plus a CSRF-token form post) while no tool could log in and hand the cookies back.

This module is the pure half of that tool:

* parse the login form and carry its hidden fields (CSRF tokens are the norm);
* decide whether the exchange *established a session* -- structurally, from the
  response (session cookie + the login form no longer being served), never from
  the target's name;
* report anything the answer *said* about throttling as an observation, for the
  model to weigh -- never as the platform's own "this account is locked" verdict;
* keep attempts per origin bounded.

Credentials themselves are never invented here: the caller supplies them, and
they come from the operator's registered identities, the platform's generic
candidate set, or the model's own proposal.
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

#: Words a target uses when it is pushing back.  They are *observations*, never a
#: verdict: the platform says what the page said and hands the reading on.
#:
#: This used to be a decision -- any of these words anywhere in the body meant "the
#: account is locked", and the caller then threw away the session cookie, broke the
#: credential loop and reported the attempt as failed.  A real target broke it: its
#: post-login navigation links a page called "Insecure CAPTCHA", so a *successful*
#: login was read as a lockout and the session it had just obtained was discarded.
#: Deciding from a word in a page is the platform substituting its own judgement for
#: the model's, and here it also destroyed a fact the run had already established.
_THROTTLE_HINTS: tuple[str, ...] = (
    "too many failed",
    "too many attempts",
    "account has been locked",
    "account is locked",
    "temporarily locked",
    "try again later",
    "rate limit",
    "captcha",
)
#: HTTP statuses that *are* the server refusing, independent of any page text.
_THROTTLE_STATUS = frozenset({423, 429})
#: How much of the page to quote around a hint, so the reader can see it in context.
_HINT_WINDOW = 60

# Bounded attempts per origin.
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
) -> tuple[str, str, dict[str, Any]]:
    """``(outcome, reason, observations)`` for one exchange, from the response alone.

    ``established`` requires a session cookie *and* the login form no longer
    being served: a 200 that still shows the login form is a failed login, and a
    cookie alone can be a CSRF/session id handed out before authentication.

    The outcome is a fact about the exchange.  Anything the page *said* about
    throttling -- and whether the status itself refused the request -- travels in
    ``observations`` instead of becoming a verdict here.  Whether to back off is the
    model's call; the attempt cap is what bounds it.
    """

    cookie_set = bool(str(set_cookie or "").strip())
    observations = login_answer_observations(
        status=status,
        body=body,
        session_cookie_set=cookie_set,
        login_form_still_served=bool(login_form_still_served),
    )
    if status in _THROTTLE_STATUS:
        return "failed", f"http_{status}", observations
    if not cookie_set:
        return "failed", "no_session_cookie", observations
    if login_form_still_served:
        return "failed", "login_form_still_served", observations
    return "established", "", observations


def login_answer_observations(
    *,
    status: int,
    body: str,
    session_cookie_set: bool,
    login_form_still_served: bool,
) -> dict[str, Any]:
    """What the answer *showed*: the facts a reader needs to judge it themselves.

    Each hint carries a window of its own text so the model can tell a lockout notice
    from, say, a navigation link to a page about CAPTCHAs.  Nothing here concludes.
    """

    text = str(body or "")
    lowered = text.lower()
    signals: list[dict[str, str]] = []
    for hint in _THROTTLE_HINTS:
        index = lowered.find(hint)
        if index < 0:
            continue
        start = max(0, index - _HINT_WINDOW)
        snippet = " ".join(text[start : index + len(hint) + _HINT_WINDOW].split())
        signals.append({"marker": hint, "context": snippet[:240]})
    return {
        "http_status": int(status),
        "session_cookie_set": bool(session_cookie_set),
        "login_form_still_served": bool(login_form_still_served),
        "http_status_is_throttle": int(status) in _THROTTLE_STATUS,
        "page_signals": signals,
    }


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
    #: What the response showed, for the model to weigh (see ``login_answer_observations``).
    observations: dict[str, Any] = field(default_factory=dict)

    def as_payload(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "attempts_used": self.attempts_used,
            "cookie_names": sorted(self.session_cookies),
            "post_login_url": self.post_login_url,
            "observations": dict(self.observations),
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
    observations: dict[str, Any] = Field(default_factory=dict)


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
        landing_status = int(getattr(response, "status", 200) or 200)
        landing_body = response.read().decode("utf-8", "replace")
    form = parse_login_form(landing_body, base_url=landing_url)
    if form is None:
        return LoginAttemptOutcome(
            outcome="no_login_form",
            reason="password_form_not_found",
            attempts_used=0,
            post_login_url=landing_url,
            observations=login_answer_observations(
                status=landing_status,
                body=landing_body,
                session_cookie_set=bool(jar),
                login_form_still_served=False,
            ),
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
    outcome, reason, observations = classify_login_answer(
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
        observations=observations,
    )


def origin_of(url: str) -> str:
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
