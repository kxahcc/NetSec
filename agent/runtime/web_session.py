from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from typing import Any

from agent.runtime.session_scope import session_scope_id


_SESSION_IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")


def normalize_session_identity(value: Any) -> str:
    identity = str(value or "").strip()
    if not identity:
        return "default"
    if identity.casefold() == "default":
        return "default"
    if not _SESSION_IDENTITY_RE.fullmatch(identity):
        raise ValueError(
            "session_identity must be 1-64 portable identifier characters"
        )
    return identity


def session_namespace(task: Any, identity: Any = "") -> str:
    """Return an isolated subject namespace within one shared task scope."""

    normalized = normalize_session_identity(identity)
    base = session_scope_id(task)
    return base if normalized == "default" else f"{base}:{normalized}"


_LOGIN_FIELD_DISCOVERY_JS = r"""
(() => {
  const visible = (el) => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
  const passwords = Array.from(document.querySelectorAll('input[type="password"]')).filter(visible);
  const pass = passwords[0] || null;
  const form = (pass && pass.form) || Array.from(document.forms).find(visible) || document.forms[0] || null;
  if (!form) return JSON.stringify({form_found: false});
  const textInputs = Array.from(form.querySelectorAll('input')).filter((el) => {
    const type = String(el.type || 'text').toLowerCase();
    return visible(el) && ['text', 'email', 'tel', 'number', ''].includes(type);
  });
  const user = textInputs.find((el) => /user|login|email|account/i.test([
    el.name || '', el.id || '', el.placeholder || '', el.autocomplete || ''
  ].join(' '))) || textInputs[0] || null;
  const submit = Array.from(form.querySelectorAll('button, input[type="submit"], input[type="button"]')).find((el) => {
    if (!visible(el)) return false;
    const type = String(el.type || '').toLowerCase();
    const text = String(el.innerText || el.value || el.id || el.name || '');
    return type === 'submit' || /log\s*in|sign\s*in|submit|continue/i.test(text);
  }) || null;
  const descriptor = (el) => el ? ({name: el.getAttribute('name') || '', id: el.id || '', tag: el.tagName.toLowerCase()}) : null;
  return JSON.stringify({
    form_found: true,
    username: descriptor(user),
    password: descriptor(pass),
    submit: descriptor(submit),
  });
})()
"""

_LOGIN_PROBE_JS = r"""
(() => {
  const visible = (el) => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
  const passwordVisible = Array.from(document.querySelectorAll('input[type="password"]')).some(visible);
  return JSON.stringify({
    href: location.href,
    title: document.title || '',
    login_form_present: passwordVisible,
    body_text: String((document.body && document.body.innerText) || '').slice(0, 4000),
    html_excerpt: String((document.body && document.body.innerHTML) || '').slice(0, 2500),
  });
})()
"""


def _browser_selector(descriptor: Any) -> str:
    if not isinstance(descriptor, Mapping):
        return ""
    name = str(descriptor.get("name") or "")
    if name:
        return "[name=" + json.dumps(name, ensure_ascii=False) + "]"
    ident = str(descriptor.get("id") or "")
    if ident:
        return "[id=" + json.dumps(ident, ensure_ascii=False) + "]"
    return ""


def _browser_json_result(result: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    raw = result.get("artifact_bytes")
    if isinstance(raw, Mapping):
        return dict(raw), json.dumps(dict(raw), ensure_ascii=False)
    text = (
        raw.decode("utf-8", errors="replace")
        if isinstance(raw, (bytes, bytearray))
        else str(raw or "")
    )
    try:
        decoded = json.loads(text)
    except (TypeError, ValueError):
        return {}, text
    return (dict(decoded), text) if isinstance(decoded, Mapping) else ({}, text)


def build_browser_session_login_handler(
    browser_driver: Any,
    *,
    cookie_sync: Callable[[Any, str, Mapping[str, str], str], None] | None = None,
) -> Callable[[Mapping[str, Any], Any, Any], Mapping[str, Any]] | None:
    if browser_driver is None:
        return None

    def session_login(arguments, task, provider):
        del provider
        session_identity = normalize_session_identity(
            arguments.get("session_identity")
        )
        session_key = session_namespace(task, session_identity)
        login_url = str(arguments["url"])
        username = str(arguments["username"])
        password = str(arguments["password"])

        def call(
            operation: str,
            extra: Mapping[str, Any] | None = None,
        ) -> Mapping[str, Any]:
            return browser_driver.execute(
                operation,
                {"_task_id": session_key, **dict(extra or {})},
            )

        def call_ok(
            operation: str,
            extra: Mapping[str, Any] | None = None,
        ) -> Mapping[str, Any]:
            result = call(operation, extra)
            if str(result.get("status") or "") == "error":
                raise RuntimeError(
                    str(result.get("summary") or f"browser {operation} failed")
                )
            return result

        call_ok("navigate", {"url": login_url})
        discovery_result = call_ok(
            "evaluate",
            {"expression": _LOGIN_FIELD_DISCOVERY_JS},
        )
        discovered, _discovery_raw = _browser_json_result(discovery_result)
        if not discovered.get("form_found"):
            return {
                "kind": "web_session",
                "status": "error",
                "target": login_url,
                "summary": "no visible web login form was found on the target page",
                "payload": {"form_found": False, "url": login_url},
            }
        username_selector = str(
            arguments.get("username_selector") or ""
        ) or _browser_selector(discovered.get("username"))
        password_selector = str(
            arguments.get("password_selector") or ""
        ) or _browser_selector(discovered.get("password"))
        if not username_selector or not password_selector:
            return {
                "kind": "web_session",
                "status": "error",
                "target": login_url,
                "summary": (
                    "login form did not expose identifiable username and "
                    "password fields"
                ),
                "payload": {
                    "form_found": True,
                    "username_found": bool(username_selector),
                    "password_found": bool(password_selector),
                    "url": login_url,
                },
            }
        call_ok("fill", {"selector": username_selector, "value": username})
        call_ok("fill", {"selector": password_selector, "value": password})
        submit_selector = str(
            arguments.get("submit_selector") or ""
        ) or _browser_selector(discovered.get("submit"))
        if submit_selector:
            call_ok("click", {"selector": submit_selector})
        else:
            call_ok("press", {"selector": password_selector, "key": "Enter"})
        try:
            call("wait", {})
        except Exception:  # noqa: BLE001 - page may settle without networkidle
            pass
        probe_result = call_ok("evaluate", {"expression": _LOGIN_PROBE_JS})
        probe, _probe_raw = _browser_json_result(probe_result)
        href = str(probe.get("href") or login_url)
        title = str(probe.get("title") or "")[:500]
        login_still_present = bool(probe.get("login_form_present"))
        body_text = str(probe.get("body_text") or "").replace(
            password,
            "[REDACTED]",
        )
        html_excerpt = str(probe.get("html_excerpt") or "").replace(
            password,
            "[REDACTED]",
        )
        cookie_names = sorted(
            {
                str(item)
                for item in ((probe_result.get("payload") or {}).get("cookie_names") or ())
                if str(item)
            }
        )
        status = "error" if login_still_present else "ok"
        if not login_still_present:
            exported_cookies: dict[str, str] = {}
            export_cookies = getattr(browser_driver, "cookies_for_url", None)
            if callable(export_cookies):
                try:
                    raw_cookies = export_cookies(session_key, href)
                except Exception:  # noqa: BLE001 - optional internal session bridge
                    raw_cookies = {}
                if isinstance(raw_cookies, Mapping):
                    exported_cookies = {
                        str(name): str(value)
                        for name, value in raw_cookies.items()
                        if str(name)
                    }
            if exported_cookies:
                cookie_names = sorted(exported_cookies)
                if cookie_sync is not None:
                    try:
                        cookie_sync(task, href, exported_cookies, session_identity)
                    except Exception:  # noqa: BLE001 - browser evidence remains valid
                        pass
        summary = (
            f"form login submitted but a login form remains at {href}"
            if login_still_present
            else f"form login completed at {href}" + (f" ({title})" if title else "")
        )
        return {
            "kind": "web_session",
            "status": status,
            "target": href,
            "summary": summary[:500],
            "payload": {
                "url": href,
                "title": title,
                "login_form_present": login_still_present,
                "cookie_names": cookie_names,
                "session_identity": session_identity,
                "body_text": body_text[:4000],
                "html_excerpt": html_excerpt[:2500],
            },
        }

    return session_login
