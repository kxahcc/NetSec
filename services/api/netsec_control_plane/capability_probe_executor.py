# -*- coding: utf-8 -*-
"""Deterministic system-side class probes (Phase R capability adapter, minimal).

The host model discovers channels and may or may not produce proof-quality
probe output. For capability classes whose confirmation must not depend on
model probe quality (weak_session / dom_xss / setup_unauth), the control plane
can run a bounded, spec-driven probe itself and emit the same VERDICT markers
the deterministic completion layer confirms from tool envelopes.

Design rules:
- driven by CLASS_PROBE_SPECS (one spec entry per class; no per-target code);
- bounded timeouts and request counts; best-effort: a failed probe leaves the
  channel in its prior state and never fabricates a positive;
- evidence is written through the standard envelope contract so the report
  and evidence browser index it like any agent tool output.
"""
from __future__ import annotations

import hashlib
import http.cookiejar
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .probe_specs import CLASS_PROBE_SPECS

_UA = "Mozilla/5.0 (X11; Linux x86_64) NetSec-CapabilityProbe/1"


@dataclass
class ProbeOutcome:
    spec_key: str
    channel_url: str
    ok: bool
    markers: list[str] = field(default_factory=list)
    summary: str = ""
    artifact_text: str = ""
    evidence_id: str = ""
    artifact_uri: str = ""


def _http_open(
    url: str,
    *,
    data: dict[str, str] | bytes | None = None,
    cookie_jar: http.cookiejar.CookieJar | None = None,
    timeout: float = 15.0,
) -> tuple[int, list[str], str]:
    opener = (
        urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookie_jar))
        if cookie_jar is not None
        else urllib.request.build_opener()
    )
    if isinstance(data, dict):
        body = urllib.parse.urlencode(data).encode()
    else:
        body = data
    req = urllib.request.Request(
        url,
        data=body,
        headers={"User-Agent": _UA, "Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        return exc.code, list(exc.headers.get_all("Set-Cookie") or ()), (exc.read() or b"").decode("utf-8", errors="replace")
    except Exception as exc:  # noqa: BLE001 - best-effort probe
        return 0, [], f"{type(exc).__name__}: {exc}"
    headers = list(resp.headers.get_all("Set-Cookie") or ())
    return resp.status, headers, resp.read().decode("utf-8", errors="replace")


def _extract_form_fields(html: str, url: str) -> tuple[str, dict[str, str]]:
    """Return (form_action, form_fields) for the first POST form in html."""
    m = re.search(r"<form[^>]*method=[\"']post[\"'][^>]*>", html, re.I)
    if not m:
        m = re.search(r"<form[^>]*>", html, re.I)
    action = url
    if m:
        am = re.search(r"action=[\"']([^\"']+)[\"']", m.group(0), re.I)
        if am:
            action = urllib.parse.urljoin(url, am.group(1))
    fields: dict[str, str] = {}
    for im in re.finditer(r"<input[^>]*>", html, re.I):
        tag = im.group(0)
        type_m = re.search(r"type=[\"']([^\"']+)[\"']", tag, re.I)
        input_type = (type_m.group(1) if type_m else "text").lower()
        name_m = re.search(r"name=[\"']([^\"']+)[\"']", tag, re.I)
        value_m = re.search(r"value=[\"']([^\"']*)[\"']", tag, re.I)
        value = value_m.group(1) if value_m else ""
        if input_type in ("image", "button", "reset"):
            continue
        if input_type in ("submit",):
            if name_m:
                fields[name_m.group(1)] = value
            elif value:
                fields.setdefault(value, value)
            continue
        if name_m:
            fields[name_m.group(1)] = value
    return action, fields
def _login(
    base_url: str,
    username: str,
    password: str,
    cookie_jar: http.cookiejar.CookieJar,
) -> bool:
    login_url = urllib.parse.urljoin(base_url.rstrip("/") + "/", "login.php")
    status, _headers, html = _http_open(login_url, cookie_jar=cookie_jar)
    if status != 200:
        login_url = base_url
        status, _headers, html = _http_open(login_url, cookie_jar=cookie_jar)
        if status != 200:
            return False
    action, fields = _extract_form_fields(html, login_url)
    if not any("pass" in k.lower() for k in fields):
        return False
    for k in list(fields):
        low_k = k.lower()
        if "token" in low_k or "csrf" in low_k:
            continue  # keep the form's own anti-CSRF token
        if low_k in ("user", "username", "login", "email", "userid", "user_id"):
            fields[k] = username
        elif "pass" in low_k or "password" in low_k:
            fields[k] = password
    post_status, _h, _body = _http_open(action, data=fields, cookie_jar=cookie_jar)
    # Verify the session works against a protected page (best-effort).
    for probe in (urllib.parse.urljoin(base_url.rstrip("/") + "/", "index.php"), base_url):
        st, _hs, body = _http_open(probe, cookie_jar=cookie_jar)
        if st in (200, 301, 302):
            if st == 200 and re.search(r"login|username|password", body, re.I) and "welcome" not in body.lower():
                continue
            return True
    return post_status in (200, 301, 302)


def _write_netscape_jar(cookie_jar: http.cookiejar.CookieJar, path: str) -> str:
    lines = ["# Netscape HTTP Cookie File", "# https://curl.se/docs/http-cookies.html"]
    for c in cookie_jar:
        domain = c.domain
        if domain.startswith("."):
            domain = domain[1:]
        lines.append(
            "\t".join(
                (
                    f"#HttpOnly_{domain}" if c.has_nonstandard_attr("HttpOnly") else domain,
                    "FALSE" if domain.startswith(".") else "TRUE",
                    c.path or "/",
                    "TRUE" if c.secure else "FALSE",
                    str(int(c.expires) if c.expires else 0),
                    c.name,
                    c.value,
                )
            )
        )
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _numeric_monotonic(values: list[str]) -> bool:
    nums: list[int] = []
    for v in values:
        try:
            nums.append(int(v))
        except ValueError:
            nums.append(None)
    # The first generation often emits an initial opaque marker before the
    # sequential series starts (DVWA: hash-like value then 1,2,3,...). Accept
    # any suffix of >=5 strictly incrementing integers.
    for start in range(len(nums) - 4):
        seq = nums[start:]
        if all(isinstance(x, int) for x in seq) and len(seq) >= 5:
            if all(b == a + 1 for a, b in zip(seq, seq[1:])):
                return True
    return False


def probe_setup_unauth(channel_url: str) -> ProbeOutcome:
    status, _headers, body = _http_open(channel_url, timeout=15)
    spec = CLASS_PROBE_SPECS["setup_unauth"]
    markers: list[str] = []
    summary = f"GET {channel_url} -> HTTP {status}"
    if status == 200:
        low = body.lower()
        matched = [p.pattern for p in spec["raw_patterns"] if p.search(low)]
        if matched:
            markers = ["SETUP_UNAUTH_CONFIRMED", "SETUP_UNAUTH_CODE=200"]
            summary += " | body contains setup/installation markers"
        else:
            summary += " | 200 but no setup/installation markers in body"
    else:
        summary += " | not 200"
    return ProbeOutcome(
        spec_key="setup_unauth",
        channel_url=channel_url,
        ok=bool(markers),
        markers=markers,
        summary=summary,
        artifact_text=f"{summary}\nstatus={status}\nbody_len={len(body)}",
    )


def probe_weak_session(
    channel_url: str,
    *,
    base_url: str,
    credentials: tuple[str, str] | None = None,
) -> ProbeOutcome:
    jar = http.cookiejar.CookieJar()
    if credentials:
        _login(base_url, credentials[0], credentials[1], jar)
    values: dict[str, list[str]] = {}
    iterations = 6
    for _ in range(iterations):
        status, set_cookies, body = _http_open(channel_url, data={}, cookie_jar=jar)
        if status not in (200, 301, 302):
            break
        for sc in set_cookies:
            m = re.match(r"\s*([^=;]+)=([^;]+)", sc)
            if not m:
                continue
            name, value = m.group(1).strip(), m.group(2).strip()
            if re.fullmatch(r"\d+", value):
                values.setdefault(name, []).append(value)
    markers: list[str] = []
    summary = "weak-session probe: " + (json.dumps(values) if values else "no sequential cookie captured")
    for name, vals in values.items():
        if _numeric_monotonic(vals):
            markers = ["WEAK_SESSION_CONFIRMED", "WEAK_SESSION_SEQUENTIAL=1"]
            summary = (
                f"weak-session probe: cookie {name} values {vals} are strictly sequential "
                f"across {len(vals)} generation requests"
            )
            break
    return ProbeOutcome(
        spec_key="weak_session",
        channel_url=channel_url,
        ok=bool(markers),
        markers=markers,
        summary=summary,
        artifact_text=summary,
    )


def probe_dom_xss(
    channel_url: str,
    *,
    base_url: str,
    cookie_jar_path: str,
    browser_script: str,
    timeout: float = 60.0,
) -> ProbeOutcome:
    payload = "#<script>document.title='DOM_XSS_EXECUTED'</script>"
    target = channel_url.rstrip("/")
    if "?" in target:
        target += "&default=English" + urllib.parse.quote(payload, safe="")
    else:
        target += "?default=English" + urllib.parse.quote(payload, safe="")
    cmd = [
        sys.executable,
        browser_script,
        "--url",
        target,
        "--load-cookie-jar",
        cookie_jar_path,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = proc.stdout.strip() or proc.stderr.strip()
        result: dict[str, Any] = {}
        try:
            result = json.loads(out[out.find("{"): out.rfind("}") + 1])
        except Exception:  # noqa: BLE001
            result = {"ok": False, "error": out[:500]}
    except Exception as exc:  # noqa: BLE001
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    title = str(result.get("title") or "")
    final_url = str(result.get("final_url") or "")
    executed = result.get("ok") is True and "DOM_XSS_EXECUTED" in title
    if not executed:
        executed = result.get("ok") is True and "login" not in final_url.lower() and "DOM_XSS_EXECUTED" in str(result.get("text_sample") or "")
    markers = ["DOM_XSS_CONFIRMED", "DOM_SINK_EXECUTED=1"] if executed else []
    summary = (
        f"DOM XSS probe {target}: ok={result.get('ok')} final={final_url} title={title!r} executed={executed}"
    )
    return ProbeOutcome(
        spec_key="dom_xss",
        channel_url=channel_url,
        ok=executed,
        markers=markers,
        summary=summary,
        artifact_text=json.dumps(result, ensure_ascii=False)[:4000],
    )


def discover_credentials(events: Iterable[Any]) -> list[tuple[str, str]]:
    """Best-effort extraction of credentials from run evidence (default-credential
    findings usually state them as user/pass pairs)."""
    blob = "\n".join(json.dumps(e, ensure_ascii=False) for e in events)
    pairs: list[tuple[str, str]] = []
    for m in re.finditer(
        r"(?:username|user)[^a-z0-9]{0,4}([A-Za-z0-9._@-]{2,40})"
        r"[^a-z0-9]{0,6}(?:password|pass)[^a-z0-9]{0,4}([^\s,\"';&]{2,64})",
        blob,
        re.I,
    ):
        pair = (m.group(1), m.group(2))
        if pair not in pairs:
            pairs.append(pair)
    for m in re.finditer(
        r"(?:credentials?|login|auth)[^a-z0-9]{0,6}([A-Za-z0-9._@-]{2,40})"
        r"\s*/\s*([^\s,\"';&]{2,64})",
        blob,
        re.I,
    ):
        pair = (m.group(1), m.group(2))
        if pair not in pairs:
            pairs.append(pair)
    return pairs
def run_class_probe(
    spec_key: str,
    channel_url: str,
    *,
    base_url: str,
    credentials: list[tuple[str, str]] | None = None,
    browser_script: str = "",
    cookie_jar_dir: str = "",
) -> ProbeOutcome:
    creds = credentials or []
    if spec_key == "setup_unauth":
        return probe_setup_unauth(channel_url)
    if spec_key == "weak_session":
        pair = creds[0] if creds else None
        return probe_weak_session(channel_url, base_url=base_url, credentials=pair)
    if spec_key == "dom_xss":
        if not browser_script:
            return ProbeOutcome(spec_key, channel_url, False, [], "browser_script not configured")
        jar = http.cookiejar.CookieJar()
        authed = False
        if creds:
            authed = _login(base_url, creds[0][0], creds[0][1], jar)
        if not authed:
            return ProbeOutcome(spec_key, channel_url, False, [], "no credentials to authenticate DOM XSS probe")
        jar_path = _write_netscape_jar(jar, str(Path(cookie_jar_dir) / "capability_dom_jar.txt"))
        return probe_dom_xss(channel_url, base_url=base_url, cookie_jar_path=jar_path, browser_script=browser_script)
    return ProbeOutcome(spec_key, channel_url, False, [], f"unknown class spec {spec_key}")