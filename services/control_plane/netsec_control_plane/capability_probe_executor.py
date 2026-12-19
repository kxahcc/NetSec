# -*- coding: utf-8 -*-
"""Deterministic system-side class probes (Phase R capability adapter).

The host model discovers channels and may or may not produce proof-quality
probe output. For a small set of classes whose verdict follows from *protocol
behaviour* rather than from a target's wording (weak_session / dom_xss /
setup_unauth), the control plane runs a bounded probe itself.  The probe's
outcome lands in the channel journal as a verdict and in the evidence stream as
a target-bound reference -- a verdict is never derived from a response pattern.

Design rules:
- built-in probes and approved bounded HTTP adapters are data-driven;
- bounded timeouts and request counts; best-effort: a failed probe leaves the
  channel in its prior state and never fabricates a positive;
- evidence is written through the standard envelope contract so the report
  and evidence browser index it like any agent tool output.
"""
from __future__ import annotations

import http.cookiejar
import json
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .probe_spec_registry import (
    SEQUENCE_MAX_STEPS,
    SEQUENCE_METHODS,
    merged_probe_specs,
    probe_spec_execution_mode,
)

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


def _http_request(
    url: str,
    *,
    data: dict[str, str] | bytes | None = None,
    method: str | None = None,
    cookie_jar: http.cookiejar.CookieJar | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], list[str], str]:
    """Perform one request and return ``(status, headers, set_cookies, body)``.

    ``headers`` keeps every response header (lower-cased) so declarative probes
    can assert on header *absence* -- a missing ``Content-Security-Policy`` is
    not observable in the body at all.
    """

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
        method=method,
        headers={"User-Agent": _UA, "Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        body = (exc.read() or b"").decode("utf-8", errors="replace")
        return (
            exc.code,
            {str(k).lower(): str(v) for k, v in (exc.headers.items() if exc.headers else ())},
            list(exc.headers.get_all("Set-Cookie") or ()) if exc.headers else [],
            body,
        )
    except Exception as exc:  # noqa: BLE001 - best-effort probe
        return 0, {}, [], f"{type(exc).__name__}: {exc}"
    return (
        resp.status,
        {str(k).lower(): str(v) for k, v in resp.headers.items()},
        list(resp.headers.get_all("Set-Cookie") or ()),
        resp.read().decode("utf-8", errors="replace"),
    )


def _http_open(
    url: str,
    *,
    data: dict[str, str] | bytes | None = None,
    method: str | None = None,
    cookie_jar: http.cookiejar.CookieJar | None = None,
    timeout: float = 15.0,
) -> tuple[int, list[str], str]:
    """Backwards-compatible wrapper: ``(status, set_cookies, body)``."""

    status, _headers, set_cookies, body = _http_request(
        url, data=data, method=method, cookie_jar=cookie_jar, timeout=timeout
    )
    return status, set_cookies, body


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


def _load_netscape_jar(path: str) -> http.cookiejar.CookieJar:
    """Load a curl -c Netscape jar into an in-process cookie jar."""
    jar = http.cookiejar.CookieJar()
    p = Path(path)
    if not p.is_file():
        return jar
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or (line.startswith("#") and not line.lower().startswith("#httponly_")):
            continue
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        domain, _flag, path_field, _secure, _expiry, name, value = parts[:7]
        domain = domain.lstrip("#").lstrip(".")
        if domain.lower().startswith("httponly_"):
            domain = domain[len("httponly_"):]
        try:
            jar.set_cookie(
                http.cookiejar.Cookie(
                    version=0,
                    name=name,
                    value=value,
                    port=None,
                    port_specified=False,
                    domain=domain,
                    domain_specified=bool(domain),
                    domain_initial_dot=False,
                    path=path_field or "/",
                    path_specified=True,
                    secure=_secure.lower() == "true",
                    expires=None,
                    discard=True,
                    comment=None,
                    comment_url=None,
                    rest={},
                    rfc2109=False,
                )
            )
        except Exception:  # noqa: BLE001 - skip malformed rows
            continue
    return jar


def discover_cookie_jars(events: Iterable[Any]) -> list[str]:
    """Collect cookie-jar paths the host model created during the run."""
    blob = "\n".join(json.dumps(e, ensure_ascii=False, default=str) for e in events)
    candidates: list[str] = []
    for m in re.finditer(r"([/\w.-]*(?:cookies?|cookie_jar|session|jar)[/\w.-]*\.(?:jar|txt)|/tmp/[/\w.-]+\.(?:jar|txt))", blob):
        cand = m.group(1)
        if cand not in candidates:
            candidates.append(cand)
    existing: list[str] = []
    for cand in candidates:
        p = Path(cand)
        if p.is_file() or (Path("/home/kali/netsec") / cand).is_file():
            existing.append(str(Path("/home/kali/netsec") / cand) if not p.is_file() else str(p))
    return existing


def _numeric_monotonic(values: list[str]) -> bool:
    nums: list[int] = []
    for v in values:
        try:
            nums.append(int(v))
        except ValueError:
            nums.append(None)
    # The first generation often emits an initial opaque marker before the
    # sequential series starts (some targets emit a hash-like value, then 1,2,3,...). Accept
    # any suffix of >=5 strictly incrementing integers.
    for start in range(len(nums) - 4):
        seq = nums[start:]
        if all(isinstance(x, int) for x in seq) and len(seq) >= 5:
            if all(b == a + 1 for a, b in zip(seq, seq[1:])):
                return True
    return False


def probe_setup_unauth(channel_url: str) -> ProbeOutcome:
    status, _headers, body = _http_open(channel_url, timeout=15)
    markers: list[str] = []
    summary = f"GET {channel_url} -> HTTP {status}"
    if status == 200:
        # Structural test, not a wording test: an installer / reset page is a
        # form reachable without a session that is *not* a login form.  Matching
        # one product's phrasing ("Create / Reset Database") only ever worked on
        # that product, which is why it was removed.
        low = body.casefold()
        has_form = "<form" in low
        has_submit = ("type=\"submit\"" in low) or ("type='submit'" in low) or ("<button" in low)
        is_login_form = 'type="password"' in low or "type='password'" in low
        if has_form and has_submit and not is_login_form:
            markers = ["SETUP_UNAUTH_CONFIRMED", "SETUP_UNAUTH_CODE=200"]
            summary += " | 200 with a non-login form reachable without a session"
        else:
            summary += " | 200 but no non-login form (or it is a login form)"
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
    cookie_jar_path: str = "",
) -> ProbeOutcome:
    jar = _load_netscape_jar(cookie_jar_path) if cookie_jar_path else http.cookiejar.CookieJar()
    if credentials and not cookie_jar_path:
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
    # A real fragment (not percent-encoded) is required: the sink reads
    # location.href after "default=" and document.write's the raw fragment.
    if "?" in target:
        target += "&default=English" + payload
    else:
        target += "?default=English" + payload
    cmd = [
        sys.executable,
        browser_script,
        "--url",
        target,
        "--load-cookie-jar",
        cookie_jar_path,
    ]
    try:
        # A child that reads stdin would block forever on whatever pipe this
        # process inherited (the same failure mode that made nuclei time out:
        # measured, `nuclei -u ... ` hung with 0% CPU until stdin was closed).
        # Every "run this and read its output" call site closes stdin explicitly.
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
        )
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


_SEQUENCE_READ_ONLY_METHODS = frozenset({"GET", "HEAD"})


def _expand_sequence_template(text: str, channel_url: str, captured: dict[str, str]) -> str:
    """Substitute ``{channel_url}`` and ``{captured:name}`` placeholders."""

    out = str(text or "").replace("{channel_url}", str(channel_url or "").rstrip("/"))
    for name, value in captured.items():
        out = out.replace(f"{{captured:{name}}}", str(value))
    return out


def _capture_from_response(rule: Any, text: str) -> str:
    """Extract one capture value from a response body using a declared rule."""

    pattern = ""
    if isinstance(rule, str):
        pattern = rule
    elif isinstance(rule, dict):
        pattern = str(rule.get("regex") or "")
    if not pattern:
        return ""
    match = re.search(pattern, text, re.I | re.S)
    if not match:
        return ""
    if match.groups():
        return str(match.group(1))
    return str(match.group(0))


def _sequence_assertion_holds(rule: Any, responses: list[dict[str, Any]], captured: dict[str, str]) -> tuple[bool, str]:
    """Evaluate one ``{step, op, value}`` assertion against the executed steps."""

    if not isinstance(rule, dict):
        return False, "assertion must be a mapping"
    try:
        index = int(rule.get("step") or 0)
    except (TypeError, ValueError):
        return False, "assertion has a non-numeric step"
    if index < 1 or index > len(responses):
        return False, f"assertion references step {index} which did not execute"
    response = responses[index - 1]
    op = str(rule.get("op") or "contains").strip().lower()
    expected = _expand_sequence_template(str(rule.get("value") or ""), response.get("url") or "", captured)
    haystack = str(response.get("body") or "")
    status = int(response.get("status") or 0)
    source = str(rule.get("source") or "body").strip().lower()
    if source == "header":
        # Header assertions exist because some classes are only observable in the
        # response headers: a missing Content-Security-Policy never appears in the
        # body, so a body-only check could not tell "absent" from "not checked".
        name = str(rule.get("name") or "").strip().lower()
        if not name:
            return False, "header assertion requires a header name"
        actual = str((response.get("headers") or {}).get(name) or "")
        if op in {"absent", "not_present"}:
            return actual == "", f"step{index} header {name} absent"
        if op in {"present", "exists"}:
            return actual != "", f"step{index} header {name} present"
        if op == "contains":
            return expected.lower() in actual.lower(), f"step{index} header {name} contains {expected!r}"
        if op == "not_contains":
            return expected.lower() not in actual.lower(), (
                f"step{index} header {name} excludes {expected!r}"
            )
        return False, f"unsupported header assertion op {op!r}"
    if op == "contains":
        return expected in haystack, f"step{index} body contains {expected!r}"
    if op == "not_contains":
        return expected not in haystack, f"step{index} body excludes {expected!r}"
    if op == "equals":
        return haystack.strip() == expected.strip(), f"step{index} body equals the expected text"
    if op in {"status", "status_in"}:
        try:
            wanted = {int(expected)}
        except (TypeError, ValueError):
            wanted = set()
        if not wanted:
            raw = rule.get("value")
            wanted = {int(item) for item in (raw if isinstance(raw, (list, tuple)) else ()) if str(item).isdigit()}
        return status in wanted, f"step{index} status {status} in {sorted(wanted)}"
    if op == "resource_absent":
        return haystack.strip() == "", f"step{index} returned no body"
    return False, f"unsupported assertion op {op!r}"


def probe_http_sequence(
    spec_key: str,
    channel_url: str,
    spec: dict[str, Any],
) -> ProbeOutcome:
    """Execute a declarative multi-step HTTP sequence.

    The generic primitive behind every class whose confirmation needs more than
    one read-only marker: write-then-read-back (stored XSS, file upload),
    no-token state change (CSRF), failure counting (brute force), header plus
    inline-execution differences (CSP).  A new class is a data entry declaring
    ``steps`` and ``assertions``; this implementation is never extended per class.

    Safety: every declared step must be an allowed method, and a sequence that
    performs any write must set ``allow_write: true``.  A sequence that declares
    ``requires: [readback]`` must actually finish with a read-only step.
    """

    executor = spec.get("executor") if isinstance(spec, dict) else None
    if not isinstance(executor, dict) or executor.get("kind") != "http_sequence":
        return ProbeOutcome(spec_key, channel_url, False, [], "probe spec is not an http_sequence")

    steps = [step for step in (executor.get("steps") or ()) if isinstance(step, dict)]
    if not steps:
        return ProbeOutcome(spec_key, channel_url, False, [], "http_sequence declares no steps")
    if len(steps) > SEQUENCE_MAX_STEPS:
        return ProbeOutcome(
            spec_key, channel_url, False, [], f"http_sequence exceeds {SEQUENCE_MAX_STEPS} steps"
        )

    methods = [str(step.get("method") or "GET").strip().upper() for step in steps]
    unsupported = sorted({method for method in methods if method not in SEQUENCE_METHODS})
    if unsupported:
        return ProbeOutcome(
            spec_key, channel_url, False, [], f"http_sequence uses unsupported method(s) {unsupported}"
        )
    writes = any(method not in _SEQUENCE_READ_ONLY_METHODS for method in methods)
    if writes and not bool(executor.get("allow_write")):
        return ProbeOutcome(
            spec_key,
            channel_url,
            False,
            [],
            "http_sequence performs a write without allow_write: true",
        )
    requires = {str(item).strip().lower() for item in (executor.get("requires") or ())}
    if "readback" in requires and methods[-1] not in _SEQUENCE_READ_ONLY_METHODS:
        return ProbeOutcome(
            spec_key,
            channel_url,
            False,
            [],
            "http_sequence requires a readback but does not finish with a read-only step",
        )

    captured: dict[str, str] = {}
    responses: list[dict[str, Any]] = []
    jar = http.cookiejar.CookieJar()
    for step in steps:
        method = str(step.get("method") or "GET").strip().upper()
        url = _expand_sequence_template(str(step.get("url") or channel_url), channel_url, captured)
        body = step.get("body")
        if isinstance(body, dict):
            body = {
                str(key): _expand_sequence_template(str(value), channel_url, captured)
                for key, value in body.items()
            }
        status, headers, _set_cookies, text = _http_request(
            url, method=method, data=body, cookie_jar=jar, timeout=15.0
        )
        for name, rule in (step.get("capture") or {}).items():
            value = _capture_from_response(rule, text)
            if value:
                captured[str(name)] = value
        responses.append(
            {"method": method, "url": url, "status": status, "headers": headers, "body": text}
        )

    assertions = [rule for rule in (executor.get("assertions") or ()) if isinstance(rule, dict)]
    if not assertions:
        return ProbeOutcome(spec_key, channel_url, False, [], "http_sequence declares no assertions")
    evaluations = [_sequence_assertion_holds(rule, responses, captured) for rule in assertions]
    confirmed = all(holds for holds, _ in evaluations)
    marker = f"{spec_key.upper()}_CONFIRMED"
    markers = [marker] if confirmed else []
    failures = [note for holds, note in evaluations if not holds]
    summary = (
        f"{spec_key} http_sequence: {len(steps)} step(s); "
        f"{sum(1 for holds, _ in evaluations if holds)}/{len(evaluations)} assertion(s) held"
    )
    return ProbeOutcome(
        spec_key=spec_key,
        channel_url=channel_url,
        ok=confirmed,
        markers=markers,
        summary=summary,
        artifact_text=(
            f"{summary}\n"
            f"steps={json.dumps([{k: r[k] for k in ('method', 'url', 'status')} for r in responses], ensure_ascii=False)}\n"
            f"failed={json.dumps(failures, ensure_ascii=False)[:1000]}\n"
            f"captured={json.dumps(sorted(captured), ensure_ascii=False)}"
        ),
    )


def probe_bounded_http_marker(
    spec_key: str,
    channel_url: str,
    spec: dict[str, Any],
) -> ProbeOutcome:
    """Run the only custom deterministic adapter: read-only HTTP markers."""
    executor = spec.get("executor") if isinstance(spec, dict) else None
    if not isinstance(executor, dict) or executor.get("kind") != "http_marker":
        return ProbeOutcome(spec_key, channel_url, False, [], "probe spec is guidance-only")
    method = str(executor.get("method") or "GET").strip().upper()
    status_codes = {
        int(code)
        for code in (executor.get("status_codes") or [200])
        if isinstance(code, int) and 100 <= code <= 599
    }
    response_markers = [
        str(marker).strip()
        for marker in (executor.get("response_markers") or ())
        if str(marker).strip()
    ]
    status, _headers, body = _http_open(
        channel_url,
        method=method,
        timeout=15.0,
    )
    matched = [
        marker
        for marker in response_markers
        if marker.casefold() in body.casefold()
    ]
    confirmed = status in status_codes and bool(response_markers) and len(matched) == len(response_markers)
    marker = f"{spec_key.upper()}_CONFIRMED"
    markers = [marker, *matched] if confirmed else []
    summary = (
        f"{spec_key} bounded HTTP probe: {method} {channel_url} -> HTTP {status}; "
        f"matched {len(matched)}/{len(response_markers)} response marker(s)"
    )
    return ProbeOutcome(
        spec_key=spec_key,
        channel_url=channel_url,
        ok=confirmed,
        markers=markers,
        summary=summary,
        artifact_text=(
            f"{summary}\nstatus={status}\n"
            f"response_length={len(body)}\nmatched={json.dumps(matched, ensure_ascii=False)}"
        ),
    )


def discover_credentials(events: Iterable[Any]) -> list[tuple[str, str]]:
    """Best-effort extraction of credentials from run evidence (default-credential
    findings usually state them as user/pass pairs)."""
    blob = "\n".join(json.dumps(e, ensure_ascii=False, default=str) for e in events)
    pairs: list[tuple[str, str]] = []
    patterns = (
        r"(?:username|user)[=: ]+([A-Za-z0-9._@-]{2,40})[^A-Za-z0-9]{1,6}(?:password|pass)[=: ]+([^ \t,;&\x22\x27()]{2,64})",
        r"(?:credentials?|login|auth)[^a-z0-9]{0,6}([A-Za-z0-9._@-]{2,40})\s*/\s*([^ \t,;&\x22\x27()]{2,64})",
    )
    for pat in patterns:
        for m in re.finditer(pat, blob, re.I):
            user, pwd = m.group(1), m.group(2)
            if not user or not pwd or user.lower() == pwd.lower():
                continue
            if user.lower() in {"name", "username", "user", "login", "auth", "password"}:
                continue
            if len(pwd) < 4 or len(pwd) > 64:
                continue
            pair = (user, pwd)
            if pair not in pairs:
                pairs.append(pair)
    return pairs
#: Structural candidate sources per built-in probe.  A probe runs against
#: something the run *observed*, chosen by shape rather than by path name:
#: session-issuing endpoints (a response set a cookie), ordinary observed pages
#: (the setup check decides from the response's form fields), and pages whose
#: fetched text contains a DOM sink pattern.
_PROBE_CANDIDATE_SOURCE = {
    "weak_session": "session_endpoints",
    "setup_unauth": "observed_pages",
    "dom_xss": "dom_sink_pages",
}
_DOM_SINK_MARKERS = ("location.hash", "location.search", "document.write", "innerhtml", "insertadjacenthtml", "eval(")

#: Fuzzing/templating placeholders.  These are *tool* conventions (ffuf's
#: ``FUZZ``, wfuzz's ``WFUZZ``, shell/Go template markers), not target
# knowledge, and a placeholder is not a target: r17s registered
#: ``http://host/FUZZ`` as an attack channel and probed it, because the URL
#: harvested from a fuzzer's command line passed every plausibility check.
_PLACEHOLDER_TOKENS = (
    "fuzz",
    "wfuzz",
    "payload",
    "injection",
)
_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:^|[/?&=_.,;%\[\]-])(?:"
    + "|".join(_PLACEHOLDER_TOKENS)
    + r")(?:[/?&=_.,;%\[\]-]|$)"
)
_TEMPLATE_MARKERS = ("{{", "}}", "${", "{{", "%s", "%d", "<", ">")


def _structural_probe_candidates(
    events: Iterable[Any],
    spec_key: str,
    *,
    origins: Iterable[str] | None = None,
) -> list[str]:
    """Observed URLs a probe may run against, chosen by structure."""

    source = _PROBE_CANDIDATE_SOURCE.get(str(spec_key))
    if not source:
        return []
    blob = "\n".join(json.dumps(e, ensure_ascii=False, default=str) for e in events)
    found: list[str] = []
    if source == "session_endpoints":
        # An endpoint that issued a cookie is a session endpoint; the cookie
        # input points the surface model recorded are that fact, structurally.
        for match in re.finditer(r'"endpoint"\s*:\s*"([^"]+)"[^{}]*?"location"\s*:\s*"cookie"', blob):
            url = match.group(1)
            if _plausible_probe_url(url, origins) and url not in found:
                found.append(url)
        for match in re.finditer(r'"url"\s*:\s*"(https?://[^"]+)"', blob):
            url = match.group(1)
            if "set-cookie" in blob.casefold() and _plausible_probe_url(url, origins) and url not in found:
                found.append(url)
        return found
    if source == "dom_sink_pages":
        lowered = blob.casefold()
        if not any(marker in lowered for marker in _DOM_SINK_MARKERS):
            return []
        for match in re.finditer(r'https?://[^\s\x22\x27<>]+', blob):
            url = match.group(0).rstrip(".,;:)]}>")
            if _plausible_probe_url(url, origins) and _is_page_url(url) and url not in found:
                found.append(url)
        return found
    # observed_pages: every page-like URL the run actually saw.
    for match in re.finditer(r'https?://[^\s\x22\x27<>]+', blob):
        url = match.group(0).rstrip(".,;:)]}>")
        if _plausible_probe_url(url, origins) and _is_page_url(url) and url not in found:
            found.append(url)
    return found


def discover_class_urls(events: Iterable[Any], spec_key: str) -> list[str]:
    return discover_class_urls_for_origins(events, spec_key, origins=None)


def _plausible_probe_url(url: str, origins: Iterable[str] | None = None) -> bool:
    """Reject "URLs" that are really text fragments harvested from event JSON.

    ``discover_class_urls`` scans serialized events, which also contain
    descriptive strings such as ``redirect:cross_domain:http://host/``.  The
    r11 run probed ``http://host/redirect:cross_domain:http://login.php`` for
    that reason: a colon-bearing path is not a path.  Candidates must also stay
    on an observed origin so a probe never wanders off target.

    Placeholders are rejected for the same reason: ``http://host/FUZZ`` (r17s) is
    a *request template* a fuzzer was handed, not an endpoint the run saw, and
    registering it as a channel invents a target that does not exist.
    """

    text = str(url or "").strip()
    if not text.startswith(("http://", "https://")):
        return False
    split = _urlsplit(text)
    if split is None or not split.netloc or ":" in split.path:
        return False
    if any(ch in text for ch in (" ", "<", ">", '"', "'", "|")):
        return False
    if _PLACEHOLDER_RE.search(f"{split.path}{'?' + split.query if split.query else ''}"):
        return False
    if any(marker in text for marker in _TEMPLATE_MARKERS):
        return False
    if origins:
        allowed = {
            str(origin).strip().rstrip("/").casefold()
            for origin in origins
            if str(origin).strip()
        }
        if allowed:
            here = f"{split.scheme}://{split.netloc}".casefold()
            if here not in allowed:
                return False
    return True


def discover_class_urls_for_origins(
    events: Iterable[Any],
    spec_key: str,
    *,
    origins: Iterable[str] | None = None,
) -> list[str]:
    """Candidate URLs for a class among the URLs this run actually observed.

    A probe may only run against something the run has already seen: a crawled
    link, a content-discovery hit, a passively discovered host, or a channel's
    own target.  The previous implementation also *harvested* text fragments
    from event JSON (which produced the nonsense
    ``http://host/redirect:cross_domain:http://login.php``) and *invented*
    module paths from a fixed word list; both are gone.
    """

    return _structural_probe_candidates(events, spec_key, origins=origins)


_PAGE_SUFFIXES = (".php", ".html", ".htm", ".asp", ".aspx", ".jsp", ".jspx", ".do", ".action")


def _urlsplit(value: str) -> Any | None:
    """``urllib.parse.urlsplit`` that answers None instead of raising.

    A target the model wrote that Python cannot read (an unbracketed IPv6 literal, a stray
    bracket) raised ``ValueError: Invalid IPv6 URL`` -- measured on the third acceptance run,
    where it skipped a whole host capability-probe pass and, through the same path, the
    report-writer's learning pass.  "This is not a URL I can read" is a fact the caller can
    act on; an exception out of a parser is not.
    """

    try:
        return urllib.parse.urlsplit(value)
    except ValueError:
        return None


def _is_page_url(url: str) -> bool:
    """True when a URL looks like a browsable document rather than an asset."""

    parsed = _urlsplit(url)
    path = parsed.path.casefold() if parsed is not None else ""
    if not path or path.endswith("/"):
        return True
    last = path.rsplit("/", 1)[-1]
    if "." not in last:
        return True
    return last.endswith(_PAGE_SUFFIXES)


def discover_spec_urls(
    events: Iterable[Any],
    spec_key: str,
    spec: dict[str, Any],
    *,
    origins: Iterable[str] | None = None,
) -> list[str]:
    """Find observed URLs this spec's probe should run against.

    Two ways to name candidates, which compose:

    * ``url_hint`` -- path fragments, for a class that lives at recognisable
      paths; and
    * ``url_source: observed_pages`` -- every HTTP page the run actually
      observed, for a class whose check is page-level (a missing security header,
      an inline script) and therefore has no name to guess at.

    ``url_hint`` used to be mandatory, which forced page-level classes to invent
    path keywords -- the "guess by name rather than by behaviour" pattern.
    """
    hints = [
        str(hint).strip().casefold().strip("/")
        for hint in (spec.get("url_hint") or ())
        if str(hint).strip()
    ]
    observed_pages = str(spec.get("url_source") or "").strip().lower() == "observed_pages"
    if not hints and not observed_pages:
        return []
    # Serialize the event payload rather than relying on ``str(event)``: real
    # events are pydantic models whose repr is not guaranteed to stay stable,
    # and fake/simple objects in tests may not serialize at all.
    def _event_text(event: Any) -> str:
        payload = event.get("payload") if isinstance(event, dict) else getattr(event, "payload", None)
        if isinstance(payload, dict):
            return json.dumps(payload, ensure_ascii=False, default=str)
        if isinstance(event, dict):
            return json.dumps(event, ensure_ascii=False, default=str)
        return str(event)

    blob = "\n".join(_event_text(event) for event in events)
    found: list[str] = []
    for match in re.finditer(r"https?://[^\s\x22\x27<>]+", blob):
        url = match.group(0).rstrip(".,;:)]}>")
        if not _plausible_probe_url(url, origins):
            continue
        parsed = _urlsplit(url)
        path = parsed.path.casefold().strip("/") if parsed is not None else ""
        if observed_pages and _is_page_url(url):
            if url not in found:
                found.append(url)
            continue
        if hints and any(hint in path or hint in url.casefold() for hint in hints):
            if url not in found:
                found.append(url)
    return found


def run_class_probe(
    spec_key: str,
    channel_url: str,
    *,
    base_url: str,
    credentials: list[tuple[str, str]] | None = None,
    browser_script: str = "",
    cookie_jar_dir: str = "",
    cookie_jar_paths: list[str] | None = None,
) -> ProbeOutcome:
    specs = merged_probe_specs()
    spec = specs.get(spec_key)
    if spec is None:
        return ProbeOutcome(spec_key, channel_url, False, [], f"unknown class spec {spec_key}")
    creds = credentials or []
    jars = cookie_jar_paths or []
    if spec_key == "setup_unauth":
        return probe_setup_unauth(channel_url)
    if spec_key == "weak_session":
        pair = creds[0] if creds else None
        for jar_path in jars:
            out = probe_weak_session(channel_url, base_url=base_url, credentials=pair, cookie_jar_path=jar_path)
            if out.ok:
                return out
        return probe_weak_session(channel_url, base_url=base_url, credentials=pair)
    if spec_key == "dom_xss":
        if not browser_script:
            return ProbeOutcome(spec_key, channel_url, False, [], "browser_script not configured")
        for jar_path in jars:
            out = probe_dom_xss(channel_url, base_url=base_url, cookie_jar_path=jar_path, browser_script=browser_script)
            if out.ok:
                return out
        jar = http.cookiejar.CookieJar()
        authed = False
        if creds:
            authed = _login(base_url, creds[0][0], creds[0][1], jar)
        if not authed:
            return ProbeOutcome(spec_key, channel_url, False, [], "no usable cookie jar or credentials to authenticate DOM XSS probe")
        jar_path = _write_netscape_jar(jar, str(Path(cookie_jar_dir) / "capability_dom_jar.txt"))
        return probe_dom_xss(channel_url, base_url=base_url, cookie_jar_path=jar_path, browser_script=browser_script)
    execution_mode = probe_spec_execution_mode(spec, spec_key=spec_key)
    if execution_mode == "http_sequence":
        return probe_http_sequence(spec_key, channel_url, spec)
    if execution_mode == "bounded_http_marker":
        return probe_bounded_http_marker(spec_key, channel_url, spec)
    return ProbeOutcome(
        spec_key,
        channel_url,
        False,
        [],
        "approved probe spec is guidance-only; the Agent must execute its template",
    )
