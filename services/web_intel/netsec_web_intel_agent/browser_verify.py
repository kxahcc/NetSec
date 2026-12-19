#!/usr/bin/env python3
"""Headless browser verification helper for NetSec Agent.

Used by the ``browser_verify`` registry tool to confirm client-side behavior
(XSS/redirect/webshell markers, login flows) with a real Chromium engine.
Requires: pip install playwright && python -m playwright install chromium
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from urllib.parse import urlparse


CHALLENGE_MARKERS: dict[str, tuple[str, ...]] = {
    "river_security_ruishu": ("$_ts", "r='m'", "瑞数", "nsd="),
    "cloudflare": ("cf-chl", "cf-mitigated", "__cf_chl", "challenge-platform", "cf_clearance"),
    "akamai": ("_abck", "ak_bmsc", "bm_sz", "akamai"),
    "incapsula": ("incap_ses", "visid_incap", "incapsula"),
    "aws_waf": ("awswaf", "awsalb"),
    "generic_challenge": ("captcha", "challenge", "verify you are human", "access denied"),
}


def _detect_challenge_markers(text: str) -> list[str]:
    lowered = (text or "").lower()
    detected: list[str] = []
    for marker_name, tokens in CHALLENGE_MARKERS.items():
        if any(token.lower() in lowered for token in tokens):
            detected.append(marker_name)
    return detected


def _cookie_jar_payload(cookies: list[dict]) -> dict:
    """Persist full Playwright cookie objects plus a compact name->value map."""

    return {
        "map": {
            str(item.get("name") or ""): str(item.get("value") or "")
            for item in cookies
            if item.get("name") and item.get("value")
        },
        "cookies": [dict(item) for item in cookies],
    }


def _value_entropy_bits(value: str) -> float:
    text = str(value or "")
    if not text:
        return 0.0
    counts = {character: text.count(character) for character in set(text)}
    length = len(text)
    per_character = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return round(per_character * length, 2)


def _cookie_security_readings(cookies: list[dict]) -> list[dict]:
    """Expose session-token facts without making a vulnerability verdict."""

    readings: list[dict] = []
    for item in cookies:
        name = str(item.get("name") or "")
        value = str(item.get("value") or "")
        lowered = name.lower()
        session_like = bool(value) and (
            len(value) >= 16
            or any(token in lowered for token in ("session", "sess", "sid", "auth", "jwt"))
        )
        readings.append(
            {
                "name": name,
                "domain": str(item.get("domain") or ""),
                "path": str(item.get("path") or "/"),
                "session_like": session_like,
                "value_length": len(value),
                "unique_char_count": len(set(value)),
                "entropy_bits": _value_entropy_bits(value),
                "secure": bool(item.get("secure", False)),
                "http_only": bool(item.get("httpOnly", False)),
                "same_site": str(item.get("sameSite") or ""),
                "expires": item.get("expires"),
            }
        )
    return readings[:32]


def _session_cookie_script_access(
    evaluations: list[dict],
    readings: list[dict],
    *,
    document_cookie_value: str = "",
) -> dict:
    """Return whether page JavaScript actually read a session cookie.

    Cookie flags alone prove how the browser stores a token.  A JavaScript
    readback is the target-bound observation that supports script-access impact.
    The returned row deliberately omits cookie values and only names the matched
    session-like cookies.
    """

    session_names = {
        str(row.get("name") or "")
        for row in readings
        if bool(row.get("session_like")) and str(row.get("name") or "")
    }
    if not session_names:
        return {"observed": False, "cookie_names": []}
    matched: set[str] = set()
    evidence_kinds: set[str] = set()

    def _cookie_header_contains(value: str, name: str) -> bool:
        return bool(
            re.search(
                rf"(?:^|;\s*){re.escape(name)}=",
                value,
            )
        )

    direct_value = str(document_cookie_value or "")
    direct_matches = {
        name
        for name in session_names
        if _cookie_header_contains(direct_value, name)
    }
    if direct_matches:
        matched.update(direct_matches)
        evidence_kinds.add("automatic_document_cookie")
    for row in evaluations:
        if not isinstance(row, dict):
            continue
        script = str(row.get("script") or "")
        if "document.cookie" not in script.casefold() or row.get("error"):
            continue
        result = str(row.get("result") or "")
        if str(row.get("kind") or "") == "evaluate" and any(
            _cookie_header_contains(result, name) for name in session_names
        ):
            matched.update(
                name
                for name in session_names
                if _cookie_header_contains(result, name)
            )
            evidence_kinds.add("evaluate")
        if (
            str(row.get("kind") or "") == "expect"
            and bool(row.get("satisfied"))
            and any(name in script for name in session_names)
        ):
            matched.update(name for name in session_names if name in script)
            evidence_kinds.add("expect")
    return {
        "observed": bool(matched),
        "cookie_names": sorted(matched),
        "observation_kinds": sorted(evidence_kinds),
    }


def _client_side_execution_observed(
    dialogs: list[dict],
    page_errors: list[dict],
) -> bool:
    """Return true only for execution outside verifier-injected evaluate code."""

    def _is_verifier_evaluate(row: dict) -> bool:
        return str(row.get("trigger") or "").rsplit(":", 1)[-1] == "evaluate"

    def _is_action_trigger(row: dict) -> bool:
        trigger = str(row.get("trigger") or "").strip().lower()
        return bool(trigger) and trigger not in {"page_load", "settle"} and not _is_verifier_evaluate(row)

    return bool(
        any(
            row.get("type") in {"alert", "confirm", "prompt"}
            and not _is_verifier_evaluate(row)
            for row in dialogs
        )
        # A generic JavaScript error during initial page load is not execution
        # evidence: countless applications have unrelated frontend errors.  An
        # explicit post-load action that raises a page error is meaningful, while
        # dialogs remain valid for reflected XSS on navigation.
        or any(_is_action_trigger(row) for row in page_errors)
    )


def _browser_execution_observed(
    execution_assertions: list[dict],
    dialogs: list[dict],
    page_errors: list[dict],
    *,
    session_cookie_names: set[str] | frozenset[str] = frozenset(),
) -> bool:
    """Combine target-state assertions with page-emitted browser signals."""

    payload_bound_assertions = [
        row
        for row in execution_assertions
        if isinstance(row, dict)
        and _assertion_has_payload_marker(str(row.get("script") or ""))
        and not _assertion_is_only_session_cookie_read(
            str(row.get("script") or ""),
            session_cookie_names,
        )
    ]
    return bool(payload_bound_assertions) or _client_side_execution_observed(
        dialogs, page_errors
    )


def _assertion_has_payload_marker(expression: str) -> bool:
    """Require an assertion to name a concrete non-trivial marker.

    Structural truths such as ``document.scripts.length > 0`` are satisfied by
    almost every HTML page and therefore do not prove that an injected payload
    executed. A quoted marker of at least five characters is the minimum shared
    contract across reflected, stored and DOM execution checks.
    """

    for match in re.finditer(r"(['\"])(.{5,}?)\1", expression):
        literal = match.group(2)
        if any(character.isalnum() for character in literal):
            return True
    return False


def _assertion_is_only_session_cookie_read(
    expression: str,
    session_cookie_names: set[str] | frozenset[str],
) -> bool:
    """Whether an assertion only proves that a known session cookie is readable."""

    if "document.cookie" not in str(expression or "").casefold():
        return False
    literals = [
        match.group(2)
        for match in re.finditer(r"(['\"])(.{5,}?)\1", str(expression or ""))
    ]
    return bool(literals) and all(
        any(name == literal or name in literal for name in session_cookie_names)
        for literal in literals
    )


def _normalize_browser_script(script: object) -> dict:
    """Accept concise model-authored action forms without losing semantics."""

    if isinstance(script, str):
        text = script.strip()
        if not text:
            return {}
        try:
            decoded = json.loads(text)
        except (TypeError, ValueError):
            decoded = None
        if isinstance(decoded, dict):
            return _normalize_browser_script(decoded)
        if isinstance(decoded, list):
            return {"actions": [item for item in decoded if isinstance(item, dict)]}
        return {"actions": [{"kind": "expect", "script": text}]}
    if not isinstance(script, dict):
        return {}
    actions = script.get("actions")
    if isinstance(actions, list):
        normalized = dict(script)
        expression = script.get("expect") or script.get("assert")
        has_expect = any(
            isinstance(action, dict)
            and str(action.get("kind") or "").strip().lower() == "expect"
            for action in actions
        )
        if expression and not has_expect:
            # Providers commonly emit both ``actions`` and a sibling
            # ``expect`` field. The latter is still a required proof action;
            # dropping it silently turns a browser transaction into an
            # unverified sequence of clicks.
            normalized["actions"] = [
                *actions,
                {"kind": "expect", "script": str(expression)},
            ]
        return normalized
    if script.get("kind"):
        return {"actions": [dict(script)]}
    if script.get("action"):
        return script
    expression = script.get("expect") or script.get("assert")
    if expression:
        return {
            "actions": [
                {
                    "kind": "expect",
                    "script": str(expression),
                }
            ]
        }
    return script


def _selector_field_name(selector: object) -> str:
    match = re.search(
        r"\[\s*name\s*=\s*(['\"])(.*?)\1(?:\s+[is])?\s*\]",
        str(selector or ""),
        re.IGNORECASE,
    )
    return match.group(2) if match else ""


def _field_selector(name: str) -> str:
    escaped = str(name or "").replace("\\", "\\\\").replace('"', '\\"')
    return f'[name="{escaped}" i]'


def _browser_action_failure_details(
    action: dict,
    exc: Exception,
    forms: list[dict],
) -> dict:
    selector = str(action.get("selector") or "")
    requested_name = _selector_field_name(selector)
    available_fields = [
        {
            "name": str(field.get("name") or ""),
            "type": str(field.get("type") or ""),
            "selector": _field_selector(str(field.get("name") or "")),
        }
        for form in forms
        if isinstance(form, dict)
        for field in form.get("fields") or ()
        if isinstance(field, dict) and str(field.get("name") or "").strip()
    ][:40]
    matching_fields = [
        field
        for field in available_fields
        if requested_name
        and field["name"].casefold() == requested_name.casefold()
    ]
    suggested_selectors = list(
        dict.fromkeys(
            field["selector"]
            for field in (matching_fields or available_fields)
            if field.get("selector")
        )
    )[:12]
    return {
        "schema_version": "netsec.browser_action_repair/1",
        "failure_stage": "browser_action",
        "failed_action_index": int(action.get("_action_index") or 0),
        "failed_action_kind": str(action.get("kind") or ""),
        "failed_selector": selector,
        "requested_field_name": requested_name,
        "error_type": type(exc).__name__,
        "error": str(exc)[:1200],
        "available_fields": available_fields,
        "suggested_selectors": suggested_selectors,
        "instruction": (
            "The page was reached, but the browser action selector did not match. "
            "Use an available field selector or observe the form before retrying; "
            "do not classify this as target unreachable."
        ),
    }


def _write_cookie_jar(path: str, cookies: list[dict]) -> str:
    jar_path = Path(path).expanduser()
    jar_path.parent.mkdir(parents=True, exist_ok=True)
    jar_path.write_text(json.dumps(_cookie_jar_payload(cookies), ensure_ascii=False, indent=2), encoding="utf-8")
    return str(jar_path)


def _resolve_cookie_jar_path(path: str) -> Path:
    """Resolve the path agents commonly write relative to a run directory.

    ``kali_bash_exec`` runs with the target run directory as cwd, while the
    browser helper is launched by the control-plane process.  A jar entered as
    ``artifacts/session.json`` therefore must also be discoverable under an
    ``artifacts/runs/<run>/artifacts/`` directory.
    """

    raw = Path(path).expanduser()
    if raw.is_absolute():
        return raw
    direct = Path.cwd() / raw
    if direct.is_file():
        return direct
    for parent in Path.cwd().parents:
        candidate = parent / raw
        if candidate.is_file():
            return candidate
    runs_root = Path.cwd() / "artifacts" / "runs"
    if runs_root.is_dir():
        matches = sorted(runs_root.glob(f"*/{raw.as_posix()}"))
        if matches:
            return matches[-1]
    return direct


def _load_cookie_jar(path: str, url: str) -> list[dict]:
    """Load a cookie jar written by this helper, a legacy flat map, or a
    Netscape-format jar produced by curl -c (the format agents commonly use)."""

    if not path:
        return []
    jar_path = _resolve_cookie_jar_path(path)
    if not jar_path.is_file():
        return []
    raw = jar_path.read_text(encoding="utf-8", errors="replace")
    # Netscape cookie jar: comment lines (#) then tab-separated fields
    # domain, includeSubdomains, path, secure, expiry, name, value.
    if raw.lstrip().startswith("# Netscape HTTP Cookie File"):
        parsed: list[dict] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line or (line.startswith("#") and not line.lower().startswith("#httponly_")):
                continue
            parts = line.split("\t")
            if len(parts) < 7:
                continue
            domain, _flag, path_field, _secure, _expiry, name, value = parts[:7]
            domain = str(domain).strip()
            if domain.lower().startswith("#httponly_"):
                domain = domain[len("#HttpOnly_"):]
            parsed.append(
                {
                    "name": str(name),
                    "value": str(value),
                    "domain": domain.lstrip(".") or (urlparse(url).hostname or "").lower(),
                    "path": str(path_field) or "/",
                }
            )
        return parsed
    try:
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return []
    if isinstance(data, dict):
        cookies = data.get("cookies")
        mapping = data.get("map")
        if mapping is None and cookies is None:
            mapping = data
    else:
        cookies = None
        mapping = data
    if isinstance(cookies, list) and cookies:
        return [dict(item) for item in cookies if isinstance(item, dict)]
    if not isinstance(mapping, dict):
        return []
    host = (urlparse(url).hostname or "").lower()
    return [
        {"name": str(name), "value": str(value), "domain": host, "path": "/"}
        for name, value in mapping.items()
        if name and value and host
    ]


def _run(
    url: str,
    script: dict,
    screenshot: str,
    *,
    cookie_jar_load: str = "",
    cookie_jar_save: str = "",
) -> dict:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        return {
            "ok": False,
            "url": url,
            "error": "playwright not installed",
            "hint": "pip install playwright && python -m playwright install chromium",
            "detail": f"{type(exc).__name__}: {exc}",
        }
    result: dict = {
        "ok": False,
        "url": url,
        "title": "",
        "final_url": "",
        "text_sample": "",
        "cookie_count": 0,
        "cookies": [],
        "cookie_jar": "",
        "evaluations": [],
        "dialogs": [],
        "console_events": [],
        "page_errors": [],
        "execution_observed": False,
        "error": "",
    }
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            context = browser.new_context()
            loaded_cookies = _load_cookie_jar(cookie_jar_load, url)
            if loaded_cookies:
                context.add_cookies(loaded_cookies)
            page = context.new_page()
            dialogs: list[dict] = []
            console_events: list[dict] = []
            page_errors: list[dict] = []
            active_trigger = "page_load"

            def _snapshot_forms() -> list[dict]:
                try:
                    values = page.evaluate(
                        """() => Array.from(document.forms).slice(0, 32).map(form => ({
                          action: form.getAttribute('action') || '',
                          method: (form.getAttribute('method') || 'get').toUpperCase(),
                          enctype: (form.getAttribute('enctype') || '').toLowerCase(),
                          fields: Array.from(form.elements || []).slice(0, 80).map(field => ({
                            name: field.getAttribute('name') || '',
                            type: (field.getAttribute('type') || field.tagName || 'text').toLowerCase(),
                            required: Boolean(field.required),
                            value: String(field.value || '').slice(0, 240)
                          })).filter(field => field.name)
                        }))"""
                    )
                except Exception:
                    return []
                return values if isinstance(values, list) else []

            def _record_action_failure(action: dict, exc: Exception) -> None:
                forms = _snapshot_forms()
                repair = _browser_action_failure_details(action, exc, forms)
                result.update(
                    {
                        "title": page.title(),
                        "final_url": page.url,
                        "forms": forms[:32],
                        "failure_stage": "browser_action",
                        "failed_action_index": repair["failed_action_index"],
                        "failed_action_kind": repair["failed_action_kind"],
                        "failed_selector": repair["failed_selector"],
                        "repair_facts": repair,
                    }
                )

            def _record_dialog(dialog: object) -> None:
                dialog_type = str(getattr(dialog, "type", "") or "")[:40]
                dialogs.append(
                    {
                        "type": dialog_type,
                        "message": str(getattr(dialog, "message", "") or "")[:800],
                        "trigger": active_trigger,
                    }
                )
                try:
                    dialog.dismiss()
                except Exception:
                    pass

            def _record_console(message: object) -> None:
                console_events.append(
                    {
                        "type": str(getattr(message, "type", "") or "")[:40],
                        "text": str(getattr(message, "text", "") or "")[:800],
                        "trigger": active_trigger,
                    }
                )

            def _record_page_error(error: object) -> None:
                page_errors.append(
                    {
                        "message": str(error or "")[:800],
                        "trigger": active_trigger,
                    }
                )

            page.on("dialog", _record_dialog)
            page.on("console", _record_console)
            page.on("pageerror", _record_page_error)
            try:
                page.goto(url, timeout=30000, wait_until="domcontentloaded")
            except Exception as exc:  # noqa: BLE001 - structured navigation receipt
                result.update(
                    {
                        "failure_stage": "browser_navigation",
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:1200],
                    }
                )
                raise
            result.update(
                {
                    "title": page.title(),
                    "final_url": page.url,
                }
            )
            evaluations: list[dict] = []
            execution_assertions: list[dict] = []
            script = _normalize_browser_script(script)
            # Accept simple single-action forms the host model commonly emits
            # (e.g. {"action":"evaluate","expression":...} or
            # {"action":"click","selector":...}) in addition to the
            # {"actions":[...]} list form.
            if script.get("action") and not script.get("actions"):
                kind = str(script.get("action") or "").strip()
                item: dict = {"kind": kind}
                if kind == "evaluate":
                    item["script"] = script.get("expression") or script.get("script") or ""
                elif kind == "expect":
                    item["script"] = script.get("expression") or script.get("script") or ""
                else:
                    item["selector"] = script.get("selector") or ""
                    item["value"] = script.get("value") or ""
                    item["ms"] = script.get("ms") or 500
                script = {"actions": [item]}
            for action_index, action in enumerate((script or {}).get("actions", [])):
                if not isinstance(action, dict):
                    continue
                action = {**action, "_action_index": action_index}
                kind = action.get("kind")
                active_trigger = f"action:{action_index}:{kind or 'unknown'}"
                if kind == "fill":
                    try:
                        page.fill(action.get("selector", ""), action.get("value", ""))
                    except Exception as exc:  # noqa: BLE001 - structured repair receipt
                        _record_action_failure(action, exc)
                        raise
                elif kind == "click":
                    try:
                        page.click(action.get("selector", ""))
                    except Exception as exc:  # noqa: BLE001 - structured repair receipt
                        _record_action_failure(action, exc)
                        raise
                elif kind == "wait":
                    try:
                        page.wait_for_timeout(int(action.get("ms", 500)))
                    except Exception as exc:  # noqa: BLE001 - structured repair receipt
                        _record_action_failure(action, exc)
                        raise
                elif kind == "evaluate":
                    try:
                        evaluated = page.evaluate(action.get("script", ""))
                        evaluations.append(
                            {
                                "kind": "evaluate",
                                "script": str(action.get("script", ""))[:500],
                                "result": str(evaluated)[:2000],
                            }
                        )
                    except Exception as exc:  # noqa: BLE001 - report JS failures to the agent
                        evaluations.append(
                            {
                                "kind": "evaluate",
                                "script": str(action.get("script", ""))[:500],
                                "error": f"{type(exc).__name__}: {str(exc)[:400]}",
                            }
                        )
                elif kind == "expect":
                    expression = str(action.get("script", ""))
                    try:
                        evaluated = page.evaluate(expression)
                        satisfied = bool(evaluated)
                        evaluations.append(
                            {
                                "kind": "expect",
                                "script": expression[:500],
                                "result": str(evaluated)[:2000],
                                "satisfied": satisfied,
                            }
                        )
                        if satisfied and _assertion_has_payload_marker(expression):
                            execution_assertions.append(
                                {
                                    "script": expression[:500],
                                    "trigger": active_trigger,
                                }
                            )
                    except Exception as exc:  # noqa: BLE001 - report JS failures to the agent
                        evaluations.append(
                            {
                                "kind": "expect",
                                "script": expression[:500],
                                "error": f"{type(exc).__name__}: {str(exc)[:400]}",
                                "satisfied": False,
                            }
                        )
            page.wait_for_timeout(250)
            active_trigger = "settle"
            forms = _snapshot_forms()
            cookies = context.cookies()
            session_readings = _cookie_security_readings(cookies)
            try:
                document_cookie_value = str(page.evaluate("document.cookie") or "")
            except Exception:
                document_cookie_value = ""
            session_script_access = _session_cookie_script_access(
                evaluations,
                session_readings,
                document_cookie_value=document_cookie_value,
            )
            execution_observed = _browser_execution_observed(
                execution_assertions,
                dialogs,
                page_errors,
                session_cookie_names=set(
                    session_script_access.get("cookie_names") or ()
                ),
            )
            result.update(
                {
                    "ok": True,
                    "title": page.title(),
                    "final_url": page.url,
                    "text_sample": page.locator("body").inner_text(timeout=5000)[:2000],
                    "forms": forms[:32],
                }
            )
            jar = ""
            if cookie_jar_save:
                jar = _write_cookie_jar(cookie_jar_save, cookies)
            result.update(
                {
                    "cookie_count": len(cookies),
                    "cookies": [
                        {
                            "name": item.get("name"),
                            "value": item.get("value"),
                            "domain": item.get("domain"),
                            "path": item.get("path"),
                            "expires": item.get("expires"),
                            "httpOnly": bool(item.get("httpOnly", False)),
                            "secure": bool(item.get("secure", False)),
                            "sameSite": item.get("sameSite") or "",
                        }
                        for item in cookies
                    ],
                    "cookie_jar": jar,
                    "session_readings": session_readings,
                    "session_cookie_script_access": bool(
                        session_script_access.get("observed")
                    ),
                    "session_cookie_script_names": list(
                        session_script_access.get("cookie_names") or ()
                    ),
                    "session_cookie_script_observation_kinds": list(
                        session_script_access.get("observation_kinds") or ()
                    ),
                    "evaluations": evaluations[:20],
                    "execution_assertions": execution_assertions[:20],
                    "dialogs": dialogs[:20],
                    "console_events": console_events[:30],
                    "page_errors": page_errors[:20],
                    "execution_observed": execution_observed,
                }
            )
            if screenshot:
                page.screenshot(path=screenshot, full_page=True)
                result["screenshot"] = screenshot
            browser.close()
    except Exception as exc:  # noqa: BLE001 - report browser failures to the agent.
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["hint"] = _browser_driver_hint(exc)
    return result


def _run_challenge(
    url: str,
    *,
    wait_seconds: int,
    cookie_jar: str,
    cookie_jar_load: str = "",
    screenshot: str,
) -> dict:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        return {
            "ok": False,
            "url": url,
            "error": "playwright not installed",
            "hint": "pip install playwright && python -m playwright install chromium",
            "detail": f"{type(exc).__name__}: {exc}",
        }
    result: dict = {
        "ok": False,
        "url": url,
        "mode": "challenge",
        "title": "",
        "final_url": "",
        "text_sample": "",
        "challenge_markers": [],
        "solved": False,
        "cookie_count": 0,
        "cookies": [],
        "cookie_jar": "",
        "error": "",
    }
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            context = browser.new_context()
            loaded_cookies = _load_cookie_jar(cookie_jar_load, url)
            if loaded_cookies:
                context.add_cookies(loaded_cookies)
            page = context.new_page()
            page.goto(url, timeout=30000, wait_until="domcontentloaded")
            try:
                page.wait_for_load_state("networkidle", timeout=wait_seconds * 1000)
            except Exception:
                # The challenge may keep the network busy; proceed with what
                # has loaded so the observation loop can decide next steps.
                pass
            page.wait_for_timeout(1500)
            text = ""
            try:
                text = page.locator("body").inner_text(timeout=5000)[:2000]
            except Exception:  # noqa: BLE001 - body text is best-effort; markers fall back to HTML only.
                pass
            html = page.content()[:12000]
            markers = _detect_challenge_markers(html) or _detect_challenge_markers(text)
            cookies = context.cookies()
            jar = ""
            if cookie_jar:
                jar = _write_cookie_jar(cookie_jar, cookies)
            result.update(
                {
                    "ok": True,
                    "title": page.title(),
                    "final_url": page.url,
                    "text_sample": text,
                    "challenge_markers": markers,
                    "solved": not markers,
                    "cookie_count": len(cookies),
                    "cookies": [
                        {
                            "name": item.get("name"),
                            "value": item.get("value"),
                            "domain": item.get("domain"),
                            "path": item.get("path"),
                            "expires": item.get("expires"),
                            "httpOnly": bool(item.get("httpOnly", False)),
                            "secure": bool(item.get("secure", False)),
                            "sameSite": item.get("sameSite") or "",
                        }
                        for item in cookies
                    ],
                    "cookie_jar": jar,
                    "session_readings": _cookie_security_readings(cookies),
                }
            )
            if screenshot:
                page.screenshot(path=screenshot, full_page=True)
                result["screenshot"] = screenshot
            browser.close()
    except Exception as exc:  # noqa: BLE001 - report browser failures to the agent.
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["hint"] = _browser_driver_hint(exc)
    return result


def _browser_driver_hint(exc: Exception) -> str:
    text = f"{type(exc).__name__}: {exc}"
    if "playwright" in text.lower() and any(
        token in text.lower()
        for token in ("cli.js", "driver", "module_not_found", "node:", "executable doesn't exist", "chromium")
    ):
        return (
            "Kali browser driver is missing/broken. Repair once: "
            "python3 -m playwright install chromium "
            "(or: pip install --upgrade playwright && python3 -m playwright install chromium). "
            "Then rerun this tool; do not fall back to curl for DOM/JS behavior."
        )
    return "Retry the tool once with the same arguments; if it still fails, fix the reported driver/script error before switching methods."


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--script", default="{}")
    parser.add_argument("--screenshot", default="")
    parser.add_argument("--mode", choices=("verify", "challenge"), default="verify")
    parser.add_argument("--challenge-wait", type=int, default=15)
    parser.add_argument("--cookie-jar", default="")
    parser.add_argument("--load-cookie-jar", default="")
    parser.add_argument("--cookie-jar-save", default="")
    args = parser.parse_args()
    if args.mode == "challenge":
        result = _run_challenge(
            args.url,
            wait_seconds=max(3, min(45, args.challenge_wait)),
            cookie_jar=args.cookie_jar,
            cookie_jar_load=args.load_cookie_jar,
            screenshot=args.screenshot,
        )
    else:
        try:
            script = json.loads(args.script or "{}")
        except json.JSONDecodeError:
            script = {}
        # Some tool runtimes double-encode the JSON as a JSON string; unwrap it.
        if isinstance(script, str):
            try:
                script = json.loads(script)
            except json.JSONDecodeError:
                script = {}
        result = _run(
            args.url,
            script,
            args.screenshot,
            cookie_jar_load=args.load_cookie_jar,
            cookie_jar_save=args.cookie_jar_save or args.cookie_jar,
        )
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
