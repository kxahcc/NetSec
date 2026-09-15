# -*- coding: utf-8 -*-
"""Evidence-only completion layer.

A readback marker that appears in a *response* becomes a **candidate with an
evidence reference** -- never a confirmed finding.  Confirmation belongs to
Evidence Judge and the Host proof levels (L3/L4/L5), which is the same standard
every other finding has to meet.

Why the demotion: this layer used to emit `verified: true` rows straight into
the confirmed set, i.e. a table of patterns outranked the evidence pipeline.
r11 showed what that costs -- an Apache index page whose file listing contains
the folder name `sqli_blind/` produced "confirmed blind SQL injection", and a
listing that shows a leftover `canary.php` produced "confirmed command
injection", while the real proofs (sqlmap's `boolean-based blind` verdict, a
`uid=33(www-data)` readback) were never bound to those findings.  A bypass that
can confirm on its own is the defect; tightening a few words in the table only
patched it.

All class knowledge (readback patterns, verdict markers, URL shapes, probe
templates, payload requirement, catalog metadata) comes from
``configs/completion-classes.yaml`` via :mod:`completion_classes`.  Nothing here
keeps a second copy, so "class never confirms" / "class confirms wrongly"
cannot come from a drifted duplicate again.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from . import completion_classes as _classes

# Kept for callers/tests: the readback table, built from the single source.
_SIGNAL_PATTERNS: tuple[dict[str, Any], ...] = _classes.readback_specs()
_MODULE_KEYWORD_HINTS = tuple(
    sorted(
        {
            hint
            for spec in _SIGNAL_PATTERNS
            for hint in (*spec["url_hint"], spec["signal"], spec["category"])
        }
        | {
            "sqlmap",
            "canary",
            "passwd",
            "uid",
            "phpinfo",
            "autoindex",
            "setup",
            "weak",
            "xss_d",
            "dom",
            "install",
            "weak_id",
        }
    )
)

_ZH_SIGNAL_PREFIX = "探针输出中的确定性信号"
_ZH_SIGNAL_SUFFIX = "命中自证式回读，待证据判定裁决，证据："
_ZH_TEST_TOOL = "确定性信号证据完成层（候选）"
_ZH_NOTE = "确定性回读"

_ARTIFACT_CACHE: dict[str, str] = {}
_ARTIFACT_BYTES = 16384
_ARTIFACT_MAX_FILES = 3


def artifact_stdout(uri: str) -> str:
    return _artifact_stdout(uri)


def _artifact_stdout(uri: str) -> str:
    """Read a bounded probe stdout artifact (cached)."""

    key = str(uri or "")
    if not key or not key.endswith(".stdout.txt"):
        return ""
    if key in _ARTIFACT_CACHE:
        return _ARTIFACT_CACHE[key]
    try:
        path = Path(key)
        if not path.is_absolute():
            path = Path.cwd() / path
        resolved = path.resolve()
        root = Path.cwd().resolve()
        if not str(resolved).startswith(str(root / "artifacts")):
            _ARTIFACT_CACHE[key] = ""
            return ""
        text = resolved.read_bytes()[:_ARTIFACT_BYTES].decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - best-effort artifact read
        text = ""
    _ARTIFACT_CACHE[key] = text
    return text


# --------------------------------------------------------------------------
# Evidence-quality gate: a match is worth publishing only when a *response*
# carried it and the request actually exercised the parameter.
# --------------------------------------------------------------------------

_REQUEST_TEXT_KEYS = frozenset(
    {
        "command",
        "argv",
        "args",
        "arguments",
        "script",
        "request_arguments",
        "request",
        "payload",
        "params",
        "parameters",
        "session",
        "last_command",
        "headers",
        "cookie",
        "cookies",
        "request_body",
        "url",
        "uri",
    }
)

_RESPONSE_TEXT_KEYS = (
    "stdout",
    "stderr",
    "body",
    "response",
    "response_body",
    "output",
    "content",
    "text",
    "result",
    "data",
    "html",
    "matched",
)

_LISTING_PAGE_MARKERS = (
    "index of /",
    "to parent directory",
    "parent directory",
    "directory listing for",
)

_EXPLOIT_PAYLOAD_MARKERS = (
    "--data",
    "--data-urlencode",
    "--data-raw",
    "--data-binary",
    " -d ",
    "%27",
    "%22",
    "%00",
    "../",
    "..%2f",
    "/etc/",
    "sleep(",
    "benchmark(",
    "waitfor delay",
    "union select",
    "union all select",
    "or 1=1",
    "1=1",
    "<script",
    "{{",
    "${",
    "<!ENTITY",
    "alert(",
    "onerror",
    "onload",
    ";id",
    "; id",
    "|id",
    "| id",
    "&&id",
    "&& id",
    "whoami",
    "cat /",
    "sqlmap",
)

_DEDICATED_PROBERS = frozenset(
    {"sqlmap_safe_probe", "capability_probe", "nuclei_safe_templates", "browser_verify"}
)


def _json_response_text(value: Any) -> str:
    parts: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).strip().lower() in _REQUEST_TEXT_KEYS:
                continue
            if isinstance(item, (dict, list, tuple)):
                parts.append(_json_response_text(item))
            elif item not in (None, ""):
                parts.append(str(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            parts.append(_json_response_text(item))
    elif value is not None:
        parts.append(str(value))
    return "\n".join(part for part in parts if part)


def _blob_response_text(value: Any) -> str:
    text = str(value or "")
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except (TypeError, ValueError):
            return text
        if isinstance(parsed, dict):
            return _json_response_text(parsed)
    return text


def _command_text(env: dict[str, Any]) -> str:
    cmd = env.get("command")
    if isinstance(cmd, (list, tuple)):
        cmd = " ".join(str(item) for item in cmd)
    return str(cmd or "").strip()


def _request_text(env: dict[str, Any]) -> str:
    parts: list[str] = [_command_text(env)]
    args = env.get("request_arguments")
    if isinstance(args, dict):
        parts.append(json.dumps(args, ensure_ascii=False, default=str))
    elif args:
        parts.append(str(args))
    return "\n".join(part for part in parts if part)


def _response_text(env: dict[str, Any]) -> str:
    """Everything the target returned; request echo excluded."""

    parts: list[str] = []
    summary = env.get("summary")
    if summary:
        parts.append(_blob_response_text(summary))
    for key in _RESPONSE_TEXT_KEYS:
        value = env.get(key)
        if value:
            parts.append(_blob_response_text(value))
    prefetched = str(env.get("_artifact_blob") or "")
    if prefetched:
        parts.append(prefetched)
    return "\n".join(part for part in parts if part)


def _is_listing_page(response_low: str) -> bool:
    return any(marker in response_low for marker in _LISTING_PAGE_MARKERS)


def _carries_payload(env: dict[str, Any], request_low: str) -> bool:
    if any(marker in request_low for marker in _EXPLOIT_PAYLOAD_MARKERS):
        return True
    # A request that names a parameter is exercising that parameter.
    if re.search(r"[?&][\w.\-%\[\]]+=[^&\s\"'<>]+", request_low):
        return True
    tool_id = str(env.get("tool_id") or "").strip().lower()
    return tool_id in _DEDICATED_PROBERS and bool(request_low.strip())


def _envelope_target(env: dict[str, Any]) -> str:
    binding = env.get("target_binding")
    if isinstance(binding, dict):
        for key in ("url", "matched_at"):
            value = str(binding.get(key) or "").strip()
            if value.startswith(("http://", "https://")):
                return value
    args = env.get("request_arguments")
    if isinstance(args, dict):
        for key in ("url", "target", "target_url"):
            value = str(args.get(key) or "").strip()
            if value.startswith(("http://", "https://")):
                return value
    return ""


def _http_urls(env: dict[str, Any]) -> list[str]:
    urls: list[str] = []
    target = _envelope_target(env)
    if target:
        urls.append(target)
    cmd = _command_text(env)
    for match in re.finditer(r"https?://[^\s\"'<>]+", cmd):
        url = match.group(0).rstrip(".,;:)]}")
        if url not in urls:
            urls.append(url)
    return urls


def _poc_command(env: dict[str, Any], target: str) -> str:
    command = _command_text(env)
    if command:
        return command
    if not target:
        return ""
    args = env.get("request_arguments")
    method = "GET"
    if isinstance(args, dict):
        method = str(args.get("method") or "GET").upper()
    return f"curl -i -sS -L -X {method} {target}"


def _envelope_quality(
    spec: dict[str, Any],
    env: dict[str, Any],
    *,
    payload_ok: bool,
    listing_page: bool,
) -> float:
    score = 0.0
    tool_id = str(env.get("tool_id") or "").strip().lower()
    if payload_ok:
        score += 3.0
    if tool_id in _DEDICATED_PROBERS:
        score += 3.0
    elif tool_id in {"curl_http_probe", "httpx_probe", "sqlmap_safe_probe"}:
        score += 0.5
    if str(env.get("status") or "").strip().lower() not in {"success", "completed", "ok"}:
        score -= 2.0
    target = _envelope_target(env).lower()
    if target and any(hint and hint in target for hint in spec["url_hint"]):
        score += 1.5
    if listing_page:
        score -= 4.0
    return score


def collect_signal_candidates(events: Iterable[Any]) -> tuple[dict[str, Any], ...]:
    """Readback candidates (never confirmations) for Evidence Judge to rule on."""

    refresh_evidence_signal_registry()
    envelopes = _collect_tool_envelopes(events)
    specs = list(_SIGNAL_PATTERNS) + list(_approved_specs())
    specs_by_signal = {spec["signal"]: spec for spec in specs}
    payload_required = _classes.payload_required_classes()
    markers = _VERDICT_MARKERS
    best: dict[str, tuple[float, dict[str, Any], str, list[str], str, str]] = {}

    def _consider(
        spec: dict[str, Any],
        env: dict[str, Any],
        refs: list[str],
        via: str,
        detail: str,
        score: float,
    ) -> None:
        current = best.get(spec["signal"])
        if current is not None and current[0] >= score:
            return
        best[spec["signal"]] = (
            score,
            env,
            via,
            refs,
            detail,
            _poc_command(env, _envelope_target(env)),
        )

    for env in envelopes:
        refs = _evidence_ids(env)
        if not refs:
            continue
        request_text = _request_text(env)
        request_low = request_text.lower()
        gate_text = (str(env.get("summary") or "") + "\n" + request_low).lower()
        artifact_blob = ""
        if any(hint in gate_text for hint in _MODULE_KEYWORD_HINTS):
            artifact_parts: list[str] = []
            for artifact in (env.get("artifact_refs") or ())[:_ARTIFACT_MAX_FILES]:
                if isinstance(artifact, dict) and artifact.get("artifact_uri"):
                    artifact_parts.append(_artifact_stdout(str(artifact["artifact_uri"])))
            artifact_blob = "\n".join(artifact_parts)
        scoped = dict(env)
        scoped["_artifact_blob"] = artifact_blob
        response = _response_text(scoped)
        if not response.strip():
            continue
        response_low = response.lower()
        listing_page = _is_listing_page(response_low)
        payload_ok = _carries_payload(env, request_low)
        for spec in specs:
            if not spec["patterns"]:
                continue
            matched = next(
                (pattern.pattern for pattern in spec["patterns"] if pattern.search(response_low)),
                "",
            )
            if not matched:
                continue
            if listing_page and spec["signal"] != "autoindex":
                continue
            requires_payload = bool(spec.get("payload_required", spec["signal"] in payload_required))
            if requires_payload and not payload_ok:
                continue
            _consider(
                spec,
                env,
                refs,
                "readback",
                matched,
                _envelope_quality(spec, env, payload_ok=payload_ok, listing_page=listing_page),
            )
        response_upper = response.upper()
        for marker, signal in markers.items():
            if signal is None or marker not in response_upper:
                continue
            spec = specs_by_signal.get(signal)
            if spec is not None:
                _consider(spec, env, refs, "verdict-marker", marker, 100.0)

    candidates: list[dict[str, Any]] = []
    for signal, (_score, env, via, refs, detail, command) in best.items():
        spec = specs_by_signal.get(signal)
        if spec is None:
            continue
        target = ""
        for url in _http_urls(env):
            if any(hint and hint in url.lower() for hint in spec["url_hint"]):
                target = url
                break
        if not target:
            target = _envelope_target(env)
        candidates.append(
            {
                "finding_id": f"evidence_signal:{signal}",
                "title": spec["title"],
                "category": spec["category"],
                "category_label": spec["category"],
                "cwe": spec["cwe"],
                "risk_level": spec["risk_level"],
                "risk_label": spec["risk_level"],
                "target": target,
                "param": spec["param"],
                "method": spec["method"],
                "description": (
                    f"{_ZH_SIGNAL_PREFIX}（{_signal_label(signal)}）"
                    f"{_ZH_SIGNAL_SUFFIX}{', '.join(refs[:5])}。"
                ),
                "impact": spec["impact"],
                "poc": _bounded(command, 360),
                "repro": _bounded(command, 360),
                "test_tool": _ZH_TEST_TOOL,
                "test_command": _bounded(command, 360),
                "remediation": spec["remediation"],
                "evidence_refs": refs[:8],
                "artifact_uris": [str(a) for a in (env.get("artifact_refs") or ())[:4]],
                "evidence_notes": [f"{_ZH_NOTE} {_signal_label(signal)} ({via}: {detail})"],
                "evidence_targets": [target] if target else [],
                "evidence_methods": [spec["method"]],
                # Candidate, not proof: the evidence pipeline owns confirmation.
                "verified": False,
                "status": "candidate",
                "candidate_reason": "deterministic_readback_pending_evidence_judge",
                "promotion": "evidence_judge",
                "readback": detail,
                "proof_refs": [],
                "signal": signal,
            }
        )
    return tuple(candidates)


def collect_signal_findings(events: Iterable[Any]) -> tuple[dict[str, Any], ...]:
    """Backward-compatible alias: this layer only ever returns candidates."""

    return collect_signal_candidates(events)


def _signal_label(signal: str) -> str:
    return str(signal).replace("_", " ")


def _bounded(value: Any, limit: int) -> str:
    text = str(value or "").strip()
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 12)].rstrip() + " ...[truncated]"


def merge_signal_candidates(
    model_candidates: Iterable[dict[str, Any]],
    signal_candidates: Iterable[dict[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Append readback candidates whose module is not already covered.

    Only *candidates* are merged.  A readback hit never enters the confirmed
    set by itself; :func:`promote_candidates_with_accepted_evidence` moves a
    candidate up when Evidence Judge accepted its evidence reference.
    """

    covered = {
        _module_key(str(row.get("finding_id") or row.get("title") or ""))
        for row in model_candidates
    }
    merged: list[dict[str, Any]] = list(model_candidates)
    for candidate in signal_candidates:
        key = _module_key(str(candidate.get("signal") or candidate.get("finding_id") or ""))
        if not key or key in covered:
            continue
        covered.add(key)
        merged.append({**candidate, "status": "candidate"})
    return tuple(merged)


def merge_signal_findings(
    model_findings: Iterable[dict[str, Any]],
    signal_findings: Iterable[dict[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Backward-compatible alias (see :func:`merge_signal_candidates`)."""

    return merge_signal_candidates(model_findings, signal_findings)


def promote_candidates_with_accepted_evidence(
    candidates: Iterable[dict[str, Any]],
    accepted_evidence_ids: Iterable[str],
) -> tuple[tuple[dict[str, Any], ...], tuple[dict[str, Any], ...]]:
    """Split readback candidates into (confirmed, still-candidate).

    A candidate is promoted only when Evidence Judge accepted one of the very
    evidence references it carries.  No marker, table or pattern can promote
    itself -- that is the invariant this module exists to keep.
    """

    accepted = {str(item).strip() for item in accepted_evidence_ids if str(item).strip()}
    confirmed: list[dict[str, Any]] = []
    remaining: list[dict[str, Any]] = []
    for candidate in candidates:
        refs = {str(ref).strip() for ref in (candidate.get("evidence_refs") or ())}
        if accepted and refs & accepted:
            confirmed.append(
                {
                    **candidate,
                    "verified": True,
                    "status": "confirmed",
                    "provenance_label": "证据判定接受（evidence judge）",
                    "proof_refs": [
                        f"evidence_signal:{candidate.get('signal')}",
                        *sorted(refs & accepted),
                    ],
                    "promoted_by": "evidence_judge",
                }
            )
        else:
            remaining.append(
                {
                    **candidate,
                    "candidate_reason": "readback_without_accepted_evidence",
                }
            )
    return tuple(confirmed), tuple(remaining)


def _collect_tool_envelopes(events: Iterable[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for event in events:
        payload = getattr(event, "payload", None)
        if isinstance(payload, dict):
            pass
        elif isinstance(event, dict):
            payload = event.get("payload") if isinstance(event.get("payload"), dict) else event
        else:
            continue
        envelopes = payload.get("tool_result_envelopes") or ()
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        if isinstance(envelopes, list):
            for env in envelopes:
                if isinstance(env, dict):
                    rows.append(env)
        for env in metadata.get("tool_result_envelopes") or ():
            if isinstance(env, dict):
                rows.append(env)
    return rows


def _evidence_ids(env: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for ref in env.get("evidence_refs") or ():
        if isinstance(ref, dict) and ref.get("evidence_id"):
            refs.append(str(ref["evidence_id"]))
        elif isinstance(ref, str) and ref.strip():
            refs.append(ref.strip())
    return refs


def _module_key(value: str) -> str:
    t = str(value or "").lower().replace("_", "-")
    all_rules = (
        (("sqli", "blind"), "sqli_blind"),
        (("xss", "stored"), "xss_stored"),
        (("xss", "reflect"), "xss_reflected"),
        (("xss", "echo"), "xss_reflected"),
        (("jwt", "none"), "jwt_none"),
    )
    any_rules = (
        (("sqli",), "sqli"),
        (("xss-s",), "xss_stored"),
        (("xss-r",), "xss_reflected"),
        (("xss-d",), "dom_xss"),
        (("dom",), "dom_xss"),
        (("xss",), "xss_reflected"),
        (("command", "cmdi", "rce", "exec"), "command_injection"),
        (("csrf",), "csrf"),
        (("lfi", "-fi", "/fi", "file-inclusion", "path-traversal", "traversal"), "path_traversal"),
        (("upload",), "file_upload"),
        (("brute",), "brute"),
        (("csp",), "csp"),
        (("phpinfo",), "phpinfo"),
        (("weak-session", "weak-id", "weak_id"), "weak_session"),
        (("captcha",), "captcha"),
        (("ssti", "template"), "ssti"),
        (("xxe", "xml-entity"), "xxe"),
        (("ssrf", "server-side-request"), "ssrf"),
        (("idor", "bola"), "idor"),
        (("open-redirect", "redirect"), "open_redirect"),
        (("config", "backup"), "config_backup"),
        (("autoindex", "directory"), "autoindex"),
        (("javascript",), "javascript_src"),
        (("setup",), "setup_unauth"),
        (("credential", "default-cred", "login"), "default_credentials"),
    )
    for tokens, key in all_rules:
        if all(token in t for token in tokens):
            return key
    for tokens, key in any_rules:
        if any(token in t for token in tokens):
            return key
    return ""


# --------------------------------------------------------------------------
# Operator/model-approved extra classes (configs/probe-specs.yaml).  They feed
# the same readback table so an approved class behaves like a built-in one --
# still as a candidate.
# --------------------------------------------------------------------------

_VERDICT_MARKERS: dict[str, str | None] = dict(_classes.verdict_markers())
_VERDICT_MARKERS.setdefault("NOT_PRESENT", None)
_BASE_VERDICT_MARKERS = dict(_VERDICT_MARKERS)
_APPROVED_SPECS: tuple[dict[str, Any], ...] = ()
_APPROVED_STAMP: tuple[int, int] | None = None


def _approved_specs() -> tuple[dict[str, Any], ...]:
    return _APPROVED_SPECS


def refresh_evidence_signal_registry(*, force: bool = False) -> tuple[dict[str, Any], ...]:
    """Fold approved probe specs (configs/probe-specs.yaml) into the table."""

    global _APPROVED_SPECS, _APPROVED_STAMP, _VERDICT_MARKERS
    try:
        from .probe_spec_registry import PROBE_SPECS_PATH, load_probe_specs  # noqa: PLC0415

        stat = PROBE_SPECS_PATH.stat()
        stamp = (int(stat.st_mtime_ns), int(stat.st_size))
    except Exception:  # noqa: BLE001 - missing file simply means "no custom specs"
        _APPROVED_SPECS = ()
        return _SIGNAL_PATTERNS
    if not force and stamp == _APPROVED_STAMP:
        return _SIGNAL_PATTERNS + _APPROVED_SPECS
    rows: list[dict[str, Any]] = []
    markers = dict(_BASE_VERDICT_MARKERS)
    try:
        for cls, spec in load_probe_specs().items():
            if cls in _classes.load_completion_classes():
                continue
            markers.setdefault(f"{cls.upper()}_CONFIRMED", cls)
            for marker in spec.get("verdict_markers") or ():
                markers.setdefault(str(marker), cls)
            patterns = tuple(
                re.compile(str(pattern), re.I)
                for pattern in (spec.get("raw_patterns") or ())
                if str(pattern).strip()
            )
            rows.append(
                {
                    "signal": cls,
                    "patterns": patterns,
                    "url_hint": tuple(str(item) for item in (spec.get("url_hint") or ())),
                    "category": str(spec.get("category") or cls),
                    "cwe": str(spec.get("cwe") or ""),
                    "risk_level": str(spec.get("risk_level") or "medium"),
                    "param": str(spec.get("param") or ""),
                    "method": str(spec.get("method") or "GET"),
                    "title": str(spec.get("title") or cls),
                    "impact": str(spec.get("impact") or ""),
                    "remediation": str(spec.get("remediation") or ""),
                    "payload_required": bool(spec.get("payload_required", True)),
                }
            )
    except Exception:  # noqa: BLE001 - approved specs are best-effort
        rows = []
    _VERDICT_MARKERS = markers
    _APPROVED_SPECS = tuple(rows)
    _APPROVED_STAMP = stamp
    return _SIGNAL_PATTERNS + _APPROVED_SPECS


def _extend_registry_from_approved_specs() -> None:
    """Backward-compatible alias for callers and older tests."""

    refresh_evidence_signal_registry()
