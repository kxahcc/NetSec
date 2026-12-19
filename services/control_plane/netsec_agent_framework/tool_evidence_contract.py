"""Normalize native tool payloads into target-bound typed evidence facts."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlparse


_CONTENT_KEYS = (
    "text",
    "body",
    "content",
    "stdout",
    "output",
    "result_preview",
    "response_preview",
    "summary",
)
_FILE_SUFFIXES = (
    ".bak",
    ".backup",
    ".conf",
    ".config",
    ".dist",
    ".env",
    ".ini",
    ".json",
    ".key",
    ".log",
    ".old",
    ".pem",
    ".sql",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
)


def _bounded(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _target(*values: Any) -> str:
    for value in values:
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _bool_flag(payload: Mapping[str, Any], *names: str) -> bool:
    for name in names:
        value = payload.get(name)
        if value is True:
            return True
        if str(value or "").strip().lower() in {"true", "yes", "1", "success", "completed"}:
            return True
    return False


def _non_negative_int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _verified_identifier_sequence(payload: Mapping[str, Any]) -> list[str]:
    raw = payload.get("session_identifier_sequence")
    if raw in (None, "", (), [], {}):
        raw = payload.get("session_ids")
    if isinstance(raw, Mapping):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return []
    values: list[str] = []
    for item in raw[:16]:
        if isinstance(item, Mapping):
            item = (
                item.get("identifier")
                or item.get("session_id")
                or item.get("id")
                or item.get("value")
            )
        value = _bounded(item, 240)
        if value:
            values.append(value)
    if len(set(values)) < 2:
        return []
    relation = str(
        payload.get("session_identifier_sequence_relation")
        or payload.get("identifier_sequence_relation")
        or ""
    ).casefold()
    verified = _bool_flag(
        payload,
        "session_identifier_sequence_verified",
        "identifier_sequence_verified",
    )
    numeric = [int(value) for value in values if re.fullmatch(r"[0-9]{1,32}", value)]
    numeric_predictable = False
    if len(numeric) == len(values) and len(numeric) >= 2:
        deltas = [right - left for left, right in zip(numeric, numeric[1:])]
        numeric_predictable = bool(deltas) and len(set(deltas)) == 1 and deltas[0] != 0
    relation_verified = any(
        marker in relation
        for marker in (
            "sequential",
            "monotonic",
            "increment",
            "decrement",
            "predictable",
            "correlated",
            "static",
        )
    )
    return values if verified or numeric_predictable or relation_verified else []


def _structured_sqli_signal(payload: Mapping[str, Any]) -> bool:
    for name in ("injection_detected", "injectable", "vulnerable", "is_vulnerable"):
        if payload.get(name) is True:
            return True
    for key in ("findings", "vulnerabilities", "results"):
        rows = payload.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows[:32]:
            if not isinstance(row, Mapping):
                continue
            classes = " ".join(
                str(row.get(name) or "")
                for name in ("class", "claim_class", "category", "type", "title")
            ).casefold()
            if any(token in classes for token in ("sql", "sqli", "injection")):
                return True
    return False


def _file_like_http_resource(value: Any) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    parsed = urlparse(text)
    path = (parsed.path or text).casefold()
    return (
        any(path.endswith(suffix) for suffix in _FILE_SUFFIXES)
        or "/config/" in path
        or "/.git/" in path
    )


def _payload_text(payload: Mapping[str, Any]) -> str:
    for key in _CONTENT_KEYS:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value
        if isinstance(value, (Mapping, list, tuple)):
            encoded = json.dumps(value, ensure_ascii=False, default=str)
            if encoded.strip() not in {"{}", "[]"}:
                return encoded
    json_value = payload.get("json_value")
    if json_value not in (None, "", {}, []):
        return json.dumps(json_value, ensure_ascii=False, default=str)
    matches = payload.get("matches")
    if isinstance(matches, list) and matches:
        return json.dumps(matches, ensure_ascii=False, default=str)
    # Tool-runtime wrappers commonly return ``{"resource": {...}}`` or
    # ``{"result": {...}}`` rather than promoting the content to the top level.
    # Inspect these envelopes so a real governed resource read is not mistaken
    # for an empty read merely because of the transport wrapper.
    for key in ("resource", "result", "data", "prompt"):
        nested = payload.get(key)
        if not isinstance(nested, Mapping):
            continue
        text = _payload_text(nested)
        if text.strip():
            return text
    return ""


def _http_body_text(payload: Mapping[str, Any]) -> str:
    """Return HTTP response bytes without treating headers as disclosed content."""

    text = _payload_text(payload)
    if not text:
        return ""
    header, separator, body = text.partition("\r\n\r\n")
    if not separator:
        header, separator, body = text.partition("\n\n")
    if not separator or not header.lstrip().upper().startswith("HTTP/"):
        return text
    content_length = ""
    for line in header.splitlines():
        if line.casefold().startswith("content-length:"):
            content_length = line.split(":", 1)[1].strip()
            break
    if content_length == "0" and not body.strip():
        return ""
    return body


def normalize_tool_typed_evidence_facts(
    *,
    tool_id: str,
    payload: Mapping[str, Any] | None,
    request_arguments: Mapping[str, Any] | None,
    evidence_refs: Iterable[Any],
    target_binding: Mapping[str, Any] | None = None,
    tool_status: str = "",
) -> tuple[dict[str, Any], ...]:
    """Return only structured, target-bound facts supported by the payload.

    Native adapters are the authority for interpretation. The Host Agent only
    consumes the resulting facts; it must not infer them again from prose.
    """

    payload = payload if isinstance(payload, Mapping) else {}
    arguments = request_arguments if isinstance(request_arguments, Mapping) else {}
    binding = target_binding if isinstance(target_binding, Mapping) else {}
    refs = tuple(str(item).strip() for item in evidence_refs if str(item).strip())
    if not refs:
        return ()
    nested_requests = [
        value
        for value in (
            arguments.get("baseline"),
            arguments.get("change"),
            arguments.get("post_change_readback"),
            arguments.get("rollback"),
            arguments.get("readback"),
        )
        if isinstance(value, Mapping)
    ]
    target = _target(
        arguments.get("url"),
        arguments.get("target"),
        *(value.get("url") or value.get("target") for value in nested_requests),
        payload.get("final_url"),
        payload.get("url"),
        payload.get("callback_url"),
        binding.get("url"),
        binding.get("host"),
        binding.get("ip"),
    )
    rows: list[dict[str, Any]] = []

    def add(
        kind: str,
        summary: str,
        *,
        fact_target: str | None = None,
        resource_kind: str = "",
        resource_id: str = "",
        label: str = "",
        data_class: str = "",
    ) -> None:
        row = {
            "kind": kind,
            "target": _target(fact_target, target),
            "summary": _bounded(summary, 360),
            "evidence_refs": list(refs[:8]),
        }
        for key, value in (
            ("resource_kind", resource_kind),
            ("resource_id", resource_id),
            ("label", label),
            ("data_class", data_class),
        ):
            if str(value or "").strip():
                row[key] = _bounded(value, 240)
        if row["target"] and row["summary"]:
            rows.append(row)

    explicit = payload.get("typed_evidence_facts")
    if isinstance(explicit, list):
        for raw in explicit[:24]:
            if not isinstance(raw, Mapping):
                continue
            kind = _bounded(raw.get("kind"), 120).lower()
            target_value = _target(raw.get("target"), raw.get("endpoint"), target)
            summary = _bounded(raw.get("summary") or raw.get("description"), 360)
            if not kind or not target_value or not summary:
                continue
            row = {
                "kind": kind,
                "target": target_value,
                "summary": summary,
                "evidence_refs": list(
                    tuple(str(item) for item in raw.get("evidence_refs") or refs if str(item))[:8]
                ),
            }
            for key in ("resource_kind", "resource_id", "external_id", "label", "data_class"):
                value = raw.get(key)
                if str(value or "").strip():
                    row[key] = _bounded(value, 240)
            rows.append(row)

    if tool_id == "browser_verify" and _bool_flag(payload, "execution_observed"):
        add(
            "browser_execution",
            "Browser execution assertion was satisfied at the observed client-side sink.",
        )
    observed_text = "\n".join(
        (
            _payload_text(payload),
            str(payload.get("headers") or ""),
        )
    )
    if re.search(
        r"content-security-policy|script-src\s+[^;\r\n]+|script-src\s*'self'",
        observed_text,
        re.I,
    ):
        add(
            "csp_policy_observation",
            "The target response exposed a Content-Security-Policy script boundary.",
        )
    if tool_id == "browser_verify" and _bool_flag(
        payload,
        "session_cookie_script_access",
    ):
        script_names = [
            _bounded(name, 120)
            for name in payload.get("session_cookie_script_names") or ()
            if _bounded(name, 120)
        ]
        add(
            "session_cookie_script_access",
            "Page JavaScript read the target session cookie"
            + (f" {', '.join(script_names[:8])}" if script_names else ""),
            resource_kind="session",
            resource_id=",".join(script_names[:8]),
        )
    if tool_id == "http_replay_workflow" and _bool_flag(
        payload,
        "session_replay_success",
    ):
        add(
            "session_replay_success",
            "An independent HTTP client replayed the target session and received authenticated content.",
            resource_kind="session",
            resource_id=_bounded(payload.get("session_id"), 240),
        )
    identifier_sequence = _verified_identifier_sequence(payload)
    if identifier_sequence:
        add(
            "session_identifier_sequence_observation",
            "The target issued session identifiers whose observed sequence was explicitly verified as predictable.",
            resource_kind="session",
            resource_id=",".join(identifier_sequence[:4]),
        )
    if tool_id == "web_login_form":
        outcome = str(payload.get("outcome") or "").strip().lower()
        session_id = _bounded(payload.get("session_id"), 240)
        if outcome in {"success", "established", "authenticated"} and session_id:
            add(
                "credential_accepted",
                "The target accepted the submitted credential and established a session.",
                resource_kind="session",
                resource_id=session_id,
                label="authenticated browser session",
            )
            add(
                "authenticated_session",
                "A target-bound authenticated browser session is available for replay.",
                resource_kind="session",
                resource_id=session_id,
            )
    if tool_id == "http_state_change_workflow":
        changed = _bool_flag(payload, "change_verified")
        readback = _bool_flag(payload, "post_change_readback_verified", "readback_verified")
        restored = _bool_flag(payload, "rollback_verified", "restored_to_baseline")
        if changed and readback:
            add(
                "state_change_readback",
                "A target-side state change was independently read back.",
                resource_kind="state_object",
                resource_id=_target(arguments.get("change", {}).get("url") if isinstance(arguments.get("change"), Mapping) else ""),
            )
        cross_site_verified = _bool_flag(
            payload,
            "cross_site_verified",
            "csrf_verified",
            "same_site_cross_request_verified",
        )
        if changed and readback and restored and cross_site_verified:
            add(
                "csrf_state_change",
                "A cross-site state transition completed with the victim session, was read back, and was restored.",
                resource_kind="state_object",
                resource_id=_target(arguments.get("change", {}).get("url") if isinstance(arguments.get("change"), Mapping) else ""),
            )
        effect_probe = payload.get("effect_probe")
        if isinstance(effect_probe, Mapping) and bool(effect_probe.get("verified")):
            effect_tool_id = str(effect_probe.get("tool_id") or "").strip()
            effect_arguments = (
                effect_probe.get("arguments")
                if isinstance(effect_probe.get("arguments"), Mapping)
                else {}
            )
            effect_payload = (
                effect_probe.get("payload")
                if isinstance(effect_probe.get("payload"), Mapping)
                else {}
            )
            for nested_key in ("result", "data"):
                nested_payload = effect_payload.get(nested_key)
                if isinstance(nested_payload, Mapping):
                    effect_payload = {**effect_payload, **nested_payload}
            effect_target = _target(
                effect_arguments.get("url"),
                effect_arguments.get("target"),
                target,
            )
            if (
                effect_tool_id == "browser_verify"
                and _bool_flag(effect_payload, "execution_observed")
            ):
                add(
                    "browser_execution",
                    "Browser execution was observed before transaction rollback.",
                    fact_target=effect_target,
                )
            elif effect_tool_id == "interaction_poll":
                records = effect_payload.get("records")
                if isinstance(records, list) and records:
                    add(
                        "callback_received",
                        "An out-of-band callback was observed before transaction rollback.",
                        fact_target=effect_target,
                    )
    attempted_count = _non_negative_int(payload.get("attempted_count"))
    matched_count = _non_negative_int(payload.get("matched_count"))
    explicit_ready = payload.get("evidence_ready")
    discriminating = (
        bool(explicit_ready)
        if explicit_ready is not None
        else 0 < matched_count < max(1, attempted_count)
    )
    if tool_id == "http_intruder" and matched_count > 0 and discriminating:
        add(
            "http_differential",
            "At least one payload produced a matched control/payload response difference.",
        )
    if tool_id == "http_intruder":
        try:
            attempted = attempted_count
        except (TypeError, ValueError):
            attempted = 0
        insertion = str(
            payload.get("insertion_point") or arguments.get("insertion_point") or ""
        ).casefold()
        credential_shaped = any(
            token in insertion
            for token in ("user", "login", "password", "passwd", "credential")
        )
        if attempted >= 5:
            add(
                "bounded_repetition_observation",
                f"A bounded sequence of {attempted} repeated authentication-shaped requests was executed.",
            )
            if not bool(payload.get("throttle_observed")):
                add(
                    "rate_limit_absence",
                    "The bounded repetition sequence produced no 423/429 throttle or lockout response.",
                )
            if (
                credential_shaped
                and matched_count > 0
                and discriminating
                and not bool(payload.get("throttle_observed"))
            ):
                add(
                    "credential_validity_oracle",
                    "Credential-shaped repetitions produced distinguishable responses without observed throttling.",
                )
                if bool(payload.get("known_valid_payload_matched")):
                    add(
                        "credential_accepted",
                        "The already-known positive credential produced the valid response control.",
                    )
    if tool_id == "http_replay_workflow" and _bool_flag(payload, "evidence_ready"):
        add(
            "http_differential",
            "Replay workflow observed a structured control/modified response differential.",
        )
    if tool_id == "sqlmap_safe_probe" and _structured_sqli_signal(payload):
        add("sql_injection_signal", "Structured SQL injection evidence was reported.")
    if tool_id == "cve_lookup" and int(payload.get("count") or 0) > 0:
        component = _bounded(payload.get("component"), 160)
        version = _bounded(payload.get("version"), 80)
        add(
            "version_to_vulnerability",
            f"A versioned component {component} {version} has known CVE candidates; this is context until a target effect is proven.",
            resource_kind="dependency",
            resource_id=f"{component}@{version}" if component else "",
            label=component,
        )
    if tool_id in {"interaction_poll", "canary_observe"}:
        records = payload.get("records") if isinstance(payload.get("records"), list) else payload.get("events")
        if isinstance(records, list) and records:
            token = _bounded(payload.get("token") or arguments.get("token"), 160)
            callback_target = _target(
                payload.get("callback_url"),
                payload.get("target"),
                next(
                    (
                        row.get("target") or row.get("url") or row.get("source")
                        for row in records
                        if isinstance(row, Mapping)
                        and (row.get("target") or row.get("url") or row.get("source"))
                    ),
                    "",
                ),
                f"interaction:{token}" if token else "",
            )
            add(
                "callback_received",
                f"Interaction service recorded {len(records)} target-originated callback event(s).",
                fact_target=callback_target,
                resource_kind="callback",
                resource_id=token,
                label="interaction callback token",
            )
    if tool_id == "webshell_probe" and _bool_flag(payload, "success", "command_executed"):
        output = payload.get("stdout") or payload.get("output")
        if str(output or "").strip():
            add("command_output", "A target-bound command primitive returned execution output.")
    resource_payload = payload.get("resource")
    if not isinstance(resource_payload, Mapping):
        resource_payload = {}
    resource_status = str(
        payload.get("status") or resource_payload.get("status") or tool_status
    ).strip().lower()
    resource_uri = _bounded(
        resource_payload.get("resolved_uri")
        or resource_payload.get("uri")
        or payload.get("resolved_uri")
        or payload.get("uri")
        or arguments.get("uri"),
        240,
    )
    resource_text = _payload_text(payload)
    http_body_text = _http_body_text(payload)
    if (
        tool_id == "resource_read"
        and resource_status in {"ok", "success", "completed", "truncated"}
        and resource_text.strip()
    ):
        add(
            "content_readback",
            f"Governed resource read returned {len(resource_text)} character(s) of content.",
            resource_kind="file",
            resource_id=resource_uri,
            label=resource_uri.rsplit("/", 1)[-1] if resource_uri else "resource",
        )
    if (
        tool_id in {"curl_http_probe", "http_replay", "http_replay_workflow"}
        and _file_like_http_resource(target)
        and http_body_text.strip()
        and len(http_body_text.strip()) >= 40
    ):
        add(
            "content_readback",
            f"File-like HTTP resource {target} returned {len(http_body_text)} character(s) of content.",
            resource_kind="file",
            resource_id=target,
            label=urlparse(target).path.rsplit("/", 1)[-1],
        )

    deduped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in rows:
        identity = (row["kind"], row["target"], ",".join(row["evidence_refs"]))
        deduped[identity] = row
    return tuple(deduped.values())


def typed_evidence_fact_signature(facts: Iterable[Mapping[str, Any]]) -> str:
    material = json.dumps(list(facts), ensure_ascii=False, sort_keys=True, default=str)
    return material


__all__ = ["normalize_tool_typed_evidence_facts", "typed_evidence_fact_signature"]
