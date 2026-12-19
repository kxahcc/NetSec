"""Web/MCP integration helpers and CVE enrichment projections."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
import urllib.request
from uuid import uuid4
from .agent_context_service import (
    _latest_operator_intake_event,
    _operator_intake_plan_from_event,
)
from .agent_runtime import (
    AgentRuntimeTask,
)
from .store import (
    ControlPlaneStore,
)


def _interaction_public_host(public_base_url: str, bind_host: str) -> str:
    """Resolve the host targets should use for OOB callbacks.

    Prefer the public URL host; otherwise fall back to a routable bind host
    (0.0.0.0 means 'any' and cannot be embedded in a payload)."""
    try:
        from urllib.parse import urlsplit

        if public_base_url:
            host = urlsplit(public_base_url).hostname
            if host:
                return host
    except Exception:  # noqa: BLE001 - fall back to bind host
        pass
    if bind_host not in {"0.0.0.0", "::", "localhost", "127.0.0.1"}:
        return bind_host
    try:
        import socket

        return socket.gethostbyname(socket.gethostname())
    except Exception:  # noqa: BLE001 - last resort loopback
        return "127.0.0.1"


def _post_json_urllib(
    url: str, payload: dict[str, Any], *, timeout: float = 90.0
) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _normalize_external_mcp_tool_arguments(
    tool_schema: Any,
    arguments: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    """Normalize MCP tool arguments so agent misuse gets a repair hint
    instead of a cryptic remote -32602 error.

    Returns ``(error, normalized_arguments)``.  Normalization maps common
    aliases onto the schema's declared parameter names and strips unknown
    keys (MCP servers commonly reject them with ``additionalProperties:
    false``); the caller then invokes the tool with the normalized arguments.
    """
    aliases = {
        "cveId": ("cve_id", "cve"),
        "keyword": ("component", "product", "query"),
        "package": ("component", "product"),
        "product": ("component", "keyword"),
    }
    schema = getattr(tool_schema, "input_schema", None) or {}
    properties = {}
    required: tuple[str, ...] = ()
    if isinstance(schema, dict):
        props = schema.get("properties")
        if isinstance(props, dict):
            properties = {str(k): v for k, v in props.items()}
        req = schema.get("required")
        if isinstance(req, (list, tuple)):
            required = tuple(str(item) for item in req)
    normalized: dict[str, Any] = {}
    for key, value in (arguments or {}).items():
        key_s = str(key)
        if key_s in properties:
            normalized[key_s] = value
            continue
        mapped = False
        for canonical, alias_keys in aliases.items():
            if key_s in alias_keys and canonical in properties:
                normalized.setdefault(canonical, value)
                mapped = True
                break
        if not mapped:
            # Drop keys the schema does not declare (e.g. an agent habit of
            # adding version alongside product); they only trigger -32602.
            continue
    missing = [item for item in required if item not in normalized]
    if missing:
        example = ", ".join(f'"{item}": "<{item}>"' for item in required)
        return (
            "missing required arguments: "
            + ", ".join(missing)
            + "; correct example: {"
            + example
            + "}",
            normalized,
        )
    return "", normalized


def _browser_session_matches_url(session: Any, url: str) -> bool:
    """Match a solved browser session to a request URL (same host)."""

    from urllib.parse import urlparse

    try:
        session_host = (
            urlparse(str(session.target or "")).hostname or str(session.target or "")
        ).lower()
        request_host = (urlparse(url).hostname or "").lower()
    except ValueError:
        session_host = str(session.target or "").lower()
        request_host = str(url or "").lower()
    if request_host and session_host and request_host == session_host:
        return True
    normalized = str(session.target or "").rstrip("/")
    return bool(normalized) and (url == normalized or url.startswith(normalized + "/"))


def _merge_browser_session_headers(
    store: Any,
    engagement_id: str,
    url: str,
    base_headers: dict[str, str],
) -> dict[str, str]:
    """Merge cookies/headers from a solved browser session for the same host.

    Channel reuse: once ``browser_challenge_solve`` has passed a WAF/JS
    challenge and stored cookies for a target, replay/intruder requests to the
    same host reuse that solved state instead of being blocked again.
    """

    headers = dict(base_headers or {})
    if headers.get("cookie") or headers.get("Cookie"):
        return headers
    from .browser_sessions import authenticated_session_is_fresh

    candidates = [
        session
        for session in store.list(engagement_id)
        if session.cookies
        and _browser_session_matches_url(session, url)
        and (
            session.challenge_solved
            or (session.authenticated and authenticated_session_is_fresh(session))
        )
    ]
    candidates.sort(
        key=lambda session: (
            bool(session.authenticated) and authenticated_session_is_fresh(session),
            bool(session.challenge_solved),
            getattr(session, "last_verified_at", None)
            or getattr(session, "updated_at", None)
            or getattr(session, "created_at", None),
        ),
        reverse=True,
    )
    for session in candidates:
        merged = {**dict(session.headers or {}), **headers}
        cookie_value = "; ".join(
            f"{name}={value}" for name, value in dict(session.cookies or {}).items()
        )
        if cookie_value:
            merged["Cookie"] = cookie_value
        return merged
    return headers


def _validate_external_mcp_tool_arguments(
    schema: Any, arguments: dict[str, Any]
) -> str:
    """Validate required JSON-Schema fields, accepting separator-insensitive aliases.

    Returns an error message naming the first missing required field, or an
    empty string when every required field is satisfied (exact key, snake_case,
    camelCase or kebab-case are all normalized to the same comparison key).
    """

    def _norm(key: str) -> str:
        return re.sub(r"[^a-z0-9]", "", str(key).lower())

    input_schema = getattr(schema, "input_schema", None) or schema
    if not isinstance(input_schema, dict):
        return ""
    properties = input_schema.get("properties")
    if not isinstance(properties, dict):
        return ""
    required = input_schema.get("required")
    if not isinstance(required, list):
        return ""
    normalized_args = {_norm(str(key)): True for key in (arguments or {})}
    for field in required:
        name = str(field)
        if _norm(name) not in normalized_args:
            return f"missing required argument: {name}"
    return ""


def _cve_candidates_from_mcp_payload(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract CVE candidates from an external MCP tool-call response.

    The connector returns an MCP result envelope whose text content carries the
    NVD/OSV/GHSA payload; we only promote CVE identifiers (never free text) so
    candidates stay auditable and version-neutral until evidence binds them.
    """

    text_parts: list[str] = []
    result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
    content = result.get("content") if isinstance(result.get("content"), list) else []
    for item in content:
        if isinstance(item, dict) and str(item.get("type") or "") == "text":
            text_parts.append(str(item.get("text") or ""))
    raw = "\n".join(text_parts) or str(payload.get("response_preview") or "")
    if not raw:
        return []
    import json as _json
    import re

    parsed_records: list[dict[str, Any]] = []
    for part in text_parts:
        try:
            decoded = _json.loads(part)
        except (ValueError, TypeError):
            continue
        if isinstance(decoded, dict):
            cves = decoded.get("cves")
            if isinstance(cves, list):
                parsed_records.extend(item for item in cves if isinstance(item, dict))
    if parsed_records:
        candidates: list[dict[str, Any]] = []
        for record in parsed_records:
            cve_id = str(record.get("id") or "")
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id, flags=re.IGNORECASE):
                continue
            severity = str(
                record.get("cvssV3Severity") or record.get("severity") or ""
            ).upper()
            if not severity:
                score = record.get("cvssV3Score")
                if score is None:
                    score = record.get("cvssV2Score")
                try:
                    numeric = float(score)
                except (TypeError, ValueError):
                    numeric = 0.0
                if numeric <= 0.0:
                    severity = "UNKNOWN"
                else:
                    severity = next(
                        (
                            label
                            for threshold, label in (
                                (9.0, "CRITICAL"),
                                (7.0, "HIGH"),
                                (4.0, "MEDIUM"),
                            )
                            if numeric >= threshold
                        ),
                        "LOW",
                    )
            candidates.append(
                {
                    "cve_id": cve_id.upper(),
                    "severity": severity,
                    "summary": str(record.get("description") or "")[:900] or raw[:900],
                    "source": "cve_mcp",
                    "confidence": "low",
                }
            )
        return candidates
    cve_ids = list(
        dict.fromkeys(re.findall(r"CVE-\d{4}-\d{4,}", raw, flags=re.IGNORECASE))
    )
    return [
        {
            "cve_id": cve_id.upper(),
            "severity": "unknown",
            "summary": raw[:900],
            "source": "cve_mcp",
            "confidence": "low",
        }
        for cve_id in cve_ids
    ]


def _write_cve_enrichment_artifact(
    engagement_id: str, results: list[dict[str, Any]]
) -> str:
    run_dir = (
        Path("artifacts/runs") / f"aw-cve-enrichment-{engagement_id}-{uuid4().hex[:12]}"
    )
    evidence_dir = run_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    artifact = evidence_dir / "000001.cve_enrichment.stdout.json"
    artifact.write_text(
        json.dumps(
            {"engagement_id": engagement_id, "results": results},
            ensure_ascii=False,
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )
    return artifact.as_posix()


def _runtime_task_knowledge_enabled(
    store: ControlPlaneStore,
    task: AgentRuntimeTask,
    *,
    default: bool,
) -> bool:
    """Resolve whether a runtime task should load Knowledge into context.

    Explicit per-task metadata wins; otherwise the latest operator intake
    plan intent is honored; finally the Agent runtime default applies.  The
    lookup is best-effort so a malformed/absent plan never crashes assembly.
    """

    if "knowledge_enabled" in task.metadata:
        return bool(task.metadata.get("knowledge_enabled"))
    try:
        latest_plan = _operator_intake_plan_from_event(
            _latest_operator_intake_event(store.list_events(task.engagement_id))
        )
        if (
            latest_plan is not None
            and latest_plan.runtime_config.knowledge_default == "disabled"
        ):
            return False
    except Exception:  # noqa: BLE001 - context assembly must never fail on intent lookup.
        pass
    return bool(default)
