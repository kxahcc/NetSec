"""Mechanism candidates inferred from observed input semantics.

The rules here describe transport and sink shape, not a target or a fixed
vulnerability matrix.  A candidate becomes coverage debt only when the observed
surface has a concrete reason to exercise that mechanism.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from netsec_v2_contracts.class_names import canonical_class_name
from netsec_v2_contracts.input_semantics import context_only_input_reason


_TEXT_XSS_NAMES = frozenset(
    {"name", "message", "comment", "content", "html", "title", "text", "q", "query", "search"}
)
_PATH_NAMES = frozenset({"page", "file", "path", "template", "include", "doc", "document"})
_REDIRECT_NAMES = frozenset({"url", "uri", "redirect", "next", "return", "returnurl", "callback", "dest", "target"})
_SQL_NAMES = frozenset({"id", "uid", "user_id", "record_id", "search", "filter", "sort"})
_COMMAND_NAMES = frozenset({"ip", "host", "hostname", "cmd", "command", "exec", "execute", "ping"})
_PASSWORD_CHANGE_NAMES = frozenset(
    {"password_new", "password_conf", "new_password", "confirm_password"}
)
_ACCESS_NAMES = frozenset(
    {
        "account_id",
        "group_id",
        "is_admin",
        "owner_id",
        "permission",
        "role",
        "tenant_id",
        "user_id",
    }
)
_TEMPLATE_NAMES = frozenset({"template", "view", "theme", "layout"})
_SESSION_NAMES = frozenset(
    {"auth", "authorization", "cookie", "jwt", "session", "session_id", "sid"}
)
_IDENTITY_NAMES = frozenset({"email", "login", "user", "username"})
_PASSWORD_NAMES = frozenset({"pass", "passwd", "password", "user_password"})

_EVIDENCE_SHAPES = {
    "file_upload": "accepted write + independent readback/execution + verified restoration",
    "xss": "control/payload differential plus browser execution for client-side sinks",
    "path_traversal": "control selector versus traversal selector with file-content readback",
    "open_redirect": "control destination versus external destination response behavior",
    "sqli": "control versus payload response difference and database-backed readback",
    "command_injection": "control versus command payload with target-side stdout/effect",
    "csrf": "tokenless state change, independent readback and verified restoration",
    "ssrf": "server-side fetch of an attacker-chosen destination with independent effect",
    "ssti": "template evaluation differential with target-side computed output",
    "access_control": "second-identity or unauthenticated access differential",
    "session_fixation": "pre-seeded identifier accepted as an established session",
    "weak_session": "predicted session identifier accepted by a protected target view",
    "default_credentials": "target accepts the configured/default credential and establishes a session",
    "auth": "authentication boundary change with a concrete before/after identity effect",
}

_CANDIDATE_TOOLS = {
    "sqli": ("sqlmap_safe_probe", "http_intruder", "http_replay_workflow", "curl_http_probe"),
    "xss": ("browser_verify", "browser_session_observe", "dalfox_xss_scan", "curl_http_probe"),
    "file_upload": ("http_state_change_workflow", "curl_http_probe"),
    "csrf": ("http_state_change_workflow",),
    "path_traversal": ("curl_http_probe", "resource_read"),
    "command_injection": ("curl_http_probe", "kali_bash_exec"),
    "open_redirect": ("curl_http_probe",),
    "auth": ("web_login_form", "http_intruder", "browser_session_create"),
    "default_credentials": ("web_login_form", "http_intruder"),
    "ssrf": ("canary_http_callback", "curl_http_probe", "browser_verify"),
    "ssti": ("curl_http_probe", "http_intruder", "http_replay_workflow"),
    "access_control": ("curl_http_probe", "http_replay_workflow", "browser_verify"),
    "session_fixation": ("browser_session_create", "browser_verify", "curl_http_probe"),
    "weak_session": ("browser_verify", "curl_http_probe", "http_replay_workflow"),
}


def _candidate(unit: Mapping[str, Any], claim_class: str, why: str) -> dict[str, Any]:
    class_name = canonical_class_name(claim_class)
    return {
        "class": class_name,
        "class_basis": "surface_semantics",
        "evidence_shape": _EVIDENCE_SHAPES.get(class_name, "target-bound control and effect evidence"),
        "why": why,
        "unit": {
            "endpoint": str(unit.get("endpoint") or ""),
            "method": str(unit.get("method") or "GET").upper(),
            "location": str(unit.get("location") or "").lower(),
            "name": str(unit.get("name") or ""),
            "declared_type": str(unit.get("declared_type") or ""),
        },
    }


def infer_mechanism_requirements(
    input_points: Iterable[Any],
) -> list[dict[str, Any]]:
    """Return deduplicated, high-confidence mechanism candidates for input units."""

    rows: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    raw_units = [dict(raw) for raw in input_points if isinstance(raw, Mapping)]
    auth_groups: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in raw_units:
        endpoint = str(raw.get("endpoint") or "").strip()
        method = str(raw.get("method") or "GET").strip().upper()
        name = str(raw.get("name") or "").strip().casefold().replace("-", "_")
        declared_type = str(raw.get("declared_type") or "").strip().lower()
        if not endpoint:
            continue
        group = auth_groups.setdefault(
            (endpoint, method),
            {"identity": None, "password": None},
        )
        if name in _IDENTITY_NAMES and group["identity"] is None:
            group["identity"] = raw
        if (declared_type == "password" or name in _PASSWORD_NAMES) and group["password"] is None:
            group["password"] = raw
    for raw in raw_units:
        if not isinstance(raw, Mapping):
            continue
        unit = {
            "endpoint": str(raw.get("endpoint") or "").strip(),
            "method": str(raw.get("method") or "GET").strip().upper(),
            "location": str(raw.get("location") or "").strip().lower(),
            "name": str(raw.get("name") or "").strip(),
            "declared_type": str(raw.get("declared_type") or "").strip().lower(),
            "is_token": bool(raw.get("is_token")),
        }
        if not unit["endpoint"] or not unit["name"] or context_only_input_reason(unit):
            continue
        name = unit["name"].casefold().replace("-", "_")
        declared_type = unit["declared_type"]
        candidates: list[tuple[str, str]] = []
        if declared_type == "file" or "upload" in name:
            candidates.append(("file_upload", "file control can write attacker-selected content"))
        if declared_type == "textarea":
            candidates.append(("xss", "multi-line text sink can persist or reflect markup"))
        if (
            name in _TEXT_XSS_NAMES
            and unit["location"] in {"query", "body_form", "multipart"}
            and declared_type not in {"password", "hidden", "file"}
        ):
            candidates.append(("xss", "text input can reach an HTML or script sink"))
        if name in _PATH_NAMES:
            candidates.append(("path_traversal", "path/file selector can influence server-side resource selection"))
        if name in _TEMPLATE_NAMES:
            candidates.append(("ssti", "template-like input can influence server-side rendering"))
        if name in _REDIRECT_NAMES:
            candidates.append(("open_redirect", "destination-like input can influence redirects"))
            candidates.append(("ssrf", "destination-like input can influence a server-side fetch"))
        if name in _SQL_NAMES and unit["location"] in {"query", "body_form", "json", "path"}:
            candidates.append(("sqli", "database-shaped selector or query input was observed"))
        if name in _COMMAND_NAMES:
            candidates.append(("command_injection", "host/command-shaped input was observed"))
        if name in _PASSWORD_CHANGE_NAMES and unit["method"] in {"GET", "POST", "PUT", "PATCH"}:
            candidates.append(("csrf", "password-change request needs anti-CSRF verification"))
        if name in _ACCESS_NAMES and unit["location"] in {"query", "body_form", "json", "path", "cookie", "header"}:
            candidates.append(("access_control", "identity/authority-shaped input can cross a trust boundary"))
        if unit["location"] in {"cookie", "header"} and name in _SESSION_NAMES:
            candidates.append(("session_fixation", "session identity is carried by an attacker-controllable channel"))
        for claim_class, why in candidates:
            row = _candidate(unit, claim_class, why)
            identity = (
                row["unit"]["endpoint"],
                row["unit"]["method"],
                row["unit"]["location"],
                row["unit"]["name"],
                row["class"],
            )
            rows.setdefault(identity, row)
    for endpoint, method in auth_groups:
        group = auth_groups[(endpoint, method)]
        if not group["identity"] or not group["password"]:
            continue
        unit = group["identity"]
        row = _candidate(
            unit,
            "auth",
            "a username/password form creates an authentication boundary that must be exercised with a session-aware login workflow",
        )
        identity = (
            row["unit"]["endpoint"],
            row["unit"]["method"],
            row["unit"]["location"],
            row["unit"]["name"],
            row["class"],
        )
        rows.setdefault(identity, row)
    return list(rows.values())


def proof_lane_contract(claim_class: str) -> dict[str, Any]:
    """Return capability hints and minimum evidence for one mechanism class."""

    class_name = canonical_class_name(claim_class)
    browser_required = class_name == "xss"
    transaction_required = class_name in {"file_upload", "csrf"}
    return {
        "class": class_name,
        "candidate_tools": list(_CANDIDATE_TOOLS.get(class_name, ())),
        "evidence_shape": _EVIDENCE_SHAPES.get(
            class_name,
            "target-bound control and effect evidence",
        ),
        "browser_execution_required": browser_required,
        "verified_change_readback_rollback_required": transaction_required,
        "generic_http_is_fallback_only": bool(_CANDIDATE_TOOLS.get(class_name)),
    }
