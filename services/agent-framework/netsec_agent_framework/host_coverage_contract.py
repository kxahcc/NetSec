"""Mechanism candidates inferred from observed input semantics.

The rules here describe transport and sink shape, not a target or a fixed
vulnerability matrix.  A candidate becomes coverage debt only when the observed
surface has a concrete reason to exercise that mechanism.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import unquote, urlparse

from netsec_v2_contracts.class_names import canonical_class_name
from netsec_v2_contracts.input_semantics import context_only_input_reason

from .host_domain_contract import ProofArchetypeContract, effect_kind_for_claim


_TEXT_XSS_NAMES = frozenset(
    {
        "name",
        "message",
        "comment",
        "content",
        "html",
        "title",
        "text",
        "q",
        "query",
        "search",
        # Included markup/script content is as much a client-side execution
        # sink as a reflected text field; the actual class is still decided by
        # observed output and browser evidence.
        "include",
        "phrase",
        "token",
    }
)
_PATH_NAMES = frozenset({"page", "file", "path", "template"})
_XSS_SURFACE_TOKENS = frozenset(
    {"xss", "csp", "comment", "comments", "guestbook", "message", "feedback", "markdown", "javascript"}
)
_DOCUMENTATION_SELECTOR_TOKENS = frozenset(
    {"help", "source", "docs", "documentation", "instructions", "readme", "license", "view_source"}
)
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

_METHODOLOGY_SKILL_REFS: dict[str, tuple[str, ...]] = {
    "sqli": ("wstg-injection", "wstg-inpv-05"),
    "xss": ("wstg-injection", "wstg-inpv-01", "wstg-inpv-02"),
    "command_injection": ("wstg-injection", "wstg-inpv-12"),
    "path_traversal": ("wstg-injection", "wstg-inpv-11"),
    "ssti": ("wstg-injection",),
    "ssrf": ("wstg-injection",),
    "xxe": ("wstg-injection",),
    "csrf": ("wstg-sess-05",),
    "file_upload": ("wstg-busl-09",),
    "auth": ("wstg-athn-05",),
    "brute_force": ("wstg-athn-05",),
    "weak_session": ("wstg-sess-02",),
    "access_control": ("wstg-authz-01",),
    "info_disclosure": ("wstg-info-05",),
}

_FRONTIER_TOKEN_WEIGHTS: tuple[tuple[frozenset[str], int, str], ...] = (
    (
        frozenset({"admin", "account", "user", "tenant", "role", "permission", "auth", "login", "password", "session", "cookie", "profile"}),
        26,
        "identity_or_session_boundary",
    ),
    (
        frozenset({"upload", "download", "file", "files", "path", "import", "export", "backup", "archive", "document"}),
        28,
        "file_or_artifact_boundary",
    ),
    (
        frozenset({"exec", "execute", "command", "cmd", "run", "shell", "job", "jobs", "ping", "process"}),
        30,
        "command_or_process_boundary",
    ),
    (
        frozenset({"search", "query", "filter", "sort", "lookup", "find", "select"}),
        18,
        "structured_query_boundary",
    ),
    (
        frozenset({"render", "view", "template", "preview", "comment", "message", "editor", "markdown"}),
        18,
        "rendered_content_boundary",
    ),
    (
        frozenset({"api", "graphql", "webhook", "callback", "integration"}),
        16,
        "machine_or_cross_system_interface",
    ),
    (
        frozenset({"config", "setup", "install", "debug", "phpinfo", "status", "metrics", "health", "log", "logs", "trace", "source"}),
        22,
        "configuration_or_diagnostic_surface",
    ),
    (
        frozenset({"settings", "preferences", "password", "delete", "update", "change", "create", "edit"}),
        22,
        "state_changing_surface",
    ),
)
_DYNAMIC_SUFFIXES = frozenset(
    {".php", ".phtml", ".asp", ".aspx", ".jsp", ".jspx", ".do", ".action", ".cgi", ".pl", ".py", ".rb"}
)
_STATIC_SUFFIXES = frozenset(
    {
        ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".wav", ".pdf",
    }
)
_LOW_VALUE_SEGMENTS = frozenset(
    {"docs", "documentation", "readme", "license", "changelog", "changelog.md", "readme.md", "license.txt"}
)

_EVIDENCE_SHAPES = {
    "file_upload": "accepted write + independent readback/execution; cleanup is tracked as separate operational debt",
    "xss": "browser execution at the exact observed client sink; the claimed field must be bound by the evidence",
    "path_traversal": "control selector versus traversal selector with file-content readback",
    "open_redirect": "control destination versus external destination response behavior",
    "sqli": "control/payload response difference with a target-bound truth/data signal, or database-backed readback",
    "command_injection": "control versus command payload with target-side stdout/effect",
    "csrf": "cross-site ambient-session state change allowed by cookie SameSite/method semantics, independent readback and verified restoration",
    "ssrf": "server-side fetch of an attacker-chosen destination with independent effect",
    "ssti": "template evaluation differential with target-side computed output",
    "access_control": "second-identity or unauthenticated access differential",
    "session_fixation": "pre-seeded identifier accepted as an established session",
    "weak_session": "predicted session identifier accepted by a protected target view",
    "default_credentials": "target accepts the configured/default credential and establishes a session",
    "auth": "authentication boundary change with a concrete before/after identity effect",
    "brute_force": "bounded repeated credential attempts with distinguishable responses and no throttle/lockout, followed by an independently verified successful credential",
}

# A mechanism contract names observable effect classes, never a target, payload
# or tool sequence. Known classes get conservative defaults for compatibility;
# a model-authored hypothesis can replace them with ``required_evidence_kinds``
# and/or ``one_of_evidence_kinds`` when the target reveals a different or
# previously unknown mechanism.
_REQUIRED_EVIDENCE_KINDS: dict[str, tuple[str, ...]] = {
    "csrf": ("csrf_state_change",),
    "file_upload": ("upload_acceptance", "upload_readback"),
    "xss": ("browser_execution",),
    "default_credentials": ("credential_accepted",),
    "brute_force": ("credential_accepted", "bounded_repetition_observation"),
}
_ONE_OF_EVIDENCE_KINDS: dict[str, tuple[str, ...]] = {
    "sqli": (
        "sql_injection_signal",
        "sql_error_signal",
        "http_differential",
    ),
    "command_injection": ("command_output", "http_differential"),
    "brute_force": (
        "rate_limit_absence",
        "credential_validity_oracle",
    ),
    # A response difference is not proof that a file-system boundary was
    # crossed. Reflection of the selector, redirects, validation pages and
    # changed lengths all produce differentials without disclosing a resource.
    # Path traversal therefore requires target-bound file/content readback.
    "path_traversal": ("file_readback", "content_readback"),
    # Cookie flags alone describe storage policy; they do not prove a session
    # weakness. A weak-session claim is ready only after script access, replay,
    # fixation, or a separate predictability check establishes the effect.
    "weak_session": (
        "session_cookie_script_access",
        "session_replay_success",
        "session_fixation_signal",
        "session_sequence_delta",
    ),
    # A directory index or exposed setup/diagnostic page is already content
    # disclosure. Requiring a second readback/differential for the same bytes
    # made direct, target-bound evidence impossible to claim.
    "info_disclosure": (
        "directory-listing",
        "directory_listing",
        "setup-surface-exposure",
        "diagnostic-surface-exposure",
        "content_readback",
        "file_readback",
        "http_differential",
    ),
}

_CANDIDATE_TOOLS = {
    "sqli": ("sqlmap_safe_probe", "http_intruder", "http_replay_workflow", "curl_http_probe"),
    "xss": ("browser_verify", "browser_session_observe", "dalfox_xss_scan", "curl_http_probe"),
    "file_upload": ("http_state_change_workflow", "curl_http_probe"),
    "csrf": ("http_state_change_workflow",),
    "path_traversal": ("curl_http_probe", "resource_read"),
    "command_injection": (
        "http_intruder",
        "http_replay_workflow",
        "curl_http_probe",
        "webshell_probe",
        "kali_bash_exec",
    ),
    "open_redirect": ("curl_http_probe",),
    "auth": ("web_login_form", "http_intruder", "browser_session_create"),
    "default_credentials": ("web_login_form", "http_intruder"),
    "brute_force": ("hydra_wordlist_brute", "web_login_form", "http_intruder"),
    "ssrf": ("interaction_start", "interaction_poll", "curl_http_probe", "browser_verify"),
    "ssti": ("curl_http_probe", "http_intruder", "http_replay_workflow"),
    "access_control": ("curl_http_probe", "http_replay_workflow", "browser_verify"),
    "session_fixation": ("browser_session_create", "browser_verify", "curl_http_probe"),
    "weak_session": ("browser_verify", "curl_http_probe", "http_replay_workflow"),
}

# Effect-level contracts remain useful when the target exposes a mechanism that
# is not in the class compatibility vocabulary. They describe the minimum
# observable effect, not a preferred vulnerability name or a fixed payload.
_EFFECT_PROOF_CONTRACTS: dict[str, dict[str, Any]] = {
    "data_access": {
        "one_of": (
            "file_readback",
            "content_readback",
            "sql_injection_signal",
            "sql_error_signal",
            "http_differential",
        ),
        "shape": "a target-bound data readback or control/payload access difference",
        "tools": ("http_replay_workflow", "curl_http_probe", "resource_read"),
        "skills": ("wstg-injection",),
    },
    "execution": {
        "one_of": (
            "command_output",
            "process_effect",
            "callback_received",
            "http_differential",
        ),
        "shape": "control versus payload with target-side execution evidence",
        "tools": (
            "http_intruder",
            "http_replay_workflow",
            "curl_http_probe",
            "webshell_probe",
            "kali_bash_exec",
        ),
        "skills": ("wstg-injection",),
    },
    "client_execution": {
        "all": ("browser_execution",),
        "shape": "control/payload differential plus browser execution at a client sink",
        "tools": ("browser_verify", "browser_session_observe", "dalfox_xss_scan"),
        "skills": ("wstg-injection", "wstg-inpv-01", "wstg-inpv-02"),
    },
    "state_change": {
        "one_of": (
            "csrf_state_change",
            "state_change_readback",
            "upload_readback",
        ),
        "shape": "authorized control, target-side state change, independent readback and restoration where applicable",
        "tools": ("http_state_change_workflow", "curl_http_probe"),
        "skills": ("wstg-sess-05", "wstg-busl-09"),
    },
    "authentication": {
        "one_of": (
            "credential_accepted",
            "authenticated_session",
            "session_fixation_signal",
        ),
        "shape": "a credential or session claim is accepted by the target with a concrete before/after identity effect",
        "tools": ("web_login_form", "browser_session_create", "http_intruder"),
        "skills": ("wstg-athn-05", "wstg-sess-02"),
    },
    "authorization": {
        "one_of": (
            "cross_identity_access",
            "unauthorized_resource_access",
            "http_differential",
        ),
        "shape": "second-identity or unauthenticated resource-access differential",
        "tools": ("http_replay_workflow", "curl_http_probe", "browser_verify"),
        "skills": ("wstg-authz-01",),
    },
    "disclosure": {
        # A disclosure can be content returned by the target or a target-issued
        # security attribute (for example, a session cookie missing Secure /
        # HttpOnly). Both are direct target-bound observations; forcing the
        # cookie case through a second generic readback made an exact
        # session_cookie_reading impossible to submit as weak_session.
        "one_of": (
            "content_readback",
            "file_readback",
            "http_differential",
            "insecure_session_cookie",
            "session_cookie_reading",
        ),
        "shape": "target-bound sensitive content or security-attribute disclosure",
        "tools": ("curl_http_probe", "resource_read", "browser_verify"),
        "skills": ("wstg-info-05",),
    },
    "redirection": {
        "one_of": ("redirect_observation", "http_differential"),
        "shape": "control destination versus attacker-chosen destination behavior",
        "tools": ("curl_http_probe", "browser_verify"),
        "skills": (),
    },
    "server_side_request": {
        "one_of": ("callback_received", "out_of_band_http", "http_differential"),
        "shape": "server-side request to an independently observed destination",
        "tools": ("interaction_start", "interaction_poll", "curl_http_probe", "browser_verify"),
        "skills": ("wstg-injection",),
    },
    "dependency_compromise": {
        "all": ("version_to_vulnerability",),
        "one_of": (
            "dependency_effect",
            "callback_received",
            "http_differential",
        ),
        "shape": "dependency identity bound to a demonstrated downstream effect",
        "tools": ("cve_lookup", "http_replay_workflow", "knowledge_search", "resource_read"),
        "skills": (),
    },
    "race_condition": {
        "one_of": ("race_observation", "state_change_readback", "http_differential"),
        "shape": "ordered/concurrent control evidence with a reproducible state effect",
        "tools": ("http_replay_workflow", "http_intruder"),
        "skills": (),
    },
    "parser_confusion": {
        "one_of": ("parser_differential", "file_readback", "content_readback"),
        "shape": "parser-specific representation difference with independent readback",
        "tools": ("http_replay_workflow", "resource_read"),
        "skills": (),
    },
}


def surface_frontier_priority(
    endpoint: str,
    *,
    method: str = "GET",
    peer_endpoints: Iterable[str] = (),
    source_ref: str = "",
    source_kind: str = "",
    priority_hint: str = "",
) -> tuple[int, tuple[str, ...]]:
    """Rank an unreviewed endpoint without making its mechanism mandatory.

    Ranking only controls attention. Every endpoint remains in the frontier,
    and model-authored mechanisms stay authoritative. The useful structural
    signals are shared application parents, dynamic handlers, state-changing
    methods and semantics visible in the URL itself.
    """

    parsed = urlparse(str(endpoint or ""))
    path = unquote(parsed.path or "/").casefold()
    segments = tuple(item for item in path.split("/") if item)
    path_tokens = _surface_path_tokens(endpoint)
    reasons: list[str] = []
    score = 0
    normalized_source_kind = str(source_kind or "").strip().lower()
    if normalized_source_kind == "upload_parent_directory":
        score += 80
        reasons.append("target_confirmed_uploaded_child_below_directory")
    elif normalized_source_kind == "directory_index_child":
        # The parent response proved that this child is linkable. Exposure is
        # still decided only after the child is fetched and judged, but a
        # target-emitted link is stronger than a guessed directory name.
        score += 64
        reasons.append("target_index_exposed_child_directory")
    elif str(priority_hint or "").strip().lower() == "high":
        score += 24
        reasons.append("evidence_bound_high_priority_surface")

    parent_segments = segments[:-1]
    peer_parents = {
        tuple(
            item
            for item in unquote(urlparse(str(peer or "")).path or "/").casefold().split("/")
            if item
        )[:-1]
        for peer in peer_endpoints
        if str(peer or "").strip()
    }
    if parent_segments and parent_segments in peer_parents:
        score += 48
        reasons.append("shares_application_parent_with_observed_surface")

    matched_tokens: set[str] = set()
    for token_group, weight, reason in _FRONTIER_TOKEN_WEIGHTS:
        if matched_tokens.intersection(token_group):
            continue
        hit = sorted(token_group.intersection(path_tokens))
        if not hit:
            continue
        matched_tokens.update(hit)
        score += weight
        reasons.append(f"{reason}:{hit[0]}")

    filename = segments[-1] if segments else ""
    suffix = next((item for item in _DYNAMIC_SUFFIXES if filename.endswith(item)), "")
    if suffix:
        score += 12
        reasons.append(f"dynamic_handler:{suffix}")
    static_suffix = next((item for item in _STATIC_SUFFIXES if filename.endswith(item)), "")
    if static_suffix:
        score -= 45
        reasons.append(f"static_asset:{static_suffix}")
    if any(item in _LOW_VALUE_SEGMENTS for item in segments):
        score -= 35
        reasons.append("documentation_or_repository_metadata")
    if ".git" in segments:
        score += 24
        reasons.append("repository_metadata_may_expose_source")
    if len(segments) >= 2:
        score += min(12, len(segments) * 3)
        reasons.append("nested_application_route")

    normalized_method = str(method or "GET").upper()
    if normalized_method in {"POST", "PUT", "PATCH", "DELETE"}:
        score += 20
        reasons.append(f"state_or_action_method:{normalized_method}")
    lowered_source = str(source_ref or "").casefold()
    if any(token in lowered_source for token in ("form", "action", "input", "script")):
        score += 14
        reasons.append("discovered_from_interactive_content")
    return score, tuple(reasons)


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


def _surface_path_tokens(endpoint: str) -> set[str]:
    path = unquote(urlparse(str(endpoint or "")).path).casefold()
    return set(re.split(r"[^a-z0-9]+", path)) - {""}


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
        path_tokens = _surface_path_tokens(unit["endpoint"])
        documentation_selector = (
            name in {"id", "doc", "document", "source"}
            and bool(path_tokens & _DOCUMENTATION_SELECTOR_TOKENS)
        )
        candidates: list[tuple[str, str]] = []
        if documentation_selector:
            candidates.append(
                (
                    "path_traversal",
                    "documentation/source selector can expose a server-side path outside its intended page set",
                )
            )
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
        if (
            path_tokens & _XSS_SURFACE_TOKENS
            and unit["location"] in {"query", "body_form", "multipart"}
            and declared_type not in {"password", "hidden", "file"}
        ):
            candidates.append(
                (
                    "xss",
                    "observed client-rendered surface accepts content that can reach a markup or script sink",
                )
            )
        if name in _PATH_NAMES:
            candidates.append(("path_traversal", "path/file selector can influence server-side resource selection"))
        if name in _TEMPLATE_NAMES:
            candidates.append(("ssti", "template-like input can influence server-side rendering"))
        if name in _REDIRECT_NAMES:
            candidates.append(("open_redirect", "destination-like input can influence redirects"))
            candidates.append(("ssrf", "destination-like input can influence a server-side fetch"))
        if (
            name in _SQL_NAMES
            and unit["location"] in {"query", "body_form", "json", "path"}
            and not documentation_selector
        ):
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
        for claim_class, why in (
            (
                "auth",
                "a username/password form creates an authentication boundary that must be exercised with a session-aware login workflow",
            ),
            (
                "brute_force",
                "a credential-validity oracle with repeatable failures requires bounded rate-limit and lockout verification",
            ),
        ):
            row = _candidate(unit, claim_class, why)
            identity = (
                row["unit"]["endpoint"],
                row["unit"]["method"],
                row["unit"]["location"],
                row["unit"]["name"],
                row["class"],
            )
            rows.setdefault(identity, row)
    return list(rows.values())


def proof_lane_contract(
    claim_class: str,
    *,
    effect_kind: str = "",
    required_evidence_kinds: Iterable[Any] = (),
    one_of_evidence_kinds: Iterable[Any] = (),
    evidence_shape: str = "",
) -> dict[str, Any]:
    """Return capability hints and an effect-first evidence contract.

    The JSON field names are retained for compatibility with existing callers,
    while effect selection is authoritative. A model may declare its own
    evidence kinds; otherwise the effect archetype supplies the minimum proof
    shape. Class defaults remain only as compatibility hints for legacy states
    that predate an explicit effect.
    """

    class_name = canonical_class_name(claim_class)
    explicit_effect = str(effect_kind or "").strip().lower()
    derived_effect = effect_kind_for_claim({"claim_class": class_name})
    normalized_effect = explicit_effect or derived_effect
    explicit_all = tuple(
        dict.fromkeys(
            str(item).strip() for item in required_evidence_kinds if str(item).strip()
        )
    )
    explicit_any = tuple(
        dict.fromkeys(
            str(item).strip() for item in one_of_evidence_kinds if str(item).strip()
        )
    )
    effect_contract = _EFFECT_PROOF_CONTRACTS.get(normalized_effect, {})
    effect_required = tuple(effect_contract.get("all") or ())
    effect_any_required = tuple(effect_contract.get("one_of") or ())
    class_required = _REQUIRED_EVIDENCE_KINDS.get(class_name, ())
    class_any_required = _ONE_OF_EVIDENCE_KINDS.get(class_name, ())
    compatible_class_contract = (
        not explicit_effect or normalized_effect == derived_effect
    )
    required = tuple(
        dict.fromkeys(
            (
                *effect_required,
                *(class_required if compatible_class_contract else ()),
                *explicit_all,
            )
        )
    )
    any_required = tuple(
        dict.fromkeys(
            (
                *effect_any_required,
                *(class_any_required if compatible_class_contract else ()),
                *explicit_any,
            )
        )
    )
    if class_name == "weak_session":
        # The authentication effect vocabulary is about login/session
        # establishment, not session weakness. Keeping credential_accepted in
        # this lane made a successful login look like proof of a weak cookie.
        any_required = tuple(
            dict.fromkeys((*class_any_required, *explicit_any))
        )
    if class_name == "brute_force" and compatible_class_contract:
        # Authentication alone proves that one credential works. Brute-force
        # exposure additionally requires evidence that bounded repetition had a
        # usable validity side and that rate limiting/lockout was not observed.
        # A generic session effect must not replace that absence observation.
        any_required = tuple(
            dict.fromkeys((*class_any_required, *explicit_any))
        )
    if class_name == "path_traversal" and compatible_class_contract:
        # The generic data-access archetype also covers SQL and other
        # content-to-client differences. For traversal specifically, a
        # reflected selector or changed response remains observation-only.
        any_required = tuple(
            dict.fromkeys(
                (
                    *class_any_required,
                    *explicit_any,
                )
            )
        )
    if explicit_all or explicit_any:
        contract_origin = "model_declared"
    elif effect_contract:
        contract_origin = "effect_default"
    elif class_required or class_any_required:
        contract_origin = "class_compatibility"
    else:
        contract_origin = "unresolved"
    candidate_tools = tuple(
        dict.fromkeys(
            (
                *_CANDIDATE_TOOLS.get(class_name, ()),
                *(effect_contract.get("tools") or ()),
            )
        )
    )
    browser_required = (
        "browser_execution" in required
        or "browser_execution" in any_required
        or (not effect_contract and class_name == "xss")
    )
    transaction_required = (
        "csrf_state_change" in required
        or class_name in {"file_upload", "csrf"}
    )
    methodology_skills = tuple(
        dict.fromkeys(
            (
                *(effect_contract.get("skills") or ()),
                *_METHODOLOGY_SKILL_REFS.get(class_name, ()),
            )
        )
    )
    contract = ProofArchetypeContract(
        effect_kind=normalized_effect,
        claim_class_hint=class_name,
        required_evidence_kinds=required,
        one_of_evidence_kinds=any_required,
        evidence_shape=(
            evidence_shape.strip()
            or _EVIDENCE_SHAPES.get(
                class_name,
                str(effect_contract.get("shape") or "")
                or "target-bound control and effect evidence",
            )
        ),
        candidate_tools=candidate_tools,
        methodology_skill_refs=methodology_skills,
        contract_origin=contract_origin,
        browser_execution_required=browser_required,
        verified_change_readback_rollback_required=transaction_required,
        generic_http_is_fallback_only=bool(candidate_tools),
    )
    payload = contract.model_dump(mode="json")
    payload["class"] = class_name
    return payload
