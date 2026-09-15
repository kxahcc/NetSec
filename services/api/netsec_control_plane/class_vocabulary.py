"""The one vulnerability-class vocabulary (plus the surface pseudo-classes).

Design review 02 §1.1 allows exactly one fixed table of protocol vocabulary.
Keeping a second copy is how "one class silently stops confirming" regressions
start -- and a *third* place that guesses a class from text is how a folder name
in a directory listing became a confirmed blind-SQLi.

So this module holds the vocabulary and the two predicates over it, and every
consumer imports from here: the judgement ledger (claim kinds and acceptance),
the claim registry (declared facts), the report (severity/risk), and the
producer-side normalizers.
"""

from __future__ import annotations

from typing import Any

#: Categories that describe the *surface*, not a vulnerability class.  These are
#: the pseudo-categories the Stage 1 candidate derivation emits for pure
#: observations (technology / WAF / CDN / service facts), plus the explicit
#: "nothing declared one" marker.  Protocol vocabulary, never target knowledge.
OBSERVATION_CATEGORIES: frozenset[str] = frozenset(
    {
        "technology",
        "waf",
        "cdn",
        "service",
        "port",
        "tls",
        "headers",
        "asset",
        "endpoint",
        "url",
        "content_discovery",
        "version",
        "version_disclosure",
        "exposure_signal",
        "info",
        "unverified",
        "unknown",
        "unclassified",
        "other",
    }
)

VULNERABILITY_CLASS_VOCABULARY: frozenset[str] = OBSERVATION_CATEGORIES | frozenset(
    {
        # baseline classes
        "access_control",
        "auth",
        "brute_force",
        "command_injection",
        "csrf",
        "default_credentials",
        "file_upload",
        "upload",
        "info_disclosure",
        "known_cve",
        "lfi",
        "path_traversal",
        "rce",
        "security_misconfiguration",
        "sqli",
        "xss",
        # aliases / sub-classes
        "autoindex",
        "blind_sql_injection",
        "blind_sqli",
        "captcha",
        "cmdi",
        "directory_traversal",
        "dom_xss",
        "file_inclusion",
        "os_command_injection",
        "reflected_xss",
        "stored_xss",
        "sql_injection",
        "setup_unauth",
        # real classes without a CVSS baseline yet
        "open_redirect",
        "weak_session",
        "idor",
        "bola",
        "bopla",
        "ssti",
        "ssrf",
        "xxe",
        "deserialization",
        "jwt",
        "jwt_none",
        "business_logic",
        "session_fixation",
        "cors_misconfiguration",
        "clickjacking",
        "subdomain_takeover",
        "secret_leak",
        "mass_assignment",
        "race_condition",
    }
)


def normalize_class_token(value: Any) -> str:
    """Vocabulary form of a class name (``SQL Injection`` -> ``sql_injection``)."""

    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def is_vulnerability_class(value: Any) -> bool:
    """True when ``value`` names a vulnerability class (not a surface fact)."""

    key = normalize_class_token(value)
    if not key:
        return False
    return key in VULNERABILITY_CLASS_VOCABULARY and key not in OBSERVATION_CATEGORIES


def is_surface_category(value: Any) -> bool:
    """True when ``value`` is a surface pseudo-class (or nothing declared)."""

    key = normalize_class_token(value)
    return bool(key) and key in OBSERVATION_CATEGORIES
