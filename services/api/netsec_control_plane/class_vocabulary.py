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

from netsec_v2_contracts.class_names import (
    CLASS_ALIASES,
    canonical_class_name,
    normalize_class_token,
)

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
        # F71 (r22, 2026-09-17): an *interface* is inventory, not a
        # vulnerability.  r22 published "login_interface" (the login page
        # answered 200) as a confirmed finding because the token was unknown to
        # the platform and the row carried a finding_id.  These are the generic
        # spellings the ASM stage synthesises from its own surface inventory;
        # the class of what *might* be wrong there still has to be claimed by a
        # producer that says so.
        "login_interface",
        "admin_interface",
        "api_endpoint",
        "authentication_surface",
        "surface_observation",
        "target_review",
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
        "auth_bypass",
        "brute_force",
        "command_injection",
        "csrf",
        "default_credentials",
        "dos",
        "exposed_config",
        "file_upload",
        "upload",
        "info_disclosure",
        "integrity_impact",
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


def is_novel_proof_class(value: Any) -> bool:
    """A well-formed, model-declared class outside the fixed vocabulary.

    Novel classes are how a 0-day or target-specific mechanism avoids being
    flattened into ``unclassified``.  They are legal only as *proof* classes:
    the caller must separately require an explicit mechanism, while surface
    pseudo-categories remain inventory rather than vulnerability claims.
    """

    key = normalize_class_token(value)
    if not key or key in OBSERVATION_CATEGORIES:
        return False
    if key in {"unclassified", "unknown", "other", "n_a", "none"}:
        return False
    return len(key) >= 4 and any(char.isdigit() or char == "_" for char in key)


#: Classes that a report may treat as one *family* when de-duplicating
#: instances and counting "distinct categories".  Deliberately overlapping
#: (``autoindex`` sits inside ``info_disclosure``, which sits inside
#: ``security_misconfiguration``): a config-backup exposure and a missing-header
#: finding on the same channel are one family, not two findings.
CLASS_DEDUPE_FAMILIES: dict[str, frozenset[str]] = {
    "auth": frozenset({"auth", "default_credential", "default_credentials", "brute_force", "credential"}),
    "default_credential": frozenset({"auth", "default_credential", "default_credentials", "brute_force", "credential"}),
    "default_credentials": frozenset({"auth", "default_credential", "default_credentials", "brute_force", "credential"}),
    "brute_force": frozenset({"auth", "brute_force", "default_credential", "default_credentials"}),
    "sqli": frozenset({"sqli"}),
    "xss": frozenset({"xss"}),
    "command_injection": frozenset({"command_injection", "rce"}),
    "path_traversal": frozenset({"path_traversal", "lfi", "file_inclusion"}),
    "csrf": frozenset({"csrf"}),
    "file_upload": frozenset({"file_upload", "upload"}),
    "csp": frozenset({"csp"}),
    "open_redirect": frozenset({"open_redirect"}),
    "weak_session": frozenset({"weak_session"}),
    "captcha": frozenset({"captcha"}),
    "autoindex": frozenset({"autoindex", "info_disclosure", "security_misconfiguration"}),
    "info_disclosure": frozenset({"info_disclosure", "config_backup", "autoindex", "phpinfo", "source_docs", "security_misconfiguration"}),
    "security_misconfiguration": frozenset({"security_misconfiguration", "missing_headers", "autoindex", "setup", "setup_unauth", "info_disclosure"}),
    "access_control": frozenset({"access_control", "setup", "setup_unauth", "security_misconfiguration"}),
}

#: CWE id -> class, so a claim that only declared a CWE still gets the class's
#: severity baseline instead of falling back to "info".  Protocol vocabulary
#: (the CWE list is public and target-independent), and only the well-known
#: ones: a CWE the table does not know keeps the honest "unclassified" band.
# Measured need: the r11 ledger accepted two findings whose only class signal
#: was ``cwe_284`` / ``cwe_548``, and both rows read as ``info``.
CWE_CLASSES: dict[str, str] = {
    "cwe_22": "path_traversal",
    "cwe_77": "command_injection",
    "cwe_78": "command_injection",
    "cwe_79": "xss",
    "cwe_89": "sqli",
    "cwe_98": "path_traversal",
    "cwe_200": "info_disclosure",
    "cwe_284": "access_control",
    "cwe_306": "access_control",
    "cwe_352": "csrf",
    "cwe_434": "file_upload",
    "cwe_502": "deserialization",
    "cwe_538": "info_disclosure",
    "cwe_548": "info_disclosure",
    "cwe_564": "sqli",
    "cwe_601": "open_redirect",
    "cwe_611": "xxe",
    "cwe_693": "security_misconfiguration",
    "cwe_798": "default_credentials",
    "cwe_918": "ssrf",
}


def class_alias(value: Any) -> str:
    """Canonical class for a spelling: ``rce``/``cwe_78`` -> ``command_injection``.

    A CWE resolves to the class it describes.  When nothing in the table matches, the
    model's own token is returned unchanged: the table is an *identity* helper, not a
    gate, and rewriting an unknown-but-well-formed class into "unknown" would hide what
    the model actually said (I6.3).
    """

    key = normalize_class_token(value)
    if key.startswith("other:"):
        suffix = key.split(":", 1)[1]
        aliased = CLASS_ALIASES.get(suffix) or CWE_CLASSES.get(suffix) or suffix
        if aliased in VULNERABILITY_CLASS_VOCABULARY and aliased not in OBSERVATION_CATEGORIES:
            return aliased
    aliased = canonical_class_name(key)
    return CWE_CLASSES.get(key) or aliased


def known_class_names() -> tuple[str, ...]:
    """Canonical class names, for a prompt that offers them as few-shot.

    Not a gate: a class the model states that is not here stays what the model said
    (``class_alias`` keeps it), and the judge applies the meta-rule to it.  This list is
    what a repair asks the model to pick from *when it meant one of ours*.
    """

    return tuple(sorted({*CLASS_ALIASES.values(), *CWE_CLASSES.values()}))


def class_family(value: Any) -> str:
    """The class a row belongs to, for grouping and counting distinct classes."""

    return class_alias(value)


def dedupe_family(value: Any) -> frozenset[str]:
    """All spellings that count as the same family as ``value``."""

    key = class_alias(value)
    return CLASS_DEDUPE_FAMILIES.get(key, frozenset({key}))


def is_known_class(value: Any) -> bool:
    """True when the value names a class or a known spelling of one."""

    key = normalize_class_token(value)
    if not key:
        return False
    return key in CLASS_ALIASES or is_vulnerability_class(key)
