"""Shared vulnerability-class spelling normalisation.

The control plane and hosted Agent framework must join applicability records,
obligations and Judge verdicts on one identity.  This table therefore lives in
the versioned contract package rather than in either runtime layer.
"""

from __future__ import annotations

from typing import Any


def normalize_class_token(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


CLASS_ALIASES: dict[str, str] = {
    "authentication": "auth",
    "authn": "auth",
    "authentication_bypass": "auth_bypass",
    "authbypass": "auth_bypass",
    "exposed_configuration": "exposed_config",
    "config_exposure": "exposed_config",
    "exposed_config": "info_disclosure",
    "exposure": "info_disclosure",
    "sensitive_information_disclosure": "info_disclosure",
    "directory_listing": "autoindex",
    "dir_listing": "autoindex",
    "cmdi": "command_injection",
    "cmd_injection": "command_injection",
    "os_command_injection": "command_injection",
    "rce": "command_injection",
    "sql_injection": "sqli",
    "blind_sqli": "sqli",
    "blind_sql_injection": "sqli",
    "reflected_xss": "xss",
    "stored_xss": "xss",
    "dom_xss": "xss",
    "cross_site_scripting": "xss",
    "cross_site_scripting_xss": "xss",
    "xss_reflected": "xss",
    "file_inclusion": "path_traversal",
    "directory_traversal": "path_traversal",
    "lfi": "path_traversal",
    "upload": "file_upload",
    "unrestricted_file_upload": "file_upload",
    "unrestricted_upload": "file_upload",
    "arbitrary_file_upload": "file_upload",
    "file_upload_to_webroot": "file_upload",
    "unrestricted_file_upload_to_webroot": "file_upload",
    "upload_to_webroot": "file_upload",
    "cross_site_request_forgery": "csrf",
    "xsrf": "csrf",
    "insecure_direct_object_reference": "idor",
    "information_disclosure": "info_disclosure",
    "sensitive_file_exposure": "info_disclosure",
    "exposure_of_sensitive_information": "info_disclosure",
    "insecure_file_storage_directory_listing": "info_disclosure",
    "misconfiguration": "security_misconfiguration",
    "weak_authentication": "auth",
    "brute_force_authentication": "brute_force",
    "bruteforce": "brute_force",
    "credential_brute_force": "brute_force",
    "insufficient_session_entropy": "weak_session",
    "insecure_session_cookie": "weak_session",
    # Models legitimately describe the observed effect before naming the
    # weakness (for example ``session_cookie``). Both spellings are one
    # domain identity, otherwise an accepted claim cannot consume the exact
    # evidence opportunity that produced it and settlement reopens proof.
    "session_cookie": "weak_session",
    "session_cookie_security": "weak_session",
    "cookie_security": "weak_session",
    "weak_credentials": "default_credentials",
    "weak_password_policy": "default_credentials",
    "sensitive_information_exposure": "info_disclosure",
    "sensitive_interface_exposure": "info_disclosure",
    "exposed_sensitive_file": "info_disclosure",
    # Availability and integrity effects are security outcomes in their own
    # right. They must retain a canonical target-impact identity instead of
    # falling back to an opaque custom class.
    "availability_impact": "dos",
    "denial_of_service": "dos",
    "service_disruption": "dos",
    "target_availability": "dos",
    "data_destruction": "integrity_impact",
    "data_integrity_impact": "integrity_impact",
    "integrity_violation": "integrity_impact",
    "cwe_79": "xss",
    "cwe_89": "sqli",
    "cwe_78": "command_injection",
    "cwe_22": "path_traversal",
    "cwe_98": "path_traversal",
    "cwe_352": "csrf",
    "cwe_434": "file_upload",
    "cwe_200": "info_disclosure",
    "cwe_1004": "weak_session",
    "cwe_1392": "default_credentials",
    "cwe_307": "brute_force",
}


def canonical_class_name(value: Any) -> str:
    key = normalize_class_token(value)
    return CLASS_ALIASES.get(key, key)


RELATED_CLAIM_CLASS_GROUPS = (
    frozenset({"auth", "brute_force", "default_credentials", "weak_session"}),
    frozenset({"file_upload", "upload"}),
    frozenset({"path_traversal", "file_read"}),
    frozenset({"command_injection", "rce"}),
    frozenset({"info_disclosure", "content_discovery", "autoindex"}),
)


def claim_classes_are_related(left: Any, right: Any) -> bool:
    """Whether two canonical classes can name one proof surface at different depth."""

    first = canonical_class_name(left)
    second = canonical_class_name(right)
    if not first or not second:
        return False
    if first == second:
        return True
    return any(
        first in group and second in group
        for group in RELATED_CLAIM_CLASS_GROUPS
    )
