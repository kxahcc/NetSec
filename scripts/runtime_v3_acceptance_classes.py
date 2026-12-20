"""Target-independent class spelling helpers for Runtime V3 acceptance tools."""

from __future__ import annotations

from typing import Any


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
    "cross_site_request_forgery": "csrf",
    "xsrf": "csrf",
    "insecure_direct_object_reference": "idor",
    "information_disclosure": "info_disclosure",
    "sensitive_file_exposure": "info_disclosure",
    "exposure_of_sensitive_information": "info_disclosure",
    "misconfiguration": "security_misconfiguration",
    "weak_authentication": "auth",
    "brute_force_authentication": "brute_force",
    "bruteforce": "brute_force",
    "credential_brute_force": "brute_force",
    "insufficient_session_entropy": "weak_session",
    "insecure_session_cookie": "weak_session",
    "session_cookie": "weak_session",
    "session_cookie_security": "weak_session",
    "cookie_security": "weak_session",
    "weak_credentials": "default_credentials",
    "weak_password_policy": "default_credentials",
    "availability_impact": "dos",
    "denial_of_service": "dos",
    "service_disruption": "dos",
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


def normalize_class_token(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def class_alias(value: Any) -> str:
    key = normalize_class_token(value)
    return CLASS_ALIASES.get(key, key)


def is_surface_category(value: Any) -> bool:
    key = normalize_class_token(value)
    return bool(key) and key in OBSERVATION_CATEGORIES
