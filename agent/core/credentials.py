from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from typing import Any


class CredentialResolutionError(ValueError):
    pass


@dataclass(frozen=True)
class CredentialCandidate:
    credential_id: str
    service: str
    username: str
    password_ref: str
    auth_mode: str
    source: str
    usable_tools: tuple[str, ...]
    note: str = ""

    def public_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["usable_tools"] = list(self.usable_tools)
        payload["secret_material"] = "not_exposed; pass password_ref/credential_id to a registered credential-capable tool"
        return payload


_DEFAULT_PASSWORDS = {
    "windows_administrator_admin": "admin",
    "windows_admin_admin": "admin",
    "windows_administrator_empty": "",
    "http_admin_admin": "admin",
    "http_admin_password": "password",
    "http_admin_empty": "",
}


def credential_candidates(
    *,
    service: str = "",
    target: str = "",
    include_defaults: bool = True,
    include_env: bool = True,
    max_candidates: int = 8,
) -> dict[str, Any]:
    normalized_service = _normalize_service(service)
    rows: list[CredentialCandidate] = []
    unavailable_refs: list[dict[str, str]] = []

    if normalized_service in {"smb", "windows", "winrm", "rdp"}:
        if normalized_service in {"smb", "windows"}:
            rows.append(
                CredentialCandidate(
                    credential_id="smb_anonymous",
                    service="smb",
                    username="",
                    password_ref="",
                    auth_mode="anonymous",
                    source="built_in_anonymous",
                    usable_tools=("smbclient_enum", "enum4linux_ng", "netexec_protocol_enum"),
                    note="Try anonymous/null-session style enumeration before concluding credentials are required.",
                )
            )
        if include_defaults:
            rows.extend(
                [
                    CredentialCandidate(
                        credential_id="windows_administrator_admin",
                        service=normalized_service if normalized_service != "windows" else "smb",
                        username="Administrator",
                        password_ref="candidate:windows_administrator_admin",
                        auth_mode="default_candidate",
                        source="bounded_default",
                        usable_tools=_windows_tools(normalized_service),
                        note="Bounded lab default credential candidate.",
                    ),
                    CredentialCandidate(
                        credential_id="windows_admin_admin",
                        service=normalized_service if normalized_service != "windows" else "smb",
                        username="admin",
                        password_ref="candidate:windows_admin_admin",
                        auth_mode="default_candidate",
                        source="bounded_default",
                        usable_tools=_windows_tools(normalized_service),
                        note="Bounded lab default credential candidate.",
                    ),
                    CredentialCandidate(
                        credential_id="windows_administrator_empty",
                        service=normalized_service if normalized_service != "windows" else "smb",
                        username="Administrator",
                        password_ref="candidate:windows_administrator_empty",
                        auth_mode="default_candidate",
                        source="bounded_default",
                        usable_tools=_windows_tools(normalized_service),
                        note="Empty-password check candidate; tools and policy still decide whether it may run.",
                    ),
                ]
            )
        if include_env:
            rows.extend(_env_candidates(normalized_service, unavailable_refs))

    elif normalized_service in {"http", "https", "web"}:
        candidate_service = "https" if normalized_service == "https" else "http"
        if include_defaults:
            rows.extend(
                [
                    CredentialCandidate(
                        credential_id="http_admin_admin",
                        service=candidate_service,
                        username="admin",
                        password_ref="candidate:http_admin_admin",
                        auth_mode="default_candidate",
                        source="bounded_default",
                        usable_tools=("curl_http_probe",),
                        note="Generic HTTP Basic default candidate. Use only through registered HTTP/auth-capable tools.",
                    ),
                    CredentialCandidate(
                        credential_id="http_admin_empty",
                        service=candidate_service,
                        username="admin",
                        password_ref="candidate:http_admin_empty",
                        auth_mode="default_candidate",
                        source="bounded_default",
                        usable_tools=("curl_http_probe",),
                        note="Generic HTTP Basic empty-password candidate. Tools and policy still decide whether it may run.",
                    ),
                    CredentialCandidate(
                        credential_id="http_admin_password",
                        service=candidate_service,
                        username="admin",
                        password_ref="candidate:http_admin_password",
                        auth_mode="default_candidate",
                        source="bounded_default",
                        usable_tools=("web_login_form", "curl_http_probe"),
                        note="Generic bounded web-login default candidate. Secret material is resolved inside the registered tool.",
                    ),
                ]
            )
        if include_env:
            rows.extend(_env_candidates(candidate_service, unavailable_refs))
    else:
        if include_env:
            rows.extend(_env_candidates("lab", unavailable_refs))
        if include_defaults:
            rows.extend(
                [
                    CredentialCandidate(
                        credential_id="windows_admin_admin",
                        service=normalized_service or "generic",
                        username="admin",
                        password_ref="candidate:windows_admin_admin",
                        auth_mode="default_candidate",
                        source="bounded_default",
                        usable_tools=("hydra_configured_credential_check",),
                        note="Generic bounded default candidate; choose a protocol-specific tool when possible.",
                    )
                ]
            )

    deduped = _dedupe(rows)
    limited = deduped[: max(1, int(max_candidates or 1))]
    return {
        "type": "credential_candidate_result",
        "target": target,
        "service": normalized_service or service or "unknown",
        "candidate_count": len(limited),
        "attempt_budget": len(limited),
        "candidates": [item.public_dict() for item in limited],
        "unavailable_configured_refs": unavailable_refs,
        "policy": {
            "bounded": True,
            "no_unbounded_bruteforce": True,
            "operator_rule": (
                "Try anonymous/default/configured candidates through registered tools when mode and policy allow. "
                "Do not ask the operator for a password until these bounded sources are exhausted or unavailable."
            ),
        },
    }


def apply_credential_candidate(args: dict[str, Any], *, service: str = "") -> dict[str, Any]:
    candidate_id = str(args.get("credential_id") or args.get("candidate_id") or "").strip()
    if not candidate_id:
        return args
    service_hint = _normalize_service(service or str(args.get("service") or args.get("protocol") or ""))
    for item in _all_known_candidates(service_hint):
        if item.credential_id == candidate_id:
            merged = dict(args)
            merged.setdefault("username", item.username)
            merged.setdefault("password_ref", item.password_ref)
            merged.setdefault("auth_mode", item.auth_mode)
            return merged
    return args


def resolve_secret_ref(value: str) -> str:
    text = str(value).strip()
    if not text:
        return ""
    if text.startswith("candidate:"):
        candidate_id = text.removeprefix("candidate:").strip()
        if candidate_id not in _DEFAULT_PASSWORDS:
            raise CredentialResolutionError(f"Unknown credential candidate reference: {text}")
        return _DEFAULT_PASSWORDS[candidate_id]
    if text.startswith("env:"):
        env_name = text.removeprefix("env:").strip()
        return _env_secret(env_name, original=text)
    if text.startswith("$"):
        env_name = text.removeprefix("$").strip()
        return _env_secret(env_name, original=text)
    if text.isupper() and all(ch.isalnum() or ch == "_" for ch in text):
        return _env_secret(text, original=text)
    return text


def _all_known_candidates(service: str) -> list[CredentialCandidate]:
    payload = credential_candidates(service=service, include_defaults=True, include_env=True, max_candidates=32)
    rows = []
    for item in payload.get("candidates", []):
        if isinstance(item, dict):
            rows.append(
                CredentialCandidate(
                    credential_id=str(item.get("credential_id") or ""),
                    service=str(item.get("service") or ""),
                    username=str(item.get("username") or ""),
                    password_ref=str(item.get("password_ref") or ""),
                    auth_mode=str(item.get("auth_mode") or ""),
                    source=str(item.get("source") or ""),
                    usable_tools=tuple(str(tool) for tool in item.get("usable_tools") or ()),
                    note=str(item.get("note") or ""),
                )
            )
    return rows


def _env_candidates(service: str, unavailable_refs: list[dict[str, str]]) -> list[CredentialCandidate]:
    normalized = _normalize_service(service)
    prefix = {
        "smb": "NETSEC_SMB",
        "winrm": "NETSEC_WINRM",
        "rdp": "NETSEC_RDP",
        "http": "NETSEC_HTTP",
        "https": "NETSEC_HTTP",
    }.get(normalized, "NETSEC_LAB")
    password_envs = [f"{prefix}_PASSWORD"]
    if prefix != "NETSEC_LAB":
        password_envs.append("NETSEC_LAB_PASSWORD")
    rows: list[CredentialCandidate] = []
    for password_env in password_envs:
        if os.environ.get(password_env) is None:
            unavailable_refs.append({"env": password_env, "reason": "not_set"})
            continue
        username_env = password_env.replace("_PASSWORD", "_USERNAME")
        username = os.environ.get(username_env) or os.environ.get("NETSEC_LAB_USERNAME") or _default_username(normalized)
        rows.append(
            CredentialCandidate(
                credential_id=f"env_{password_env.lower()}",
                service=normalized or "lab",
                username=username,
                password_ref=f"env:{password_env}",
                auth_mode="configured_credential",
                source="environment",
                usable_tools=_credential_tools(normalized),
                note=f"Configured environment credential reference {password_env}; secret value is not exposed to the model.",
            )
        )
    return rows


def _env_secret(env_name: str, *, original: str) -> str:
    if not env_name:
        raise CredentialResolutionError("Empty environment secret reference")
    value = os.environ.get(env_name)
    if value is None:
        raise CredentialResolutionError(f"Environment secret is not set: {original}")
    return value


def _windows_tools(service: str) -> tuple[str, ...]:
    normalized = _normalize_service(service)
    if normalized == "rdp":
        return ("xfreerdp_connect_check", "hydra_configured_credential_check")
    if normalized == "winrm":
        return ("evil_winrm_connect_check", "netexec_protocol_enum", "hydra_configured_credential_check")
    return ("smbclient_enum", "enum4linux_ng", "netexec_protocol_enum", "hydra_configured_credential_check")


def _credential_tools(service: str) -> tuple[str, ...]:
    normalized = _normalize_service(service)
    if normalized in {"smb", "winrm", "rdp", "windows"}:
        return _windows_tools(normalized)
    if normalized in {"http", "https", "web"}:
        return ("curl_http_probe", "hydra_configured_credential_check")
    return ("hydra_configured_credential_check",)


def _default_username(service: str) -> str:
    if _normalize_service(service) in {"smb", "rdp", "winrm", "windows"}:
        return "Administrator"
    return "admin"


def _normalize_service(service: str) -> str:
    text = str(service or "").strip().lower()
    aliases = {
        "microsoft-ds": "smb",
        "445": "smb",
        "3389": "rdp",
        "5985": "winrm",
        "5986": "winrm",
        "80": "http",
        "443": "https",
        "windows_access": "windows",
        "web_surface": "web",
    }
    return aliases.get(text, text)


def _dedupe(rows: list[CredentialCandidate]) -> list[CredentialCandidate]:
    seen: set[tuple[str, str, str, str]] = set()
    result: list[CredentialCandidate] = []
    for item in rows:
        key = (item.credential_id, item.service, item.username, item.password_ref)
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result
