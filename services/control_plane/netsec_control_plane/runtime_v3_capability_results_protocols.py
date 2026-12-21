"""Host and AD live-protocol capability-result normalization."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilitySignal,
    Observation,
    bounded_strings as _strings,
    bounded_text as _text,
    capability_asset as _asset,
    capability_coverage as _coverage,
    capability_signal as _signal,
    mapping_rows as _mapping_list,
)


LDAP_ENTRY_PROJECTION_LIMIT = 256


def _attribute_values(attributes: Mapping[str, Any], name: str) -> list[str]:
    wanted = name.casefold()
    for key, value in attributes.items():
        if str(key).casefold() != wanted:
            continue
        if isinstance(value, (list, tuple)):
            return list(_strings(value, limit=32))
        text = _text(value, 512)
        return [text] if text else []
    return []


def _normalize_protocol(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    if kind == "ad_ldap_query":
        host = _text(payload.get("host"), 256)
        port = payload.get("port")
        use_ssl = bool(payload.get("use_ssl"))
        entries = _mapping_list(payload.get("entries"), limit=1000)
        if host:
            scheme = "ldaps" if use_ssl else "ldap"
            assets.append(
                _asset(
                    "service",
                    f"{scheme}://{host}:{port}",
                    attributes={
                        "base_dn": _text(payload.get("base_dn"), 512),
                        "entry_count": len(entries),
                    },
                )
            )
        for entry in entries[:LDAP_ENTRY_PROJECTION_LIMIT]:
            attributes = entry.get("attributes")
            attributes = attributes if isinstance(attributes, Mapping) else {}
            names = (
                _attribute_values(attributes, "sAMAccountName")
                + _attribute_values(attributes, "userPrincipalName")
                + _attribute_values(attributes, "cn")
            )
            identity = names[0] if names else _text(entry.get("dn"), 512)
            if not identity:
                continue
            spns = _attribute_values(attributes, "servicePrincipalName")
            memberships = _attribute_values(attributes, "memberOf")
            uac_values = _attribute_values(attributes, "userAccountControl")
            try:
                uac = int(uac_values[0], 0) if uac_values else None
            except (TypeError, ValueError):
                uac = None
            assets.append(
                _asset(
                    "identity",
                    identity,
                    attributes={
                        "dn": _text(entry.get("dn"), 1024),
                        "service_principal_count": len(spns),
                        "membership_count": len(memberships),
                        "user_account_control": uac,
                    },
                )
            )
            signals.append(
                _signal(
                    "ad_ldap_identity_projection",
                    summary=observation.summary,
                    details={
                        "identity": identity,
                        "dn": _text(entry.get("dn"), 1024),
                        "service_principal_count": len(spns),
                        "membership_count": len(memberships),
                        "user_account_control": uac,
                    },
                )
            )
        coverage.append(
            _coverage(
                "ad_ldap",
                _text(payload.get("base_dn"), 512) or observation.target or "ldap",
                "observed" if observation.status == "ok" else "unknown",
                summary=observation.summary,
                details={
                    "entry_count": len(entries),
                    "projected_entry_count": min(
                        len(entries),
                        LDAP_ENTRY_PROJECTION_LIMIT,
                    ),
                    "truncated": bool(payload.get("truncated"))
                    or len(entries) > LDAP_ENTRY_PROJECTION_LIMIT,
                    "redacted_attribute_count": len(
                        _strings(payload.get("redacted_attributes"), limit=32)
                    ),
                },
            )
        )
        return assets, coverage, signals

    if kind == "ad_smb_negotiate":
        host = _text(payload.get("host"), 256)
        port = payload.get("port") or 445
        protocol_error = _text(payload.get("protocol_error"), 512)
        if host:
            assets.append(
                _asset(
                    "service",
                    f"smb://{host}:{port}",
                    attributes={
                        "dialect": _text(payload.get("dialect"), 64),
                        "signing_required": bool(payload.get("signing_required")),
                    },
                )
            )
        coverage.append(
            _coverage(
                "smb",
                f"{host}:{port}" if host else observation.target or "smb",
                "unknown" if protocol_error else "observed",
                summary=observation.summary,
                details={"protocol_error": protocol_error},
            )
        )
        signals.append(
            _signal(
                "smb_negotiate",
                summary=observation.summary,
                details={
                    "protocol": _text(payload.get("protocol"), 64),
                    "dialect": _text(payload.get("dialect"), 64),
                    "signing_enabled": bool(payload.get("signing_enabled")),
                    "signing_required": bool(payload.get("signing_required")),
                    "capabilities": _text(payload.get("capabilities"), 32),
                    "protocol_error": protocol_error,
                },
            )
        )
        return assets, coverage, signals

    if kind == "ad_kerberos_preflight":
        host = _text(payload.get("host"), 256)
        port = payload.get("port") or 88
        principal = _text(payload.get("principal"), 256)
        realm = _text(payload.get("realm"), 256)
        if host:
            assets.append(
                _asset(
                    "service",
                    f"kerberos://{host}:{port}",
                    attributes={"realm": realm},
                )
            )
        if principal:
            assets.append(
                _asset(
                    "identity",
                    f"{principal}@{realm}" if realm else principal,
                    attributes={"realm": realm},
                )
            )
        coverage.append(
            _coverage(
                "kerberos",
                f"{host}:{port}" if host else observation.target or "kerberos",
                "observed" if observation.status == "ok" else "unknown",
                summary=observation.summary,
                details={
                    "classification": _text(payload.get("classification"), 64),
                    "preauth_required": payload.get("preauth_required"),
                },
            )
        )
        signals.append(
            _signal(
                "kerberos_preflight",
                summary=observation.summary,
                details={
                    "principal": principal,
                    "realm": realm,
                    "response_type": _text(payload.get("response_type"), 64),
                    "classification": _text(payload.get("classification"), 64),
                    "error_code": payload.get("error_code"),
                    "error_name": _text(payload.get("error_name"), 96),
                    "preauth_required": payload.get("preauth_required"),
                    "asrep_candidate": bool(payload.get("asrep_candidate")),
                },
            )
        )
        return assets, coverage, signals

    if kind == "ad_winrm_identify":
        url = _text(payload.get("url") or observation.target, 1024)
        host = ""
        port = 5985
        if url:
            try:
                parsed = urlsplit(url)
                host = _text(parsed.hostname, 256).casefold()
                port = parsed.port or (5986 if parsed.scheme == "https" else 5985)
            except ValueError:
                host = ""
        if host:
            assets.append(
                _asset(
                    "service",
                    f"winrm://{host}:{port}",
                    attributes={
                        "protocol_version": _text(payload.get("protocol_version"), 128),
                        "product_version": _text(payload.get("product_version"), 256),
                    },
                )
            )
        coverage.append(
            _coverage(
                "winrm",
                url or observation.target or "winrm",
                "observed" if observation.status == "ok" else "unknown",
                summary=observation.summary,
                details={
                    "http_status": payload.get("http_status"),
                    "identified": bool(payload.get("identified")),
                },
            )
        )
        signals.append(
            _signal(
                "winrm_identify",
                summary=observation.summary,
                details={
                    "protocol_version": _text(payload.get("protocol_version"), 128),
                    "product_vendor": _text(payload.get("product_vendor"), 256),
                    "product_version": _text(payload.get("product_version"), 256),
                    "manufacturer": _text(payload.get("manufacturer"), 256),
                    "identified": bool(payload.get("identified")),
                },
            )
        )
    return assets, coverage, signals


__all__ = ["_normalize_protocol"]
