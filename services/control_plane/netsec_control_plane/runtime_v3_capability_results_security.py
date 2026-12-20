"""Host, cloud and technical capability-result normalizers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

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


def _normalize_host_cloud(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    if kind == "ad_identities":
        identities = _mapping_list(payload.get("identities"), limit=1024)
        for item in identities:
            names = _strings(item.get("identities"), limit=16)
            flags = _strings(item.get("flags"), limit=32)
            for name in names:
                assets.append(
                    _asset(
                        "identity",
                        name,
                        attributes={
                            "flags": list(flags),
                            "service_principals": list(
                                _strings(item.get("service_principals"), limit=32)
                            ),
                            "user_account_control": item.get("user_account_control"),
                        },
                    )
                )
            for flag in flags:
                signals.append(
                    _signal(
                        f"ad_identity:{flag}",
                        summary=observation.summary,
                        details={
                            "identities": list(names),
                            "flag": flag,
                            "user_account_control": item.get("user_account_control"),
                        },
                    )
                )
        coverage.append(
            _coverage(
                "ad_identity",
                observation.target or "directory_input",
                "observed",
                summary=observation.summary,
                details={"identity_object_count": len(identities)},
            )
        )
    elif kind == "ad_ldif_directory":
        rows = _mapping_list(
            payload.get("entries") or payload.get("records") or payload.get("identities"),
            limit=1024,
        )
        for row in rows:
            name = _text(
                row.get("sAMAccountName")
                or row.get("userPrincipalName")
                or row.get("dn")
                or row.get("name"),
                512,
            )
            if name:
                assets.append(_asset("identity", name))
        coverage.append(
            _coverage(
                "ad_ldif",
                observation.target or "ldif_input",
                "observed",
                summary=observation.summary,
                details={"record_count": len(rows)},
            )
        )
    elif kind == "host_linux_baseline":
        issues = _strings(payload.get("issues"), limit=256)
        signals.extend(
            _signal("host_baseline_issue", summary=issue) for issue in issues[:64]
        )
        coverage.append(
            _coverage(
                "host_baseline",
                observation.target or "linux_workspace",
                "observed" if payload.get("recognized") else "observed_negative",
                summary=observation.summary,
                details={
                    "recognized": bool(payload.get("recognized")),
                    "file_count": payload.get("file_count"),
                    "issue_count": len(issues),
                },
            )
        )
    elif kind == "iam_policy":
        statements = _mapping_list(payload.get("statements"), limit=1024)
        risky = 0
        for statement in statements:
            wildcard_action = bool(statement.get("wildcard_action"))
            wildcard_resource = bool(statement.get("wildcard_resource"))
            if wildcard_action or wildcard_resource:
                risky += 1
                signals.append(
                    _signal(
                        "iam_wildcard_statement",
                        summary=_text(statement.get("sid"), 256) or "wildcard IAM statement",
                        details={
                            "effect": _text(statement.get("effect"), 32),
                            "wildcard_action": wildcard_action,
                            "wildcard_resource": wildcard_resource,
                            "action_count": len(statement.get("actions") or ()),
                            "resource_count": len(statement.get("resources") or ()),
                        },
                    )
                )
        assets.append(
            _asset(
                "cloud_policy",
                observation.target or "iam_policy",
                attributes={"statement_count": len(statements)},
            )
        )
        coverage.append(
            _coverage(
                "cloud_iam",
                observation.target or "iam_policy",
                "observed",
                summary=observation.summary,
                details={"statement_count": len(statements), "risky_statement_count": risky},
            )
        )
    elif kind == "k8s_manifests":
        objects = _mapping_list(payload.get("objects"), limit=1024)
        for item in objects:
            object_kind = _text(item.get("kind"), 128)
            name = _text(item.get("name"), 256)
            namespace = _text(item.get("namespace"), 256)
            if object_kind and name:
                value = f"{object_kind}/{namespace + '/' if namespace else ''}{name}"
                assets.append(
                    _asset(
                        "k8s_resource",
                        value,
                        attributes={
                            "service_account": item.get("service_account"),
                            "findings": list(_strings(item.get("findings"), limit=64)),
                        },
                    )
                )
            for finding in _strings(item.get("findings"), limit=64):
                signals.append(
                    _signal(
                        f"k8s:{finding}",
                        summary=f"{object_kind}/{name}",
                        details={
                            "kind": object_kind,
                            "namespace": namespace,
                            "name": name,
                            "finding": finding,
                        },
                    )
                )
        coverage.append(
            _coverage(
                "cloud_kubernetes",
                observation.target or "k8s_manifests",
                "observed",
                summary=observation.summary,
                details={"object_count": len(objects)},
            )
        )
    elif kind == "cloud_terraform":
        resources = _mapping_list(payload.get("resources"), limit=512)
        for resource in resources:
            address = _text(
                resource.get("address")
                or resource.get("name")
                or resource.get("type"),
                512,
            )
            if address:
                assets.append(
                    _asset(
                        "cloud_resource",
                        address,
                        attributes={
                            "type": resource.get("type"),
                            "provider": resource.get("provider"),
                            "actions": list(_strings(resource.get("actions"), limit=16)),
                        },
                    )
                )
        coverage.append(
            _coverage(
                "cloud_iac",
                observation.target or str(payload.get("source") or "terraform"),
                "observed",
                summary=observation.summary,
                details={
                    "format": payload.get("format"),
                    "resource_count": payload.get("resource_count", len(resources)),
                    "action_counts": payload.get("action_counts") or {},
                },
            )
        )
    return assets, coverage, signals



def _normalize_technical(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    if kind.startswith(("crypto_", "number_theory")):
        surface = "crypto"
    elif kind.startswith(("binary_", "mobile_apk")):
        surface = "binary"
    elif kind.startswith(("pwn_", "rop_")):
        surface = "pwn"
    elif kind.startswith("forensics_"):
        surface = "forensics"
    elif kind.startswith(("patch_", "repair_", "project_build", "dependency_lock")):
        surface = "repair"
    else:
        surface = "technical"
    summary_details: dict[str, Any] = {}
    for key in (
        "format",
        "algorithm",
        "status",
        "count",
        "truncated",
        "verified",
        "factors_found",
        "modulus_bits",
        "entropy",
        "media_type",
        "mime_type",
        "recognized",
    ):
        if key in payload:
            value = payload.get(key)
            if isinstance(value, (str, int, float, bool)) or value is None:
                summary_details[key] = value
    signals.append(
        _signal(
            f"{surface}_result",
            summary=observation.summary,
            details=summary_details,
        )
    )
    coverage.append(
        _coverage(
            surface,
            observation.target or observation.source_capability or kind,
            "observed",
            summary=observation.summary,
            details={"result_kind": kind},
        )
    )
    return assets, coverage, signals


