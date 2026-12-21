"""Host, directory and cloud-control-plane capability-result normalizers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilityRelation,
    CapabilitySignal,
    Observation,
    bounded_strings as _strings,
    bounded_text as _text,
    capability_asset as _asset,
    capability_coverage as _coverage,
    capability_relation as _relation,
    capability_signal as _signal,
    mapping_rows as _mapping_list,
)


def _normalize_host_cloud(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    relations: list[CapabilityRelation] = []
    relation_seen: set[tuple[str, str, str, str, str]] = set()

    def add_relation(
        relation_type: str,
        source_type: str,
        source_value: str,
        target_type: str,
        target_value: str,
    ) -> None:
        if not source_value or not target_value or source_value == target_value:
            return
        key = (relation_type, source_type, source_value, target_type, target_value)
        if key in relation_seen:
            return
        relation_seen.add(key)
        relations.append(
            _relation(
                relation_type,
                source_type,
                source_value,
                target_type,
                target_value,
            )
        )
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
            attributes = row.get("attributes")
            attributes = attributes if isinstance(attributes, Mapping) else {}

            def first_attribute(*names: str) -> str:
                for name in names:
                    value = row.get(name) or attributes.get(name.casefold())
                    if isinstance(value, list):
                        value = value[0] if value else ""
                    text = _text(value, 2048)
                    if text:
                        return text
                return ""

            name = _text(
                first_attribute("sAMAccountName", "userPrincipalName", "cn", "name", "dn"),
                2048,
            )
            if name:
                assets.append(
                    _asset(
                        "identity",
                        name,
                        attributes={
                            "dn": _text(row.get("dn"), 2048),
                            "object_classes": list(
                                _strings(row.get("object_classes"), limit=32)
                            ),
                        },
                    )
                )
            member_of = attributes.get("memberof") or row.get("memberOf") or ()
            if isinstance(member_of, str):
                member_of = [member_of]
            for group in _strings(member_of, limit=256):
                group_value = "group:" + group
                assets.append(_asset("identity", group_value))
                add_relation("member_of", "identity", name, "identity", group_value)
            members = attributes.get("member") or row.get("member") or ()
            if isinstance(members, str):
                members = [members]
            group_name = first_attribute("cn", "name", "dn")
            group_value = "group:" + group_name if group_name else ""
            if group_value:
                assets.append(_asset("identity", group_value))
            for member in _strings(members, limit=256):
                assets.append(_asset("identity", member))
                add_relation("contains", "identity", group_value, "identity", member)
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
    return assets, coverage, signals, relations


__all__ = ["_normalize_host_cloud"]
