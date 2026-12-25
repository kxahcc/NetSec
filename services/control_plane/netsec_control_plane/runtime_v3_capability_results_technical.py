"""Technical, binary, forensic, SARIF and OSV capability-result normalizers."""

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
from .runtime_v3_capability_results_workspace import (
    _normalize_workspace_result,
    is_workspace_result_kind,
)


_TECHNICAL_PREFIXES = (
    "crypto_",
    "number_theory",
    "binary_",
    "pwn_",
    "rop_",
    "forensics_",
    "patch_",
    "repair_",
    "project_build",
    "dependency_lock",
    "mobile_apk",
    "archive_listing",
    "supply_chain_",
    "vuln_",
    "adversarial_",
    "process",
    "shell_result",
    "python_result",
    "quickjs_result",
    "source_file",
    "workspace",
    "container_",
)
_TECHNICAL_KINDS = frozenset(
    {
        "crypto_result",
        "number_theory_result",
        "crypto_rsa_analysis",
        "pwn_elf_core",
        "pwn_pattern",
        "rop_gadgets",
        "forensics_summary",
        "patch_diff",
    }
)


def is_technical_result_kind(kind: str) -> bool:
    return kind.startswith(_TECHNICAL_PREFIXES) or kind in _TECHNICAL_KINDS


def _normalize_technical(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    if is_workspace_result_kind(kind):
        return _normalize_workspace_result(kind, payload, observation)
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    if kind == "adversarial_telemetry":
        connectors = payload.get("connectors")
        connector_rows = connectors if isinstance(connectors, Mapping) else {}
        providers = payload.get("providers")
        provider_rows = providers if isinstance(providers, Mapping) else {}
        for provider, count in list(provider_rows.items())[:64]:
            name = _text(provider, 160)
            if name:
                assets.append(
                    _asset(
                        "telemetry_source",
                        name,
                        attributes={"event_count": count},
                    )
                )
        for connector, count in list(connector_rows.items())[:32]:
            name = _text(connector, 120)
            if name:
                assets.append(
                    _asset(
                        "telemetry_connector",
                        name,
                        attributes={"event_count": count},
                    )
                )
        endpoints = _mapping_list(payload.get("network_endpoints"), limit=128)
        for endpoint in endpoints:
            value = _text(endpoint.get("value"), 200)
            if value:
                assets.append(
                    _asset(
                        "network_endpoint",
                        value,
                        attributes={"event_count": endpoint.get("event_count")},
                    )
                )
        notable = _mapping_list(payload.get("notable_events"), limit=50)
        alerts = _mapping_list(payload.get("detection_alerts"), limit=100)
        signals.append(
            _signal(
                "adversarial_detection_alerts",
                summary=f"{len(alerts)} detection alert/notice row(s)",
                details={
                    "alert_count": len(alerts),
                    "connectors": sorted(connector_rows)[:32],
                    "signatures": [
                        _text(item.get("signature"), 240)
                        for item in alerts[:20]
                        if _text(item.get("signature"), 240)
                    ],
                },
            )
        )
        signals.append(
            _signal(
                "adversarial_notable_events",
                summary=observation.summary,
                details={
                    "event_count": payload.get("event_count"),
                    "notable_count": len(notable),
                    "alert_count": len(alerts),
                    "connector_count": len(connector_rows),
                    "endpoint_count": len(endpoints),
                    "truncated_input": bool(payload.get("truncated_input")),
                },
            )
        )
        coverage.append(
            _coverage(
                "adversarial_telemetry",
                observation.target or observation.source_capability or "telemetry",
                "observed" if payload.get("event_count") else "observed_negative",
                summary=observation.summary,
                details={
                    "event_count": payload.get("event_count"),
                    "provider_count": len(provider_rows),
                    "connector_count": len(connector_rows),
                    "notable_count": len(notable),
                    "alert_count": len(alerts),
                    "endpoint_count": len(endpoints),
                    "truncated_input": bool(payload.get("truncated_input")),
                },
            )
        )
        return assets, coverage, signals, []
    if kind == "vuln_sarif_report":
        return _normalize_sarif(payload, observation)
    if kind == "supply_chain_osv_records":
        return _normalize_osv(payload, observation)
    if kind.startswith(("crypto_", "number_theory")):
        surface = "crypto"
    elif kind.startswith(("binary_", "mobile_apk")):
        surface = "binary"
    elif kind.startswith(("pwn_", "rop_")):
        surface = "pwn"
    elif kind.startswith("forensics_"):
        surface = "forensics"
    elif kind in {"process", "process_result", "shell_result", "python_result", "quickjs_result"}:
        surface = "process"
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
    artifact_value = _text(
        payload.get("source")
        or payload.get("path")
        or payload.get("file")
        or observation.target
        or observation.source_capability
        or "artifact",
        1024,
    )
    attributes: dict[str, Any] = {}
    for key in (
        "format",
        "architecture",
        "elf_class",
        "bits",
        "size",
        "recognized",
        "valid",
        "file_type",
        "media_type",
        "event_count",
        "entry_count",
        "object_count",
        "table_count",
        "signal_name",
        "thread_count",
        "mapping_count",
        "gadget_count",
    ):
        value = payload.get(key)
        if isinstance(value, (str, int, float, bool)) or value is None:
            attributes[key] = value
    if payload.get("truncated") is True:
        attributes["truncated"] = True
    if surface in {"binary", "pwn"}:
        assets.append(
            _asset(
                "core_dump" if kind == "pwn_elf_core" else "binary_artifact",
                artifact_value,
                attributes=attributes,
            )
        )
    elif surface == "forensics":
        assets.append(
            _asset(
                "forensic_artifact",
                artifact_value,
                attributes=attributes,
            )
        )
    return assets, coverage, signals, []


def _normalize_sarif(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    signals: list[CapabilitySignal] = []
    results = _mapping_list(payload.get("results"), limit=200)
    by_level: dict[str, int] = {}
    for row in results:
        level = _text(row.get("level"), 64) or "unknown"
        by_level[level] = by_level.get(level, 0) + 1
        locations = _mapping_list(row.get("locations"), limit=16)
        first_location = locations[0] if locations else {}
        region = first_location.get("region")
        region = region if isinstance(region, Mapping) else {}
        uri = _text(first_location.get("uri"), 1024)
        line = region.get("start_line") or region.get("startLine")
        rule_id = _text(row.get("rule_id"), 256) or "sarif-result"
        location_key = uri or _text(payload.get("source") or observation.target, 1024)
        value = f"{rule_id}:{location_key}:{line}" if line else f"{rule_id}:{location_key}"
        suppressed = bool(_mapping_list(row.get("suppressions"), limit=16))
        assets.append(
            _asset(
                "vulnerability",
                value,
                attributes={
                    "rule_id": rule_id,
                    "level": level,
                    "kind": _text(row.get("kind"), 64),
                    "location_count": len(locations),
                    "code_flow_count": len(_mapping_list(row.get("code_flows"), limit=16)),
                    "suppressed": suppressed,
                    "truncated": bool(row.get("truncated")),
                    "message": _text(row.get("message"), 512),
                },
            )
        )
    signals.append(
        _signal(
            "vulnerability_scan_results",
            summary=observation.summary,
            details={
                "result_count": len(results),
                "total_results": payload.get("total_results"),
                "by_level": by_level,
                "truncated": bool(payload.get("truncated")),
            },
        )
    )
    coverage = [
        _coverage(
            "vulnerability",
            _text(payload.get("source") or observation.target or "sarif", 1024),
            "observed" if results else "observed_negative",
            summary=observation.summary,
            details={
                "result_count": len(results),
                "rule_count": len(_mapping_list(payload.get("rules"), limit=1000)),
                "truncated": bool(payload.get("truncated")),
            },
        )
    ]
    return assets, coverage, signals, []


def _normalize_osv(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    relations: list[CapabilityRelation] = []
    asset_seen: set[tuple[str, str]] = set()
    relation_seen: set[tuple[str, str, str, str, str]] = set()
    records = _mapping_list(payload.get("records"), limit=200)
    for record in records:
        advisory_id = _text(record.get("id"), 256)
        if not advisory_id:
            continue
        asset_key = ("advisory", advisory_id)
        if asset_key not in asset_seen:
            asset_seen.add(asset_key)
            assets.append(
                _asset(
                    "advisory",
                    advisory_id,
                    attributes={
                        "summary": _text(record.get("summary"), 512),
                        "aliases": list(_strings(record.get("aliases"), limit=32)),
                        "severity": list(_strings(record.get("severity"), limit=16)),
                        "truncated": bool(record.get("truncated")),
                    },
                )
            )
        for affected in _mapping_list(record.get("affected"), limit=64):
            package = affected.get("package")
            package = package if isinstance(package, Mapping) else {}
            ecosystem = _text(package.get("ecosystem"), 128)
            name = _text(package.get("name"), 512)
            if not name:
                continue
            package_value = f"{ecosystem}:{name}" if ecosystem else name
            package_key = ("package", package_value)
            if package_key not in asset_seen:
                asset_seen.add(package_key)
                assets.append(
                    _asset(
                        "package",
                        package_value,
                        attributes={"ecosystem": ecosystem, "name": name},
                    )
                )
            relation_key = ("affects", "advisory", advisory_id, "package", package_value)
            if relation_key not in relation_seen:
                relation_seen.add(relation_key)
                relations.append(
                    _relation(
                        "affects",
                        "advisory",
                        advisory_id,
                        "package",
                        package_value,
                    )
                )
    signals = [
        _signal(
            "supply_chain_advisory_records",
            summary=observation.summary,
            details={
                "record_count": len(records),
                "total_records": payload.get("record_count"),
                "issue_count": len(_strings(payload.get("issues"), limit=64)),
                "truncated": bool(payload.get("truncated")),
            },
        )
    ]
    coverage = [
        _coverage(
            "supply_chain_osv",
            _text(payload.get("source") or observation.target or "osv", 1024),
            "observed" if records else "observed_negative",
            summary=observation.summary,
            details={
                "record_count": len(records),
                "affected_package_count": sum(
                    1 for item in assets if item.asset_type == "package"
                ),
                "truncated": bool(payload.get("truncated")),
            },
        )
    ]
    return assets, coverage, signals, relations


__all__ = ["_normalize_technical", "is_technical_result_kind"]
