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
    "mobile_",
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
    "network_tunnel",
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


def _normalize_decompilation(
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
    source = _text(
        payload.get("source") or observation.target or "binary",
        1024,
    )
    backend = _text(payload.get("backend"), 80) or "unknown"
    binary_value = f"{backend}:{source}"
    output_path = _text(payload.get("output_path"), 1024)
    output_archive = payload.get("output_archive")
    output_archive = output_archive if isinstance(output_archive, Mapping) else {}
    assets.append(
        _asset(
            "binary_artifact",
            binary_value,
            attributes={
                "backend": backend,
                "sha256": _text(payload.get("sha256"), 128),
                "size": payload.get("size"),
                "truncated": bool(payload.get("truncated")),
                "output_path": output_path,
            },
        )
    )
    truncated = bool(payload.get("truncated"))
    if kind == "binary_decompilation":
        functions = _mapping_list(payload.get("functions"), limit=500)
        projected = 0
        for row in functions[:200]:
            name = _text(row.get("name"), 512) or "unnamed"
            entry = _text(row.get("entry_point"), 128)
            function_value = f"{binary_value}:{entry or 'unknown'}:{name}"
            assets.append(
                _asset(
                    "binary_function",
                    function_value,
                    attributes={
                        "backend": backend,
                        "entry_point": entry,
                        "pseudocode_chars": len(str(row.get("pseudocode") or "")),
                        "pseudocode_truncated": bool(
                            row.get("pseudocode_truncated")
                        ),
                    },
                )
            )
            relations.append(
                _relation(
                    "decompiled_from",
                    "binary_function",
                    function_value,
                    "binary_artifact",
                    binary_value,
                    attributes={"backend": backend},
                )
            )
            projected += 1
        truncated = truncated or len(functions) > projected or projected >= 200
        signals.append(
            _signal(
                "binary_decompilation_completed",
                summary=observation.summary,
                details={
                    "backend": backend,
                    "function_count": payload.get(
                        "function_count",
                        len(functions),
                    ),
                    "projected_functions": projected,
                    "truncated": truncated,
                    "output_path": output_path,
                    "output_bytes": payload.get("output_bytes"),
                },
            )
        )
        coverage.append(
            _coverage(
                "binary_decompilation",
                binary_value,
                "observed" if functions else "observed_negative",
                summary=observation.summary,
                details={
                    "backend": backend,
                    "function_count": len(functions),
                    "projected_functions": projected,
                    "truncated": truncated,
                    "output_path": output_path,
                    "output_bytes": payload.get("output_bytes"),
                },
            )
        )
        return assets, coverage, signals, relations
    files = _mapping_list(payload.get("files"), limit=1000)
    class_projected = 0
    method_projected = 0
    for row in files[:300]:
        path = _text(row.get("path"), 1024)
        if not path:
            continue
        file_value = f"{binary_value}:{path}"
        package = _text(row.get("package"), 256)
        classes = _strings(row.get("classes"), limit=128)
        methods = _mapping_list(row.get("methods"), limit=256)
        assets.append(
            _asset(
                "mobile_source_file",
                file_value,
                attributes={
                    "package": package,
                    "class_count": len(classes),
                    "method_count": len(methods),
                    "source_truncated": bool(row.get("source_truncated")),
                },
            )
        )
        relations.append(
            _relation(
                "decompiled_from",
                "mobile_source_file",
                file_value,
                "binary_artifact",
                binary_value,
                attributes={"backend": backend},
            )
        )
        for class_name in classes[:64]:
            if class_projected >= 300:
                truncated = True
                break
            class_value = f"{package}.{class_name}" if package else class_name
            assets.append(
                _asset(
                    "mobile_class",
                    class_value,
                    attributes={"source_file": path, "package": package},
                )
            )
            relations.append(
                _relation(
                    "contains_class",
                    "mobile_source_file",
                    file_value,
                    "mobile_class",
                    class_value,
                )
            )
            class_projected += 1
        for method in methods[:64]:
            if method_projected >= 400:
                truncated = True
                break
            method_name = _text(method.get("name"), 256)
            if not method_name:
                continue
            line = method.get("line")
            method_value = f"{path}:{line or 0}:{method_name}"
            assets.append(
                _asset(
                    "mobile_method",
                    method_value,
                    attributes={
                        "source_file": path,
                        "name": method_name,
                        "line": line,
                    },
                )
            )
            relations.append(
                _relation(
                    "declares_method",
                    "mobile_source_file",
                    file_value,
                    "mobile_method",
                    method_value,
                )
            )
            method_projected += 1
    truncated = truncated or len(files) > 300
    signals.append(
        _signal(
            "mobile_decompilation_completed",
            summary=observation.summary,
            details={
                "backend": backend,
                "file_count": payload.get("file_count", len(files)),
                "class_count": payload.get("class_count", class_projected),
                "method_count": payload.get("method_count", method_projected),
                "projected_classes": class_projected,
                "projected_methods": method_projected,
                "truncated": truncated,
                "output_path": output_path,
                "output_archive": output_archive,
            },
        )
    )
    coverage.append(
        _coverage(
            "mobile_decompilation",
            binary_value,
            "observed" if files else "observed_negative",
            summary=observation.summary,
            details={
                "backend": backend,
                "file_count": len(files),
                "class_count": class_projected,
                "method_count": method_projected,
                "truncated": truncated,
                "output_path": output_path,
                "output_archive_bytes": output_archive.get("bytes"),
                "output_archive_files": output_archive.get("file_count"),
            },
        )
    )
    return assets, coverage, signals, relations


def _normalize_fuzz_run(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    binary = _text(payload.get("binary") or observation.target, 1024)
    stats = payload.get("stats")
    stats = dict(stats) if isinstance(stats, Mapping) else {}
    output_archive = payload.get("output_archive")
    output_archive = output_archive if isinstance(output_archive, Mapping) else {}
    assets.append(
        _asset(
            "fuzz_campaign",
            binary,
            attributes={
                "engine": _text(payload.get("engine"), 80) or "afl-fuzz",
                "duration_seconds": payload.get("duration_seconds"),
                "execs_done": stats.get("execs_done"),
                "crash_count": payload.get("crash_count", 0),
                "hang_count": payload.get("hang_count", 0),
                "output_path": _text(payload.get("output_path"), 1024),
            },
        )
    )
    for row in _mapping_list(payload.get("crashes"), limit=128):
        name = _text(row.get("name"), 300)
        if name:
            assets.append(
                _asset(
                    "fuzz_crash",
                    f"{binary}:{name}",
                    attributes={
                        "size": row.get("size"),
                        "sha256": _text(row.get("sha256"), 128),
                    },
                )
            )
    signals = [
        _signal(
            "vulnerability_fuzz_results",
            summary=observation.summary,
            details={
                "execs_done": stats.get("execs_done"),
                "paths_total": stats.get("paths_total"),
                "crash_count": payload.get("crash_count", 0),
                "hang_count": payload.get("hang_count", 0),
                "queue_count": payload.get("queue_count", 0),
                "truncated": bool(payload.get("truncated")),
                "output_path": _text(payload.get("output_path"), 1024),
                "output_archive_bytes": output_archive.get("bytes"),
                "output_archive_files": output_archive.get("file_count"),
            },
        )
    ]
    coverage = [
        _coverage(
            "vulnerability_fuzz",
            binary,
            "observed",
            summary=observation.summary,
            details={
                "duration_seconds": payload.get("duration_seconds"),
                "execs_done": stats.get("execs_done"),
            },
        ),
        _coverage(
            "vulnerability_fuzzer_findings",
            binary,
            "observed" if int(payload.get("crash_count") or 0) else "observed_negative",
            summary=observation.summary,
            details={"crash_count": payload.get("crash_count", 0)},
        ),
    ]
    return assets, coverage, signals, []


def _normalize_callback(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    listener = _text(payload.get("listener_id"), 160) or "default"
    assets = [
        _asset(
            "callback_listener",
            listener,
            attributes={
                "running": bool(payload.get("running")),
                "listening": bool(payload.get("listening")),
                "port": payload.get("port"),
            },
        )
    ]
    relations: list[CapabilityRelation] = []
    received = payload.get("received")
    if isinstance(received, Mapping):
        digest = _text(received.get("sha256"), 128)
        if digest:
            payload_value = f"{listener}:{digest}"
            assets.append(
                _asset(
                    "callback_payload",
                    payload_value,
                    attributes={
                        "peer": _text(received.get("peer"), 200),
                        "bytes": received.get("bytes"),
                        "reached_limit": bool(received.get("reached_limit")),
                        "sha256": digest,
                    },
                )
            )
            relations.append(
                _relation(
                    "received_callback",
                    "callback_listener",
                    listener,
                    "callback_payload",
                    payload_value,
                    attributes={"peer": _text(received.get("peer"), 200)},
                )
            )
    signals = [
        _signal(
            "adversarial_callback_state",
            summary=observation.summary,
            details={
                "listener_id": listener,
                "running": bool(payload.get("running")),
                "listening": bool(payload.get("listening")),
                "received": isinstance(received, Mapping),
                "timed_out": bool(payload.get("timed_out")),
            },
        )
    ]
    coverage = [
        _coverage(
            "adversarial_callback",
            listener,
            "observed" if isinstance(received, Mapping) else "observed_negative",
            summary=observation.summary,
            details={"received": isinstance(received, Mapping)},
        )
    ]
    return assets, coverage, signals, relations


def _normalize_tunnel(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    tunnel_id = _text(payload.get("tunnel_id"), 1024) or observation.target or "tunnel"
    local_listener = _text(payload.get("local_listener"), 256)
    target = _text(payload.get("target"), 1024)
    running = bool(payload.get("running"))
    listener_verified = bool(running and payload.get("listener_verified"))
    verification_method = _text(payload.get("verification_method"), 120)
    assets = [
        _asset(
            "network_tunnel",
            tunnel_id,
            attributes={
                "running": running,
                "listener_verified": listener_verified,
                "verification_method": verification_method,
                "local_listener": local_listener,
                "target": target,
                "pivot": _text(payload.get("pivot"), 512),
            },
        )
    ]
    relations: list[CapabilityRelation] = []
    if local_listener and target:
        assets.extend(
            (
                _asset("network_endpoint", local_listener),
                _asset("network_endpoint", target),
            )
        )
        relations.append(
            _relation(
                "forwards_to",
                "network_endpoint",
                local_listener,
                "network_endpoint",
                target,
                attributes={
                    "tunnel_id": tunnel_id,
                    "pivot": _text(payload.get("pivot"), 512),
                    "running": running,
                    "listener_verified": listener_verified,
                },
            )
        )
    signals = [
        _signal(
            "network_tunnel_state",
            summary=observation.summary,
            details={
                "tunnel_id": tunnel_id,
                "running": running,
                "listener_verified": listener_verified,
                "verification_method": verification_method,
                "local_listener": local_listener,
                "target": target,
            },
        )
    ]
    coverage = [
        _coverage(
            "network_pivot",
            target or tunnel_id,
            "observed" if listener_verified else "unknown",
            summary=observation.summary,
            details={
                "tunnel_id": tunnel_id,
                "running": running,
                "listener_verified": listener_verified,
                "verification_method": verification_method,
            },
        )
    ]
    return assets, coverage, signals, relations


def _normalize_heap_surface(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    source = _text(payload.get("source") or observation.target, 1024)
    binary_value = f"libc:{source}"
    assets = [
        _asset(
            "binary_artifact",
            binary_value,
            attributes={
                "sha256": _text(payload.get("sha256"), 128),
                "size": payload.get("size"),
                "glibc_version": _text(payload.get("glibc_version"), 80),
                "build_id": _text(payload.get("build_id"), 256),
                "truncated": bool(payload.get("truncated")),
            },
        )
    ]
    relations: list[CapabilityRelation] = []
    symbols = payload.get("heap_symbols")
    symbols = symbols if isinstance(symbols, Mapping) else {}
    for index, (name, declaration) in enumerate(symbols.items()):
        if index >= 128:
            break
        clean_name = _text(name, 256)
        if not clean_name:
            continue
        symbol_value = f"{binary_value}:{clean_name}"
        assets.append(
            _asset(
                "binary_symbol",
                symbol_value,
                attributes={"declaration": _text(declaration, 512)},
            )
        )
        relations.append(
            _relation(
                "contains_symbol",
                "binary_artifact",
                binary_value,
                "binary_symbol",
                symbol_value,
                attributes={"name": clean_name},
            )
        )
    signals = [
        _signal(
            "pwn_heap_surface",
            summary=observation.summary,
            details={
                "glibc_version": _text(payload.get("glibc_version"), 80),
                "build_id": _text(payload.get("build_id"), 256),
                "heap_symbol_count": len(symbols),
                "truncated": bool(payload.get("truncated")),
            },
        )
    ]
    coverage = [
        _coverage(
            "pwn_heap_surface",
            binary_value,
            "observed" if symbols else "observed_negative",
            summary=observation.summary,
            details={
                "glibc_version": _text(payload.get("glibc_version"), 80),
                "heap_symbol_count": len(symbols),
            },
        )
    ]
    return assets, coverage, signals, relations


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
    if kind in {"binary_decompilation", "mobile_decompilation"}:
        return _normalize_decompilation(kind, payload, observation)
    if kind == "vuln_fuzz_run":
        return _normalize_fuzz_run(payload, observation)
    if kind == "adversarial_callback":
        return _normalize_callback(payload, observation)
    if kind == "network_tunnel":
        return _normalize_tunnel(payload, observation)
    if kind == "pwn_heap_surface":
        return _normalize_heap_surface(payload, observation)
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
                    "source_mode": _text(payload.get("source_mode"), 80),
                    "cursor": dict(payload.get("cursor"))
                    if isinstance(payload.get("cursor"), Mapping)
                    else {},
                    "captured_bytes": payload.get("captured_bytes"),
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
                    "source_mode": _text(payload.get("source_mode"), 80),
                    "cursor": dict(payload.get("cursor"))
                    if isinstance(payload.get("cursor"), Mapping)
                    else {},
                    "captured_bytes": payload.get("captured_bytes"),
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
                "analysis_format": _text(payload.get("analysis_format"), 80),
                "engine": _text(payload.get("engine"), 80),
                "engine_version": _text(payload.get("engine_version"), 160),
                "rule_source": _text(payload.get("rule_source"), 80),
                "report_path": _text(payload.get("report_path"), 1024),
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
                "analysis_format": _text(payload.get("analysis_format"), 80),
                "engine": _text(payload.get("engine"), 80),
                "engine_version": _text(payload.get("engine_version"), 160),
                "rule_source": _text(payload.get("rule_source"), 80),
                "report_path": _text(payload.get("report_path"), 1024),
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
