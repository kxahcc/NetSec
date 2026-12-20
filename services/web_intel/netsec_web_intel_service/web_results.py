"""Web and API capability-result normalizers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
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
from .values import canonical_host as _canonical_host, canonical_url as _canonical_url


__all__ = ["normalize_web_result"]


def normalize_web_result(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    if kind in {"http_response", "osint_http_response", "browser", "web_session"}:
        raw_url = (
            payload.get("url")
            or observation.target
            or payload.get("href")
        )
        url = _canonical_url(raw_url)
        surface = (
            "http"
            if kind == "http_response"
            else "browser_auth"
            if kind == "web_session"
            else "browser"
        )
        if url:
            assets.append(
                _asset(
                    "url",
                    url,
                    attributes={
                        "status": payload.get("status"),
                        "cookie_names": list(_strings(payload.get("cookie_names"))[:64]),
                    },
                )
            )
            hosts = _canonical_host(urlsplit(url).hostname)
            if hosts:
                assets.append(_asset("domain", hosts))
        state = "observed"
        if kind == "http_response" and observation.status != "ok":
            state = "observed_negative"
        coverage.append(
            _coverage(
                surface,
                url or observation.target or kind,
                state,
                summary=observation.summary,
                details={
                    "http_status": payload.get("status"),
                    "login_form_present": payload.get("login_form_present"),
                    "cookie_names": list(_strings(payload.get("cookie_names"))[:64]),
                    "body_truncated": payload.get("body_truncated"),
                },
            )
        )
    elif kind in {"api_schema", "api_graphql_schema", "api_asyncapi", "api_grpc_proto"}:
        subject = observation.target or _text(payload.get("source"), 512) or kind
        if kind == "api_schema":
            operations = _mapping_list(payload.get("operations"), limit=512)
            for operation in operations:
                path = _text(operation.get("path"), 512)
                method = _text(operation.get("method"), 16).upper()
                if path and method:
                    assets.append(
                        _asset(
                            "api_endpoint",
                            f"{method} {path}",
                            attributes={
                                "operation_id": operation.get("operation_id"),
                                "security": operation.get("security") or [],
                            },
                        )
                    )
            for server in payload.get("servers") or ():
                if isinstance(server, Mapping):
                    raw = server.get("url")
                else:
                    raw = server
                url = _canonical_url(raw)
                if url:
                    assets.append(_asset("url", url))
            operation_count = len(operations)
            detail = {"operation_count": operation_count}
        elif kind == "api_graphql_schema":
            operations = payload.get("operations")
            total = 0
            if isinstance(operations, Mapping):
                for operation_type in ("query", "mutation", "subscription"):
                    rows = operations.get(operation_type)
                    if isinstance(rows, Sequence) and not isinstance(rows, (str, bytes)):
                        for row in rows[:256]:
                            if isinstance(row, Mapping):
                                name = _text(row.get("name"), 256)
                            else:
                                name = _text(row, 256)
                            if name:
                                assets.append(
                                    _asset("api_endpoint", f"graphql:{operation_type}:{name}")
                                )
                            total += 1
            operation_count = total
            detail = {"operation_count": operation_count}
        elif kind == "api_grpc_proto":
            services = _mapping_list(payload.get("services"), limit=256)
            for service in services:
                service_name = _text(service.get("name"), 256)
                for rpc in _mapping_list(service.get("rpcs"), limit=256):
                    rpc_name = _text(rpc.get("name"), 256)
                    if service_name and rpc_name:
                        assets.append(
                            _asset("api_endpoint", f"grpc:{service_name}/{rpc_name}")
                        )
            operation_count = sum(
                len(_mapping_list(item.get("rpcs"), limit=256))
                for item in services
            )
            detail = {"service_count": len(services), "rpc_count": operation_count}
        else:
            servers = _mapping_list(payload.get("servers"), limit=128)
            channels = _mapping_list(payload.get("channels"), limit=256)
            for server in servers:
                url = _canonical_url(server.get("url") or server.get("host"))
                if url:
                    assets.append(_asset("url", url))
            for channel in channels:
                address = _text(channel.get("address") or channel.get("name"), 512)
                if address:
                    assets.append(_asset("api_channel", address))
            operation_count = len(channels)
            detail = {"server_count": len(servers), "channel_count": len(channels)}
        coverage.append(
            _coverage(
                "api_schema",
                subject,
                "observed",
                summary=observation.summary,
                details=detail,
            )
        )
    elif kind == "api_openapi_diff":
        subject = observation.target or _text(payload.get("candidate"), 512) or kind
        operations: list[str] = []
        for change in _mapping_list(payload.get("changed_operations"), limit=256):
            operation_id = _text(change.get("operation"), 512)
            if operation_id:
                operations.append(operation_id)
        signals.append(
            _signal(
                "api_contract_diff",
                summary=observation.summary,
                details={
                    "operation_count_before": payload.get("operation_count_before"),
                    "operation_count_after": payload.get("operation_count_after"),
                    "changed_operation_count": len(operations),
                },
            )
        )
        coverage.append(
            _coverage(
                "api_contract",
                subject,
                "observed",
                summary=observation.summary,
                details={"changed_operations": operations[:64]},
            )
        )
    return assets, coverage, signals


