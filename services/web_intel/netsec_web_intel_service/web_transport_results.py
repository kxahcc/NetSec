"""WebSocket and gRPC transport capability-result normalizers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilitySignal,
    Observation,
    bounded_text as _text,
    capability_asset as _asset,
    capability_coverage as _coverage,
    capability_signal as _signal,
)

from .values import canonical_host as _canonical_host, canonical_url as _canonical_url


def normalize_web_transport_result(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    if kind == "api_websocket_transcript":
        url = _canonical_url(payload.get("url") or observation.target)
        host = ""
        port = None
        if url:
            try:
                parsed = urlsplit(url)
                host = _canonical_host(parsed.hostname)
                port = parsed.port or (443 if parsed.scheme == "wss" else 80)
            except ValueError:
                host = ""
                port = None
            assets.append(
                _asset(
                    "url",
                    url,
                    attributes={
                        "subprotocol": payload.get("subprotocol"),
                        "frame_count": payload.get("frame_count"),
                    },
                )
            )
        if host:
            assets.append(_asset("domain", host))
            assets.append(
                _asset(
                    "service",
                    f"{urlsplit(url).scheme}://{host}:{port}",
                    attributes={"transport": "websocket"},
                )
            )
        coverage.append(
            _coverage(
                "websocket",
                url or observation.target or "websocket",
                "observed" if observation.status == "ok" else "unknown",
                summary=observation.summary,
                details={
                    "frame_count": payload.get("frame_count"),
                    "total_bytes": payload.get("total_bytes"),
                    "timed_out": bool(payload.get("timed_out")),
                    "truncated": bool(payload.get("truncated")),
                },
            )
        )
        signals.append(
            _signal(
                "websocket_transport",
                summary=observation.summary,
                details={
                    "subprotocol": _text(payload.get("subprotocol"), 128),
                    "sent_count": payload.get("sent_count"),
                    "sent_bytes": payload.get("sent_bytes"),
                    "frame_count": payload.get("frame_count"),
                    "total_bytes": payload.get("total_bytes"),
                    "timed_out": bool(payload.get("timed_out")),
                    "close_code": payload.get("close_code"),
                    "truncated": bool(payload.get("truncated")),
                },
            )
        )
        return assets, coverage, signals

    if kind == "api_grpc_health":
        target = _text(payload.get("target") or observation.target, 512)
        service = _text(payload.get("service"), 256)
        if target:
            assets.append(
                _asset(
                    "service",
                    f"grpc://{target}",
                    attributes={
                        "service": service,
                        "tls": bool(payload.get("tls")),
                        "health_status": _text(payload.get("health_status"), 64),
                    },
                )
            )
        coverage.append(
            _coverage(
                "grpc_health",
                target or observation.target or "grpc_target",
                "observed" if observation.status == "ok" else "unknown",
                summary=observation.summary,
                details={
                    "service": service,
                    "health_status": _text(payload.get("health_status"), 64),
                    "rpc_status": _text(payload.get("rpc_status"), 64),
                },
            )
        )
        signals.append(
            _signal(
                "grpc_health",
                summary=observation.summary,
                details={
                    "target": target,
                    "service": service,
                    "tls": bool(payload.get("tls")),
                    "health_status": _text(payload.get("health_status"), 64),
                    "rpc_status": _text(payload.get("rpc_status"), 64),
                },
            )
        )
    return assets, coverage, signals


def normalize_web_rpc_result(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    if kind != "api_grpc_response":
        return assets, coverage, signals
    target = _text(payload.get("target") or observation.target, 512)
    method = _text(payload.get("method"), 512)
    rpc_status = _text(payload.get("rpc_status"), 64)
    if target:
        assets.append(
            _asset(
                "service",
                f"grpc://{target}",
                attributes={"method": method, "rpc_status": rpc_status},
            )
        )
    coverage.append(
        _coverage(
            "grpc_rpc",
            target or observation.target or "grpc_target",
            "observed" if observation.status == "ok" else "unknown",
            summary=observation.summary,
            details={
                "method": method,
                "rpc_status": rpc_status,
                "response_truncated": bool(payload.get("response_truncated")),
            },
        )
    )
    signals.append(
        _signal(
            "grpc_rpc_response",
            summary=observation.summary,
            details={
                "target": target,
                "method": method,
                "tls": bool(payload.get("tls")),
                "rpc_status": rpc_status,
                "response_truncated": bool(payload.get("response_truncated")),
            },
        )
    )
    return assets, coverage, signals


__all__ = ["normalize_web_rpc_result", "normalize_web_transport_result"]
