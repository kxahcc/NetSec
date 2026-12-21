"""Operator source-registry capability-result normalization."""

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


def normalize_osint_registry_result(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    subject = _text(payload.get("subject") or observation.target, 512)
    loaded = payload.get("registry_loaded") is True
    matches = _mapping_list(payload.get("matches"), limit=64)
    for match in matches:
        domain = _text(match.get("domain"), 512)
        organization = _text(match.get("organization"), 256)
        value = organization or domain
        if not value:
            continue
        assets.append(
            _asset(
                "organization",
                value,
                attributes={
                    "source_domain": domain,
                    "source_type": _text(match.get("source_type"), 64),
                    "vetted": bool(match.get("vetted")),
                    "reputation": match.get("reputation"),
                    "reputation_source": _text(
                        match.get("reputation_source"),
                        64,
                    ),
                    "categories": list(_strings(match.get("categories"), limit=32)),
                    "match_kind": _text(match.get("match_kind"), 64),
                },
            )
        )
        signals.append(
            _signal(
                "osint_source_registry_match",
                summary=observation.summary,
                details={
                    "organization": organization,
                    "domain": domain,
                    "source_type": _text(match.get("source_type"), 64),
                    "vetted": bool(match.get("vetted")),
                    "match_kind": _text(match.get("match_kind"), 64),
                    "reputation_source": _text(
                        match.get("reputation_source"),
                        64,
                    ),
                },
            )
        )
    state = "observed" if matches else "observed_negative" if loaded else "unavailable"
    coverage.append(
        _coverage(
            "osint_source_registry",
            subject or observation.target or "source_registry",
            state,
            summary=observation.summary,
            details={
                "registry_loaded": loaded,
                "match_count": len(matches),
                "truncated": bool(payload.get("truncated")),
                "reason": _text(payload.get("reason"), 512),
            },
        )
    )
    return assets, coverage, signals


__all__ = ["normalize_osint_registry_result"]
