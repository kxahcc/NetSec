"""Normalize operator-declared external CLI projections into capability results."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilityRelation,
    CapabilitySignal,
    Observation,
)


def _rows(
    value: Any,
    model: Any,
    *,
    label: str,
    errors: list[str],
) -> list[Any]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return []
    normalized: list[Any] = []
    for index, raw in enumerate(value[:256]):
        try:
            normalized.append(model.model_validate(raw))
        except ValueError as exc:
            errors.append(f"{label}[{index}]: {exc}")
    return normalized


def normalize_external_cli_result(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    errors: list[str] = []
    projected = payload.get("projected_result")
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    relations: list[CapabilityRelation] = []
    projection_active = isinstance(projected, Mapping)
    if projection_active:
        projected_map = dict(projected)
        assets = _rows(projected_map.get("assets"), CapabilityAsset, label="assets", errors=errors)
        coverage = _rows(projected_map.get("coverage"), CapabilityCoverage, label="coverage", errors=errors)
        signals = _rows(projected_map.get("signals"), CapabilitySignal, label="signals", errors=errors)
        relations = _rows(projected_map.get("relations"), CapabilityRelation, label="relations", errors=errors)
        for raw_error in list(projected_map.get("errors") or [])[:20]:
            errors.append(str(raw_error)[:500])
    for error in errors[:20]:
        signals.append(
            CapabilitySignal(
                signal_type="external_cli_projection_error",
                summary=error,
                details={"capability_id": observation.source_capability},
            )
        )

    parsed_present = "parsed_json" in payload
    parse_error = str(payload.get("parse_error") or "").strip()
    exit_code = payload.get("exit_code")
    details: dict[str, Any] = {
        "output_mode": str(payload.get("output_mode") or "text"),
        "parsed_json": parsed_present,
        "exit_code": exit_code if isinstance(exit_code, int) else None,
        "projected": projection_active,
        "asset_count": len(assets),
        "coverage_count": len(coverage),
        "signal_count": len(signals),
        "relation_count": len(relations),
    }
    if parse_error:
        details["parse_error"] = parse_error[:500]
    if not assets and not coverage and not signals and not relations:
        details["note"] = "no structured project projection was declared for this output"
    signals.append(
        CapabilitySignal(
            signal_type="external_cli_output",
            summary=str(observation.summary or "external CLI observation")[:2000],
            details=details,
        )
    )
    return assets, coverage, signals, relations


__all__ = ["normalize_external_cli_result"]
