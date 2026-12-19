"""CTF and evaluator capability-result normalization."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import Observation

from .runtime_v3_capability_result_common import (
    _coverage,
    _mapping_list,
    _signal,
    _text,
)
from .runtime_v3_capability_result_models import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilityDelivery,
    CapabilitySignal,
)


def _normalize_ctf(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    CapabilityDelivery | None,
]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    delivery: CapabilityDelivery | None = None
    if kind == "flag_candidates":
        candidates = _mapping_list(payload.get("candidates"), limit=128)
        for candidate in candidates:
            value = _text(candidate.get("value"), 1000)
            if value:
                value_sha256 = hashlib.sha256(value.encode("utf-8")).hexdigest()
                pattern = _text(candidate.get("pattern"), 1000)
                signals.append(
                    _signal(
                        "flag_candidate",
                        summary=observation.summary,
                        details={
                            "value_sha256": value_sha256,
                            "value_length": len(value),
                            "offset": candidate.get("offset"),
                            "pattern_sha256": (
                                hashlib.sha256(pattern.encode("utf-8")).hexdigest()
                                if pattern
                                else ""
                            ),
                            "verified": False,
                        },
                    )
                )
        first_value = _text(candidates[0].get("value"), 1000) if candidates else ""
        delivery = CapabilityDelivery(
            kind="flag_candidate",
            status="unverified",
            answer_present=bool(candidates),
            answer="",
            answer_sha256=(
                hashlib.sha256(first_value.encode("utf-8")).hexdigest()
                if first_value
                else ""
            ),
        )
        coverage.append(
            _coverage(
                "ctf_flag_scan",
                observation.target or "challenge_input",
                "observed" if candidates else "observed_negative",
                summary=observation.summary,
                details={"candidate_count": len(candidates)},
            )
        )
    elif kind in {"evaluator", "evaluator_submission"}:
        explicit_status = _text(payload.get("status"), 32).casefold()
        if explicit_status in {
            "accepted",
            "rejected",
            "pending",
            "unknown",
            "unreachable",
        }:
            raw_status = explicit_status
        elif kind == "evaluator":
            accepted = payload.get("accepted")
            if accepted is True:
                raw_status = "accepted"
            elif observation.status == "pending":
                raw_status = "pending"
            elif observation.status == "error":
                raw_status = "rejected"
            else:
                raw_status = "unknown"
        else:
            raw_status = _text(observation.status, 32).casefold()
        if raw_status not in {"accepted", "rejected", "pending", "unknown"}:
            raw_status = "unknown"
        score = payload.get("score")
        delivery = CapabilityDelivery(
            kind="evaluator",
            status=raw_status,  # type: ignore[arg-type]
            submission_id=_text(payload.get("submission_id"), 512),
            score=float(score) if isinstance(score, (int, float)) else None,
        )
        coverage.append(
            _coverage(
                "evaluator",
                observation.target or "official_evaluator",
                "observed",
                summary=observation.summary,
                details={
                    "status": raw_status,
                    "submission_id": _text(payload.get("submission_id"), 512),
                },
            )
        )
    return assets, coverage, signals, delivery


