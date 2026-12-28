"""Bounded evidence projections shared by Kernel claim/Judge paths."""

from __future__ import annotations

import json
from typing import Any, Sequence

from netsec_runtime_v3_contracts import (
    PLATFORM_ONLY_MODEL_FIELDS,
    Observation,
)

from agent.verification.evidence_redaction import (
    redact_evidence_text,
    redact_evidence_value,
)


def claim_evidence_refs(
    observations: Sequence[Observation],
    *,
    limit: int = 32,
) -> tuple[str, ...]:
    selected: list[str] = []
    seen: set[str] = set()
    for observation in reversed(observations):
        if observation.kind == "verdict" and observation.status != "ok":
            # A rejected/inconclusive claim does not close the evidence window:
            # the model must be able to correct it using earlier evidence plus
            # any new observations instead of being forced to re-observe facts.
            continue
        if observation.kind in {"verdict", "model_observation", "claim_error"}:
            if selected:
                break
            continue
        for evidence in reversed(observation.evidence_refs):
            if evidence.evidence_id in seen:
                continue
            seen.add(evidence.evidence_id)
            selected.append(evidence.evidence_id)
            if len(selected) >= limit:
                return tuple(reversed(selected))
    return tuple(reversed(selected))


def judge_evidence_payload(
    evidence_ledger: Any | None,
    claim: Any,
    observations: Sequence[Observation],
) -> tuple[dict[str, Any], ...]:
    """Project the same bounded observed content the agent saw to the Judge."""

    if evidence_ledger is None:
        return ()
    observations_by_id = {
        observation.observation_id: observation for observation in observations
    }
    rows: list[dict[str, Any]] = []
    for evidence_id in claim.evidence_refs:
        record = evidence_ledger.evidence(evidence_id)
        row = record.model_dump(mode="json")
        observation = observations_by_id.get(record.observation_id)
        if observation is not None:
            visible_payload = {
                str(key): value
                for key, value in observation.payload.items()
                if str(key).casefold() not in PLATFORM_ONLY_MODEL_FIELDS
                and str(key).casefold() not in {"artifact_ids", "usage"}
            }
            projected_payload = redact_evidence_value(
                visible_payload,
                max_items=16,
                max_text=800,
                preserve_flags=True,
            )
            if (
                len(
                    json.dumps(
                        projected_payload,
                        ensure_ascii=False,
                        default=str,
                    )
                )
                > 4000
            ):
                excerpt = str(observation.payload.get("output_excerpt") or "")
                if not excerpt:
                    excerpt = json.dumps(
                        projected_payload,
                        ensure_ascii=False,
                        default=str,
                    )
                projected_payload = {
                    "truncated": True,
                    "output_excerpt": redact_evidence_text(
                        excerpt,
                        2500,
                        preserve_flags=True,
                    ),
                }
            row["observed"] = {
                "status": observation.status,
                "summary": redact_evidence_text(
                    observation.summary,
                    1000,
                    preserve_flags=True,
                ),
                "error_code": (
                    observation.error_code.value
                    if observation.error_code is not None
                    else ""
                ),
                "trust_level": observation.trust_level,
                "payload": projected_payload,
            }
        rows.append(row)
    return tuple(rows)


__all__ = ["claim_evidence_refs", "judge_evidence_payload"]
