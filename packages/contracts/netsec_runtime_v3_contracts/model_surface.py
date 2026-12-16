from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


PLATFORM_ONLY_MODEL_FIELDS = frozenset(
    {
        "approval_id",
        "artifact_id",
        "baseline_observation_id",
        "claim_id",
        "claim_repair",
        "cleanup_for",
        "cleanup_required",
        "cleanup_verified",
        "coverage_debt",
        "evidence_id",
        "evidence_refs",
        "finding_id",
        "mutation_id",
        "mutation_state",
        "obligation_id",
        "observation_id",
        "oracle_response_contract",
        "proof_debt",
        "readback_observation_id",
        "report_fields",
        "rollback_observation_id",
        "session",
        "session_id",
        "settlement",
        "side_effect_possible",
        "submission_id",
        "verdict_id",
    }
)


def platform_only_fields(
    values: Mapping[str, Any] | Sequence[str],
) -> tuple[str, ...]:
    keys = values.keys() if isinstance(values, Mapping) else values
    return tuple(
        sorted(
            {
                str(key)
                for key in keys
                if str(key).casefold() in PLATFORM_ONLY_MODEL_FIELDS
            }
        )
    )
