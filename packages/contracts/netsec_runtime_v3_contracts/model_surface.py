from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


PLATFORM_ONLY_MODEL_FIELDS = frozenset(
    {
        "obligation_id",
        "coverage_debt",
        "proof_debt",
        "settlement",
        "claim_repair",
        "report_fields",
        "oracle_response_contract",
        "session_id",
        "session",
        "cleanup_for",
        "mutation_id",
        "evidence_refs",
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
