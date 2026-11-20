from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from acceptance_oracle_regression import compare_oracles  # noqa: E402


def _oracle(
    *,
    engagement: str,
    upload_hit: bool,
    count: int,
) -> dict:
    return {
        "engagement_id": engagement,
        "unique_confirmed_count": count,
        "duplicate_confirmed_count": 0,
        "core_recall": 1.0 if count >= 20 else 0.83,
        "extended_recall": 0.83 if count >= 20 else 0.66,
        "evidence_bound_ratio": 1.0,
        "core": [
            {
                "id": "file-upload",
                "class": "file_upload",
                "endpoint": "/upload",
                "status": "hit" if upload_hit else "missing",
            }
        ],
        "extended": [],
    }


def test_capability_regression_fails_even_when_invariants_may_pass() -> None:
    result = compare_oracles(
        _oracle(engagement="baseline", upload_hit=True, count=20),
        _oracle(engagement="candidate", upload_hit=False, count=14),
    )

    assert result["passed"] is False
    kinds = {row["kind"] for row in result["failures"]}
    assert "capability_regressed" in kinds
    assert "confirmed_findings_regressed" in kinds
    assert "core_recall_regressed" in kinds
    assert "extended_recall_regressed" in kinds


def test_capability_regression_passes_when_baseline_is_preserved() -> None:
    result = compare_oracles(
        _oracle(engagement="baseline", upload_hit=True, count=20),
        _oracle(engagement="candidate", upload_hit=True, count=20),
    )

    assert result["passed"] is True
    assert result["failures"] == []
