from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from capability_release_gate import evaluate_capability_gate  # noqa: E402


def test_r148_cannot_pass_the_historical_capability_gate() -> None:
    report = evaluate_capability_gate(
        ROOT / "docs" / "history" / "runs" / "r148-dvwa-oracle.json"
    )

    assert report["passed"] is False
    assert all(not row["passed"] for row in report["comparisons"])


def test_r124_passes_when_compared_to_itself() -> None:
    baseline = ROOT / "docs" / "history" / "runs" / "r124-dvwa-oracle.json"

    report = evaluate_capability_gate(baseline, (baseline,))

    assert report["passed"] is True
