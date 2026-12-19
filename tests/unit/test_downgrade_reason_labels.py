"""No reason code reaches the operator as a code (ledger C.63b).

The report's downgrade reasons are the platform's own vocabulary (the ledger's ``MISSING_*``
codes, the replay's outcomes, the self-review gate's).  r22's report shipped
``record_missing`` and ``class_unstated`` verbatim -- the reader got the platform's word for
what went wrong instead of a sentence.  The label table is the one place that turns them
into words, so this guard keeps it covering every code the platform can write.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

import netsec_control_plane.evidence_replay as replay  # noqa: E402
import netsec_control_plane.judgement_ledger as ledger  # noqa: E402
import netsec_control_plane.judgement_self_review as self_review  # noqa: E402
from netsec_control_plane.reporting import _DOWNGRADE_REASON_LABELS  # noqa: E402


def _codes() -> set[str]:
    codes: set[str] = {
        value
        for name, value in vars(ledger).items()
        if name.startswith("MISSING_") and isinstance(value, str)
    }
    codes |= {
        getattr(replay, name)
        for name in ("RECORD_MISSING", "RECORD_HASH_MISSING", "RECORD_INTEGRITY_FAILED", "ARTIFACT_NOT_READ")
    }
    codes |= {self_review.SELF_REVIEW_MISSING, self_review.COUNTER_HYPOTHESIS_UNRESOLVED}
    return codes


def test_every_reason_code_has_a_label() -> None:
    missing = sorted(code for code in _codes() if code not in _DOWNGRADE_REASON_LABELS)

    assert missing == [], f"reason codes that would print as codes: {missing}"


def test_the_labels_are_two_languages_and_not_the_code() -> None:
    for code, pair in _DOWNGRADE_REASON_LABELS.items():
        assert isinstance(pair, tuple) and len(pair) == 2, code
        zh, en = pair
        assert zh and en, code
        assert zh != code and en != code, f"{code} still prints itself"
