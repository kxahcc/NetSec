"""The authorization block's *values* are words, not the platform's field names.

C.70 fixed the table's **headers** (they used to be `snapshot_id | allowed_roots | risk_mode`);
the **values** still printed the raw tokens.  Measured 2026-09-19 on r22's live report, in
both languages: one row carrying `open_mode` plus
`passive_candidates=10000, dns_verification=500…`, i.e. the exact tokens the report writer is
forbidden from using -- written by the platform, where a prompt rule cannot reach.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.reporting import _scope_section  # noqa: E402
from netsec_v2_contracts import RiskMode, ScopePolicySnapshot  # noqa: E402

#: Tokens that must never appear in the row's values.  The snapshot id is deliberately kept
#: (C.70b: it answers "which authorization does this report rest on", and its column says so).
_FORBIDDEN = (
    "open_mode",
    "safe_mode",
    "manual_review",
    "passive_candidates",
    "dns_verification",
    "http_probe",
    "port_scan",
    "deep_test_targets",
    "auto_approve_candidates",
    "denied_patterns",
)


def _scope() -> ScopePolicySnapshot:
    return ScopePolicySnapshot(
        snapshot_id="scope_test_snapshot",
        engagement_id="eng-scope-words",
        allowed_roots=("http://lab.test",),
        denied_patterns=("http://lab.test/private",),
        risk_mode=RiskMode.OPEN_MODE,
    )


def _values(language: str) -> str:
    section = _scope_section(_scope(), response_language=language)
    item = section.items[0]
    return " ".join(
        str(value) if not isinstance(value, (list, tuple)) else " ".join(str(part) for part in value)
        for key, value in item.items()
        if key != "snapshot_id"
    )


def test_the_values_carry_no_field_names_in_either_language() -> None:
    for language in ("en-US", "zh-CN"):
        text = _values(language)
        found = [token for token in _FORBIDDEN if re.search(rf"\b{token}\b", text)]
        assert not found, (language, found, text)


def test_the_values_still_say_what_they_mean() -> None:
    """Non-vacuity: dropping the values entirely would also pass the check above."""

    english = _values("en-US")
    chinese = _values("zh-CN")

    assert "Open mode" in english and "完全放开模式" in chinese
    assert "Passive candidate assets: 10000" in english, english
    assert "被动候选资产上限：10000" in chinese, chinese
    assert "http://lab.test/private" in english, "the denied pattern itself is a fact"
