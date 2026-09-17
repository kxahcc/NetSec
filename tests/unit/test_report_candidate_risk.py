"""A rating the model never gave is published as *unstated*, not invented.

r8/r9 fixed a real symptom -- a candidate command-injection row reading ``info``
because the model was quiet -- by filling in a class baseline, i.e. the platform rating
the finding.  I6.1 (2026-09-18) puts the rating back with the model: it states the
severity from the evidence it read, and the judge contract re-asks inside the run when it
did not (F109).  So the three states are distinct and all honest: a stated severity is
published as-is, a placeholder is not a rating, and a missing one says it is missing.
"""

from __future__ import annotations

from netsec_control_plane.reporting import _risk_level_for_finding


def test_a_missing_severity_is_unstated_not_a_class_baseline() -> None:
    for category in ("command_injection", "cmdi", "lfi", "sqli", "xss", "csrf", "captcha"):
        assert _risk_level_for_finding(category, "") == ("unstated", "severity_unstated"), category
        assert _risk_level_for_finding(category, "   ") == ("unstated", "severity_unstated")


def test_explicit_signal_still_wins() -> None:
    assert _risk_level_for_finding("sqli", "low") == ("low", "severity_signal")
    assert _risk_level_for_finding("info_disclosure", "critical") == ("critical", "severity_signal")


def test_bare_info_signal_uses_the_class_baseline() -> None:
    # ``info`` is a rating the model can mean (a low-impact finding is a finding), so it
    # is published as stated -- the old rule overwrote it with a class baseline.
    assert _risk_level_for_finding("rce", "info") == ("info", "severity_signal")
