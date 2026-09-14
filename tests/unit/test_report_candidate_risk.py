"""Candidate rows must not read as "info" purely because the model was quiet.

r8/r9: a *candidate* command-injection / LFI / SQLi row (high-severity classes)
rendered with ``risk_level="info"`` because the model emitted no severity
signal.  The class baseline now fills in, and the row records its basis.
"""

from __future__ import annotations

from netsec_control_plane.reporting import _risk_level_for_finding


def test_missing_signal_falls_back_to_the_vulnerability_class() -> None:
    assert _risk_level_for_finding("command_injection", "") == ("high", "category_reference")
    assert _risk_level_for_finding("cmdi", "") == ("high", "category_reference")
    assert _risk_level_for_finding("lfi", "") == ("high", "category_reference")
    assert _risk_level_for_finding("sqli", "") == ("high", "category_reference")
    assert _risk_level_for_finding("xss", "") == ("medium", "category_reference")
    assert _risk_level_for_finding("csrf", "") == ("high", "category_reference")
    assert _risk_level_for_finding("captcha", "") == ("info", "unclassified")


def test_explicit_signal_still_wins() -> None:
    assert _risk_level_for_finding("sqli", "low") == ("low", "severity_signal")
    assert _risk_level_for_finding("info_disclosure", "critical") == ("critical", "severity_signal")


def test_bare_info_signal_uses_the_class_baseline() -> None:
    # The model's placeholder "info" is not a rating; the class baseline is.
    assert _risk_level_for_finding("rce", "info") == ("high", "category_reference")
