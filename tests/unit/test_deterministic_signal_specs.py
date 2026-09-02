# -*- coding: utf-8 -*-
"""C1 deterministic signal spec externalization tests."""

from netsec_control_plane import evidence_signals


def test_signal_specs_load_from_yaml_and_match_builtin():
    specs = evidence_signals._SIGNAL_PATTERNS
    builtin = evidence_signals._BUILTIN_SIGNAL_PATTERNS
    assert len(specs) == len(builtin) == 16
    loaded = {item["signal"]: item for item in specs}
    for item in builtin:
        loaded_item = loaded[item["signal"]]
        assert [p.pattern for p in loaded_item["patterns"]] == [
            p.pattern for p in item["patterns"]
        ]
        for key in ("category", "cwe", "risk_level", "param", "method", "title", "impact", "remediation", "url_hint"):
            assert loaded_item[key] == item[key], key


def test_signal_specs_still_compile_and_match():
    sqli = next(item for item in evidence_signals._SIGNAL_PATTERNS if item["signal"] == "sqli")
    assert any(pattern.search("target is vulnerable to sql injection") for pattern in sqli["patterns"])
    assert sqli["category"] == "sqli"
