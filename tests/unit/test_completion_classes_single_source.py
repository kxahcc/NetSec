# -*- coding: utf-8 -*-
"""One data source for "how class X is recognised".

The same knowledge used to live in four places (a YAML table, a byte-equal code
tuple, `probe_specs.CLASS_PROBE_SPECS`, the verdict-marker dict and the
candidate-probe URL patterns).  These tests pin the single-source contract so a
new class cannot be half-added again.
"""

import re

from netsec_control_plane import completion_classes as cc
from netsec_control_plane import capability_probe_executor as cpe
from netsec_control_plane import evidence_signals
from netsec_control_plane.probe_specs import CLASS_PROBE_SPECS
from netsec_control_plane.probe_spec_registry import probe_spec_execution_mode


def _classes() -> dict:
    return cc.load_completion_classes(force=True)


def test_every_consumer_reads_the_same_table():
    classes = _classes()
    assert classes, "configs/completion-classes.yaml did not load"

    readback = {spec["signal"]: spec for spec in evidence_signals._SIGNAL_PATTERNS}
    assert set(readback) <= set(classes)
    for key, spec in classes.items():
        if not spec.get("readback"):
            continue
        assert key in readback
        assert [p.pattern for p in readback[key]["patterns"]] == [
            str(p) for p in spec["readback"]
        ]

    # probe specs, verdict markers and URL shapes all come from the same file.
    assert set(CLASS_PROBE_SPECS) == set(classes)
    for key, marker in (("weak_session", "WEAK_SESSION_CONFIRMED"), ("xxe", "XXE_CONFIRMED")):
        assert evidence_signals._VERDICT_MARKERS[marker] == key
        assert marker in CLASS_PROBE_SPECS[key]["verdict_markers"]

    url_patterns = cpe._CLASS_URL_PATTERNS
    assert set(url_patterns) == {
        key for key, spec in classes.items() if spec.get("url_patterns")
    }
    for key, pattern in url_patterns.items():
        assert pattern.pattern == str(classes[key]["url_patterns"][0])


def test_only_classes_with_a_real_executor_are_executable():
    classes = _classes()
    executable = {
        key
        for key, spec in classes.items()
        if str(spec.get("executor_class") or "") in cc.BUILTIN_EXECUTORS
    }
    assert executable == {"weak_session", "dom_xss", "setup_unauth"}
    modes = {
        key: probe_spec_execution_mode(spec, spec_key=key)
        for key, spec in CLASS_PROBE_SPECS.items()
    }
    assert {key for key, mode in modes.items() if mode != "guidance_only"} == executable


def test_payload_library_classes_are_all_covered():
    """The completion table must know every class the payload library lists."""

    import json
    from pathlib import Path

    library = json.loads(Path("configs/payload-library.json").read_text(encoding="utf-8"))
    families = set()
    raw = library.get("classes") if isinstance(library, dict) else None
    if isinstance(raw, dict):
        families = {str(key) for key in raw}
    elif isinstance(raw, list):
        families = {str(item.get("class") or item.get("category") or "") for item in raw}
    aliases = {
        "path_traversal": {"path_traversal", "lfi"},
        "lfi": {"path_traversal", "lfi"},
        "command_injection": {"command_injection"},
        "file_upload": {"file_upload"},
        "jwt_none": {"jwt_none"},
        "xss": {"xss_reflected", "xss_stored", "dom_xss"},
    }
    classes = set(_classes())
    unknown = set()
    for family in families:
        if not family:
            continue
        wanted = aliases.get(family, {family})
        if not (wanted & classes):
            unknown.add(family)
    assert not unknown, f"classes missing from completion table: {sorted(unknown)}"


def test_readback_patterns_are_response_shaped_not_bare_keywords():
    """No pattern may be a bare identifier that a listing page can satisfy.

    ``sqli_blind`` (a folder name in an index page) and ``canary`` (a leftover
    upload filename) were exactly such identifiers; a real readback always
    carries structure -- a delimiter, a space, a colon, a value.
    """

    for key, spec in _classes().items():
        for pattern in spec.get("readback") or ():
            text = str(pattern).strip()
            assert text, key
            assert re.search(r"[^A-Za-z0-9_]", text), (
                f"{key}: readback pattern {text!r} is a bare identifier"
            )
