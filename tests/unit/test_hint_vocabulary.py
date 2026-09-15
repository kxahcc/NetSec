"""One hint vocabulary, with sources, and disable-safe (design review 09 §4.1).

The three old tables described the same knowledge in three places.  They are now
one data file; these tests pin the properties that make that safe:

* every entry declares a source;
* hints are used for ranking/grouping only -- coverage units, inputs and the
  per-class floor are computed from structure and must not change when the
  vocabulary is switched off.
"""

from __future__ import annotations

import os

import pytest

from netsec_control_plane import hint_vocabulary
from netsec_control_plane.class_coverage import build_class_coverage, classes_for_input
from netsec_control_plane.input_coverage import build_input_coverage
from netsec_control_plane.probe_specs import CLASS_PROBE_SPECS


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def test_every_entry_declares_a_source() -> None:
    summary = hint_vocabulary.summarize()
    assert summary["path_hint_count"] > 0
    assert summary["ref_hint_count"] > 0
    assert summary["probe_hint_count"] == len(CLASS_PROBE_SPECS)
    assert summary["entries_without_source"] == 0


def test_probe_tokens_come_from_the_vocabulary() -> None:
    tokens = hint_vocabulary.probe_tokens("setup_unauth")
    assert "setup" in tokens and "install" in tokens
    assert all(spec.get("url_classify") is None for spec in CLASS_PROBE_SPECS.values())


def _coverage_snapshot() -> tuple[dict, dict]:
    events = (
        _Event(
            "agent_runtime.tool_call_completed",
            {"tool_id": "curl_http_probe", "arguments": {"url": "http://h/item?id=1&name=x"}},
        ),
        _Event(
            "web_surface.assessed",
            {
                "input_points": [
                    {"endpoint": "http://h/upload", "method": "POST", "location": "upload", "name": "file"}
                ]
            },
        ),
    )
    inputs = [
        {"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"},
        {"endpoint": "http://h/upload", "method": "POST", "location": "upload", "name": "file"},
    ]
    return (
        build_input_coverage(events),
        build_class_coverage(inputs=inputs),
    )


@pytest.mark.parametrize("disabled", [False, True])
def test_disabling_the_vocabulary_does_not_change_coverage(disabled: bool, monkeypatch) -> None:
    """The vocabulary is an accelerator, not a crutch: with it off, the input
    inventory and the per-class floor must be identical."""

    baseline_inputs, baseline_classes = _coverage_snapshot()
    if disabled:
        monkeypatch.setenv("NETSEC_HINT_VOCABULARY", "0")
        hint_vocabulary._load.cache_clear()
        assert hint_vocabulary.path_hint("/x/sqli/") is None
        assert hint_vocabulary.class_key_for_ref("sqli_blind") == ""
        assert hint_vocabulary.probe_tokens("setup_unauth") == ()
    inputs_after, classes_after = _coverage_snapshot()
    assert inputs_after == baseline_inputs
    assert classes_after == baseline_classes
    assert classes_for_input("query") == classes_for_input("query")
    # Restore the cached loader for the other tests in this process.
    monkeypatch.delenv("NETSEC_HINT_VOCABULARY", raising=False)
    hint_vocabulary._load.cache_clear()
