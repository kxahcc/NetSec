"""A fingerprint that produced CVE candidates becomes work, not a note (C17).

The intel layer may say "this component at this version has known CVEs".  It may not say
"this target is vulnerable": that needs target-bound evidence and the judge's verdict.
These tests pin both halves -- the obligation that gets created, and the two ways the
chain legitimately stops (the model named no class, or no unit) which must be *named*
rather than silently producing nothing.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane", ROOT):
    sys.path.insert(0, str(_path))

from netsec_control_plane.intel_obligations import (  # noqa: E402
    obligations_from_intel,
    summarize_intel_obligations,
)
from netsec_control_plane.obligations import TERMINAL_STATUSES  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _lookup(**overrides: object) -> _Event:
    payload = {
        "component": "jquery",
        "version": "3.4",
        "candidate_count": 1,
        "cve_ids": ["CVE-2020-11022"],
        "target": "http://target/app",
        "expected_classes": ["xss"],
        "matched_fingerprint": "jQuery 3.4",
    }
    payload.update(overrides)
    return _Event("cve_intel.looked_up", payload)


def test_a_fingerprint_lookup_opens_one_obligation_per_class() -> None:
    ledger = obligations_from_intel((_lookup(expected_classes=["xss", "csrf"]),))
    assert len(ledger.records) == 2
    record = next(iter(ledger.records.values()))
    assert record.origin == "intel"
    assert record.key.claim_class in {"xss", "csrf"}
    assert record.key.unit_id.startswith("http://target/app")
    # Traceability: the CVE and the fingerprint travel with the obligation.
    assert "CVE-2020-11022" in record.created_from
    assert "jQuery 3.4" in record.created_from


def test_the_obligation_starts_open_so_intel_can_never_confirm() -> None:
    ledger = obligations_from_intel((_lookup(),))
    record = next(iter(ledger.records.values()))
    assert record.status not in TERMINAL_STATUSES
    assert record.evidence_refs == ()
    assert "still has to be proven" in record.reason


def test_the_same_component_seen_twice_is_one_obligation() -> None:
    ledger = obligations_from_intel((_lookup(), _lookup()))
    assert len(ledger.records) == 1


def test_a_lookup_without_a_class_request_is_named_not_guessed() -> None:
    readout = summarize_intel_obligations((_lookup(expected_classes=[]),))
    assert readout["intel_obligation_count"] == 0
    assert readout["intel_lookup_without_class_request"] == ("jquery",)


def test_a_lookup_without_a_unit_is_named_not_anchored() -> None:
    readout = summarize_intel_obligations((_lookup(target=""),))
    assert readout["intel_obligation_count"] == 0
    assert readout["intel_lookup_without_target"] == ("jquery",)


def test_a_lookup_with_no_candidates_opens_nothing_and_is_not_a_gap() -> None:
    readout = summarize_intel_obligations((_lookup(cve_ids=[], candidate_count=0),))
    assert readout["intel_lookup_count"] == 1
    assert readout["intel_lookup_with_candidates_count"] == 0
    assert readout["intel_obligation_count"] == 0
    assert readout["intel_lookup_without_class_request"] == ()
    assert readout["intel_lookup_without_target"] == ()
