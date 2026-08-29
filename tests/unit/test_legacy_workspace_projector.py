from netsec_control_plane.legacy_workspace_projector import (
    build_workspace_state,
    channel_status_from_verdict,
    map_channel_entry,
    map_finding_item,
    map_report_finding_to_channel,
)
from netsec_control_plane.workspace_state import CANDIDATE, CONFIRMED, DEGRADED, REFUTED


class _Entry:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


def test_channel_status_mapping():
    assert channel_status_from_verdict("confirmed") == CONFIRMED
    assert channel_status_from_verdict("refuted") == REFUTED
    assert channel_status_from_verdict("deferred") == DEGRADED
    assert channel_status_from_verdict("open") == CANDIDATE


def test_map_channel_entry_confirmed_evidence():
    entry = _Entry(
        channel_id="c1",
        verdict="confirmed",
        finding_id="f1",
        target="http://target",
        evidence_ref_ids=["ev_1", "ev_2"],
    )
    ch = map_channel_entry(entry)
    assert ch.channel_id == "c1"
    assert ch.status == CONFIRMED
    assert ch.evidence_refs == ["ev_1", "ev_2"]
    assert ch.target == "http://target"


def test_map_finding_item_verified_only():
    item = _Entry(finding_id="f1", verified=True, evidence_ids=["ev_1"])
    assert map_finding_item(item) == ("f1", {"status": CONFIRMED, "evidence_refs": ["ev_1"]})
    assert map_finding_item(_Entry(finding_id="f2", verified=False, evidence_ids=["ev_1"])) is None


def test_build_workspace_state_from_legacy_projections():
    entries = [
        _Entry(channel_id="c1", verdict="confirmed", finding_id="f1", target="http://t", evidence_ref_ids=["ev_1"]),
        _Entry(channel_id="c2", verdict="refuted", finding_id="", target="http://t", evidence_ref_ids=[]),
    ]
    sections = [{"section_id": "vulnerability_findings", "items": [
        {"finding_id": "f1", "verified": True, "evidence_ids": ["ev_1"]},
        {"finding_id": "f2", "verified": False, "evidence_ids": ["ev_2"]},
    ]}]
    state = build_workspace_state("eng_1", channel_entries=entries, report_sections=sections)
    assert state.channels["c1"].status == CONFIRMED
    assert state.channels["c2"].status == REFUTED
    assert state.findings == {"f1": {"status": CONFIRMED, "evidence_refs": ["ev_1"]}}


def test_report_finding_to_channel_confirmed():
    ch = map_report_finding_to_channel({"finding_id": "f1", "verified": True, "category": "sqli", "target": "http://t", "evidence_ids": ["ev_1"]})
    assert ch is not None and ch.status == CONFIRMED and ch.evidence_refs == ["ev_1"] and ch.category == "sqli"

def test_report_finding_to_channel_candidate():
    ch = map_report_finding_to_channel({"finding_id": "f2", "verified": False, "category": "xss", "target": "http://t", "evidence_ids": []})
    assert ch is not None and ch.status == CANDIDATE

def test_build_workspace_state_uses_report_channels_when_no_journal():
    sections = [{"section_id": "vulnerability_findings", "items": [
        {"finding_id": "f1", "verified": True, "evidence_ids": ["ev_1"]},
        {"finding_id": "f2", "verified": False, "evidence_ids": []},
    ]}]
    state = build_workspace_state("eng_1", report_sections=sections)
    assert state.channels["f1"].status == CONFIRMED
    assert state.channels["f2"].status == CANDIDATE
    assert state.findings == {"f1": {"status": CONFIRMED, "evidence_refs": ["ev_1"]}}
