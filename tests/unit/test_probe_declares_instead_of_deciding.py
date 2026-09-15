"""A deterministic probe records evidence; the Evidence Judge decides.

The probe pass used to map its own outcome onto a channel verdict:
``confirmed`` -> journal ``validated``, ``not_confirmed`` -> ``refuted``.  That
made the probe a second, weaker authority next to the Judge, and it is how a
probe hit could become a finding without anything judging it -- exactly the
"hit means confirmed" bypass the design forbids.  These tests pin the two
properties that replace it:

* a hit leaves the channel open with the probe's evidence attached, and writes a
  ``needs_evidence`` declaration the Judge can act on;
* a negative leaves it open too, because "tried and did not reproduce" is not a
  refutation.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import app_helpers  # noqa: E402
from netsec_control_plane.channel_journal import ChannelJournalStore  # noqa: E402
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.judgement_ledger import ledger_from_events  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402


class _Evidence:
    def __init__(self, evidence_id: str) -> None:
        self.evidence_id = evidence_id


class _Run:
    run_id = "probe-run-1"


def _fixture(tmp_path):
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-probe-declare", root_domains=("target.test",))
    )
    journal = ChannelJournalStore(tmp_path / "channel-journal.json")
    journal.ensure(
        engagement.engagement_id,
        channel_id="chan-dom-1",
        kind="host",
        label="module-1 DOM sink",
        target="http://target.test/module-1/",
    )
    return store, engagement, journal


def test_a_probe_hit_declares_evidence_and_keeps_the_channel_open(tmp_path) -> None:
    store, engagement, journal = _fixture(tmp_path)

    app_helpers._declare_probe_outcome_on_channel(
        store=store,
        engagement_id=engagement.engagement_id,
        host_run=_Run(),
        probe_class="dom_xss",
        url="http://target.test/module-1/",
        outcome="confirmed",
        reason="markers_matched",
        evidence_ref=_Evidence("ev_probe_dom"),
        channel_journal=journal,
    )

    entry = journal.get(engagement.engagement_id, "chan-dom-1")
    assert entry is not None
    assert entry.verdict == "unresolved", "a probe must not close the channel itself"
    assert entry.status in {"open", "in_progress"}
    assert "ev_probe_dom" in entry.evidence_ref_ids
    assert any(
        attempt.tool_id == "capability_probe:dom_xss" and "ev_probe_dom" in attempt.evidence_ref_ids
        for attempt in entry.attempts
    )
    assert "awaiting evidence judgment" in entry.next_action

    declarations = [
        (event.payload or {}).get("evidence_judgements") or []
        for event in store.list_events(engagement.engagement_id)
        if event.event_type == "agent_runtime.evidence_judgement_recorded"
    ]
    items = [item for batch in declarations for item in batch]
    assert len(items) == 1
    item = items[0]
    assert item["channel_id"] == "chan-dom-1"
    assert item["status"] == "needs_evidence"
    assert item["evidence_ref"] == "ev_probe_dom"
    assert item["missing"] == ["platform_judgement"]

    # The ledger agrees with the journal: recorded, not accepted.
    ledger = ledger_from_events(tuple(store.list_events(engagement.engagement_id)))
    record = ledger.record_for_claim("chan-dom-1")
    assert record is not None
    assert record.status == "needs_evidence"
    assert record.accepted_finding is False


def test_a_negative_probe_does_not_refute_the_channel(tmp_path) -> None:
    store, engagement, journal = _fixture(tmp_path)

    app_helpers._declare_probe_outcome_on_channel(
        store=store,
        engagement_id=engagement.engagement_id,
        host_run=_Run(),
        probe_class="dom_xss",
        url="http://target.test/module-1/",
        outcome="not_confirmed",
        reason="no markers",
        channel_journal=journal,
    )

    entry = journal.get(engagement.engagement_id, "chan-dom-1")
    assert entry is not None
    assert entry.verdict == "unresolved"
    assert "counterexample" in entry.next_action

    ledger = ledger_from_events(tuple(store.list_events(engagement.engagement_id)))
    record = ledger.record_for_claim("chan-dom-1")
    assert record is not None
    assert record.status == "inconclusive"
    assert "counterexample" in record.missing


def test_a_skip_declares_nothing(tmp_path) -> None:
    store, engagement, journal = _fixture(tmp_path)

    app_helpers._declare_probe_outcome_on_channel(
        store=store,
        engagement_id=engagement.engagement_id,
        host_run=_Run(),
        probe_class="dom_xss",
        url="http://target.test/module-1/",
        outcome="skipped",
        reason="no browser",
        channel_journal=journal,
    )

    assert not [
        event
        for event in store.list_events(engagement.engagement_id)
        if event.event_type == "agent_runtime.evidence_judgement_recorded"
    ]
    entry = journal.get(engagement.engagement_id, "chan-dom-1")
    assert entry is not None and entry.attempts == ()
