from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.channel_journal import ChannelJournalStore  # noqa: E402
from netsec_control_plane.channel_projection import canonical_channel_entries  # noqa: E402


class _Store:
    def __init__(self) -> None:
        self.list_events_calls = 0
        self._signature = (7, "event-7")

    def event_ledger_signature(self, engagement_id: str) -> tuple[int, str]:
        assert engagement_id == "eng-cache"
        return self._signature

    def list_events(self, engagement_id: str):
        assert engagement_id == "eng-cache"
        self.list_events_calls += 1
        return ()

    def list_recent_events(self, engagement_id: str, *, limit: int):
        assert engagement_id == "eng-cache"
        return ()

    def list_host_runs(self, engagement_id: str):
        assert engagement_id == "eng-cache"
        return ()

    def advance(self) -> None:
        self._signature = (8, "event-8")


def test_channel_projection_reuses_a_full_scan_until_a_recorded_fact_changes(
    tmp_path: Path,
) -> None:
    store = _Store()
    journal = ChannelJournalStore(tmp_path / "channel-journal.json")
    journal.ensure("eng-cache", channel_id="planned", label="planned channel")

    first = canonical_channel_entries(
        store,
        "eng-cache",
        journal_store=journal,
    )
    second = canonical_channel_entries(
        store,
        "eng-cache",
        journal_store=journal,
    )

    assert first == second
    assert store.list_events_calls == 1

    store.advance()
    canonical_channel_entries(store, "eng-cache", journal_store=journal)
    assert store.list_events_calls == 2
