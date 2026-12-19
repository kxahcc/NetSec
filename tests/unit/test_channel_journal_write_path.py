"""Guards for the channel-journal write path.

The journal is upserted on every channel mutation and every upsert rewrote the
entire file. Two properties keep that affordable without a storage-format
migration: a no-op upsert must not rewrite at all, and the on-disk form must
stay compact (the previous ``indent=2`` inflated 204 entries to 2.26 MB).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.channel_journal import ChannelJournalStore  # noqa: E402


def _store(tmp_path: Path) -> ChannelJournalStore:
    store = ChannelJournalStore(tmp_path / "journal.json")
    store.ensure("eng-1", channel_id="ch-1", kind="host", label="first")
    return store


def test_an_unchanged_journal_is_not_rewritten(tmp_path: Path) -> None:
    store = _store(tmp_path)
    path = store.path
    first = path.read_text(encoding="utf-8")

    # Same value again: the document is identical, so the file must not change.
    store.set_next_action("eng-1", "ch-1", "")
    assert path.read_text(encoding="utf-8") == first

    before = path.stat().st_mtime_ns
    store.ensure("eng-1", channel_id="ch-1", kind="host", label="first")
    assert path.stat().st_mtime_ns == before


def test_the_journal_is_written_compactly(tmp_path: Path) -> None:
    store = _store(tmp_path)
    body = store.path.read_text(encoding="utf-8")

    assert "\n  " not in body, "the journal is being written with indentation again"
    assert ", " not in body.split('"entries"')[0], "separators are not compact"
