from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app_helpers import _record_zap_scan_exchange
from netsec_control_plane.channel_journal import ChannelJournalStore  # noqa: E402
from netsec_control_plane.http_exchanges import HttpExchangeStore  # noqa: E402


def test_record_zap_scan_exchange_records_and_journals(tmp_path: Path) -> None:
    exchanges = HttpExchangeStore()
    journal = ChannelJournalStore(tmp_path / "channel-journal.json")

    _record_zap_scan_exchange(
        journal,
        exchanges,
        engagement_id="eng-zap-test",
        url="http://127.0.0.1:18080/",
        tool_id="zap_spider",
        payload={"ok": True, "scanId": "123"},
        label="zap spider http://127.0.0.1:18080/",
    )

    rows = exchanges.list("eng-zap-test")
    assert len(rows) == 1
    assert rows[0].tool_id == "zap_spider"
    assert rows[0].url == "http://127.0.0.1:18080/"
    entries = journal.list("eng-zap-test")
    assert len(entries) == 1
    assert entries[0].channel_id == "http://127.0.0.1:18080/"
