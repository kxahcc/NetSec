from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.config_audit import ConfigSnapshotStore  # noqa: E402


def test_config_snapshot_list_reads_only_the_newest_bounded_window(tmp_path: Path) -> None:
    store = ConfigSnapshotStore(tmp_path / "snapshots")
    store.directory.mkdir(parents=True)
    for index in range(5):
        snapshot_id = f"20261206T00000{index}Z-deadbeef000{index}"
        (store.directory / f"{snapshot_id}.json").write_text(
            json.dumps({"snapshot_id": snapshot_id, "path": f"/config/{index}"}),
            encoding="utf-8",
        )

    rows = store.list(limit=2)

    assert [row["snapshot_id"] for row in rows] == [
        "20261206T000004Z-deadbeef0004",
        "20261206T000003Z-deadbeef0003",
    ]
