from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.runtime_status import (  # noqa: E402
    process_memory_snapshot,
    release_process_memory,
)
from netsec_control_plane import create_app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


def test_process_memory_snapshot_has_stable_shape() -> None:
    snapshot = process_memory_snapshot()

    assert set(snapshot) == {
        "platform",
        "rss_bytes",
        "peak_rss_bytes",
        "sample_available",
    }
    assert int(snapshot["rss_bytes"]) >= 0
    assert int(snapshot["peak_rss_bytes"]) >= int(snapshot["rss_bytes"])


def test_release_process_memory_reports_collection_and_trim_state() -> None:
    snapshot = release_process_memory()

    assert isinstance(snapshot["malloc_trimmed"], bool)
    assert int(snapshot["rss_bytes"]) >= 0


def test_health_exposes_memory_readout(tmp_path: Path) -> None:
    client = TestClient(
        create_app(settings=runtime_v3_settings(tmp_path))
    )

    payload = client.get("/health").json()

    assert payload["process_memory"]["sample_available"] is True
    assert payload["process_memory"]["rss_bytes"] > 0
