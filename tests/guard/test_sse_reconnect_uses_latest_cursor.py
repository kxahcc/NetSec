from __future__ import annotations

from pathlib import Path


def test_sse_boundary_reconnect_rebuilds_url_from_latest_cursor() -> None:
    source = (
        Path(__file__).resolve().parents[2]
        / "apps"
        / "web"
        / "src"
        / "app"
        / "useEngagementEventFeed.ts"
    ).read_text(encoding="utf-8")

    assert "const reconnectFromCurrentCursor = () =>" in source
    assert 'source.addEventListener("stream_closed", () => {' in source
    assert "reconnectFromCurrentCursor();" in source
    assert "eventStreamReconnectTick" in source.split(
        'transport !== "sse"',
        maxsplit=1,
    )[1]
