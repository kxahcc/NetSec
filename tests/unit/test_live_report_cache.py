from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.app import (  # noqa: E402
    _live_report_cache,
    _live_report_cache_flights,
    _live_report_cached,
)


def test_concurrent_reads_of_one_report_build_only_once() -> None:
    _live_report_cache.pop("report-cache-test", None)
    _live_report_cache_flights.pop("report-cache-test", None)
    calls: list[int] = []
    builder_started = threading.Event()
    release_builder = threading.Event()

    class _Report:
        pass

    def build():
        calls.append(1)
        builder_started.set()
        assert release_builder.wait(2.0)
        return _Report()

    results: list[object] = []

    def reader():
        results.append(_live_report_cached("report-cache-test", "signature-1", build))

    first = threading.Thread(target=reader)
    first.start()
    assert builder_started.wait(2.0)
    second = threading.Thread(target=reader)
    second.start()
    release_builder.set()
    first.join(2.0)
    second.join(2.0)

    assert len(calls) == 1
    assert len(results) == 2
    assert results[0] is results[1]
