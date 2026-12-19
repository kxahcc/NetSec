"""F28: reads that resolve, reads that do not, and why not."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.artifact_reads import summarize_artifact_reads  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _read(uri: str, status: str, warnings: tuple = ()) -> _Event:
    return _Event(
        "agent_runtime.resource_read",
        {"uri": uri, "status": status, "warnings": list(warnings)},
    )


def test_an_empty_run_is_a_visible_zero() -> None:
    summary = summarize_artifact_reads([])
    assert summary["artifact_read_count"] == 0
    assert summary["artifact_read_resolvable_ratio"] == 0.0
    assert summary["artifact_read_readable"] == "no resource reads recorded"


def test_resolved_and_unresolved_reads_are_counted_apart() -> None:
    summary = summarize_artifact_reads(
        [
            _read("artifacts/runs/r1/artifacts/stdout.txt", "ok"),
            _read("netsec://tool-result-envelope/toolenv-1", "ok"),
            _read("netsec://context", "unsupported", ("unsupported netsec resource uri: netsec://context",)),
            _read("/etc/shadow", "blocked", ("resource path is outside indexed engagement artifacts",)),
        ]
    )
    assert summary["artifact_read_count"] == 4
    assert summary["artifact_read_resolved_count"] == 2
    assert summary["artifact_read_unresolved_count"] == 2
    assert summary["artifact_read_resolvable_ratio"] == 0.5
    reasons = summary["artifact_read_failure_reasons"]
    assert any(key.startswith("unsupported:") for key in reasons)
    assert any(key.startswith("blocked:") for key in reasons)


def test_reads_are_bucketed_by_uri_form() -> None:
    summary = summarize_artifact_reads(
        [
            _read("netsec://context-does-not-exist", "unsupported"),
            _read("netsec://current-context", "ok"),
            _read("file:/tmp/x.txt", "not_found"),
        ]
    )
    by_form = summary["artifact_read_by_form"]
    # The guessing bucket is separate from "the file was not there".
    assert by_form["netsec-unknown-route"]["unresolved"] == 1
    assert by_form["netsec-route"]["resolved"] == 1
    assert by_form["file"]["unresolved"] == 1


def test_unresolved_samples_are_bounded_and_named() -> None:
    summary = summarize_artifact_reads(
        [_read(f"netsec://route-{index}", "unsupported") for index in range(9)]
    )
    assert len(summary["artifact_read_unresolved_samples"]) == 5
    assert summary["artifact_read_unresolved_samples"][0].startswith("netsec-unknown-route:")
