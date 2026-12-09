from __future__ import annotations

import gzip
import json
import re
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_r159_artifact_reads_project_to_the_per_uri_closure_floor() -> None:
    with gzip.open(
        ROOT / "docs" / "history" / "runs" / "r159-behavior-trace.json.gz",
        "rt",
        encoding="utf-8",
    ) as handle:
        trace = json.load(handle)

    counts: Counter[str] = Counter()
    for event in trace["events"]:
        if event.get("event_type") != "host.tool_batch.completed":
            continue
        for result in event.get("payload", {}).get("recent_results", []):
            if result.get("tool_id") != "resource_read":
                continue
            match = re.search(r"artifacts/runs/[^ ;]+", result.get("summary", ""))
            if match:
                counts[match.group(0)] += 1

    assert len(counts) == 24
    assert sum(counts.values()) == 54
    assert sum(max(0, count - 1) for count in counts.values()) == 30

    projected_total = sum(min(count, 2) for count in counts.values())
    projected_repeats = sum(max(0, min(count, 2) - 1) for count in counts.values())
    assert projected_total == 34
    assert projected_repeats == 10
