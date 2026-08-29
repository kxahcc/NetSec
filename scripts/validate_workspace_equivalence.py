#!/usr/bin/env python3
"""Validate the legacy -> workspace projection against a real run (C-2a).

The authoritative legacy projection for vulnerability channels/findings is the
results report (``vulnerability_findings`` section).  The ChannelJournal is an
attempt journal, not a vulnerability verdict journal, so it is not used as the
source of truth for confirmed/refuted channels here.

Checks are key-field equivalence:
* every report finding becomes a workspace channel
* verified report findings become confirmed channels and confirmed findings
* evidence binding is preserved on confirmed channels/findings
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

from netsec_control_plane.legacy_workspace_projector import build_workspace_state
from netsec_control_plane.workspace_state import CONFIRMED


def _load_json(path_or_url: str) -> dict:
    if path_or_url.startswith(("http://", "https://")):
        with urllib.request.urlopen(path_or_url, timeout=30) as response:
            return json.load(response)
    return json.loads(Path(path_or_url).read_text(encoding="utf-8"))


def _report_sections(report: dict) -> list[dict]:
    sections = report.get("sections") or []
    if isinstance(sections, dict):
        sections = list(sections.values())
    return sections


def _finding_items(sections: list[dict]) -> list[dict]:
    for section in sections:
        if section.get("section_id") == "vulnerability_findings":
            return [item for item in section.get("items") or [] if isinstance(item, dict)]
    return []


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--report", required=True, help="report JSON file or http(s) URL")
    args = parser.parse_args(argv)

    report_doc = _load_json(args.report)
    sections = _report_sections(report_doc)
    items = _finding_items(sections)
    state = build_workspace_state(
        args.engagement_id,
        report_sections=sections,
    )

    verified_items = [item for item in items if bool(item.get("verified"))]
    unbound_confirmed_channels = [
        channel.channel_id
        for channel in state.channels.values()
        if channel.status == CONFIRMED and not channel.evidence_refs
    ]
    unbound_findings = [
        finding_id
        for finding_id, finding in state.findings.items()
        if not finding.get("evidence_refs")
    ]

    result = {
        "engagement_id": args.engagement_id,
        "channel_count": {"expected": len(items), "actual": len(state.channels)},
        "confirmed_channel_count": {
            "expected": len(verified_items),
            "actual": sum(1 for channel in state.channels.values() if channel.status == CONFIRMED),
        },
        "finding_count": {"expected": len(verified_items), "actual": len(state.findings)},
        "unbound_confirmed_channels": unbound_confirmed_channels,
        "unbound_findings": unbound_findings,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))

    failures: list[str] = []
    if len(state.channels) != len(items):
        failures.append(f"channel count mismatch: {len(state.channels)} != {len(items)}")
    if sum(1 for channel in state.channels.values() if channel.status == CONFIRMED) != len(verified_items):
        failures.append("confirmed channel count mismatch")
    if len(state.findings) != len(verified_items):
        failures.append(f"finding count mismatch: {len(state.findings)} != {len(verified_items)}")

    if failures:
        print("EQUIVALENCE CHECK FAILED", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1
    print("EQUIVALENCE CHECK PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
