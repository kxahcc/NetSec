"""Report mapping from WorkspaceState (V2-C-4 pure functions)."""

from __future__ import annotations

from typing import Any

from .workspace_state import CONFIRMED, WorkspaceState


def _finding_items(state: WorkspaceState) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for finding_id, finding in state.findings.items():
        if finding.get("status") != CONFIRMED:
            continue
        items.append({
            "finding_id": finding_id,
            "title": finding_id,
            "category": "",
            "risk_level": "medium",
            "target": "",
            "evidence_ids": [str(ref) for ref in finding.get("evidence_refs") or ()],
            "verified": True,
        })
    return items


def report_findings_from_state(state: WorkspaceState) -> list[dict[str, Any]]:
    return _finding_items(state)
