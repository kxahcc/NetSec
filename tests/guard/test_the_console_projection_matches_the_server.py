"""The console's obligation types must match the server's projection (C29).

The frontend reads one projection and the server writes it.  When the two drift, the page
silently renders blanks -- which is how a "no obligations" screen and a renamed field look
identical to an operator.  This guard compares the TypeScript interface the console
declares against a projection built from a synthetic ledger, so a field rename on either
side fails here rather than in a run.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_TYPES = REPO_ROOT / "apps" / "web" / "src" / "types" / "framework.ts"


def _interface_fields(name: str) -> set[str]:
    text = FRONTEND_TYPES.read_text(encoding="utf-8")
    match = re.search(rf"export interface {name} \{{(.*?)\n\}}", text, re.S)
    assert match is not None, f"{name} not found in {FRONTEND_TYPES}"
    body = match.group(1)
    return {
        field
        for field in re.findall(r"^\s*([a-z_][a-z0-9_]*)\??:", body, re.M)
    }


def _projection() -> dict:
    import sys

    for path in (REPO_ROOT / "packages" / "contracts", REPO_ROOT / "services" / "control_plane", REPO_ROOT):
        sys.path.insert(0, str(path))
    from netsec_control_plane.obligation_projection import obligation_projection
    from netsec_control_plane.obligation_runtime import obligation_ledger_from_events

    class _Event:
        def __init__(self, event_type: str, payload: dict) -> None:
            self.event_type = event_type
            self.payload = payload

    events = (
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "task_id": "t",
                "status": "completed",
                "summary": "lead",
                "metadata": {
                    "agent_hypotheses": [
                        {"target": "http://target/item", "class": "sqli", "claim": "maybe", "evidence_criteria": ["x"]}
                    ]
                },
            },
        ),
    )
    return obligation_projection(
        obligation_ledger_from_events(events), engagement_id="contract-check", event_count=1
    )


def test_the_projection_interface_matches_the_projection() -> None:
    projection = _projection()
    assert _interface_fields("ObligationProjection") == set(projection.keys())
    row = projection["obligations"][0]
    declared = _interface_fields("ObligationRow")
    assert declared == set(row.keys()), sorted(declared ^ set(row.keys()))
    assert _interface_fields("ObligationGap") == set(projection["gaps"][0].keys())


def test_the_console_calls_the_endpoint_the_server_exposes() -> None:
    api_source = (REPO_ROOT / "apps" / "web" / "src" / "api.ts").read_text(encoding="utf-8")
    assert "/obligations`" in api_source
    server_source = (
        REPO_ROOT / "services" / "control_plane" / "netsec_control_plane" / "route_engagements_misc.py"
    ).read_text(encoding="utf-8")
    assert '@app.get("/engagements/{engagement_id}/obligations")' in server_source
