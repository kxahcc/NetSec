"""The invariant behind "the agent never used its specialist tools".

The measured failure was a Host run whose validation nodes executed ~40 times
without a single injection scanner or browser call. The causes were on the
system side -- the node policy filtered those tools out of the payload, probe
batches never ran in parallel, and the operating contract named raw HTTP calls
as the canonical batch -- and all three are fixed.

What must stay true is the invariant that made the failure possible: every phase
that performs validation must offer the specialist tool for the classes it
validates. Forcing a specific tool call is deliberately NOT asserted: a class
where a raw request is the right instrument would then be pushed into an
inappropriate call, and "did it get used" is already observable through the
capability-usage telemetry (``unused_registered``).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.context_planner import _required_tool_ids  # noqa: E402

SPECIALISTS = (
    "sqlmap_safe_probe",
    "nuclei_safe_templates",
    "browser_verify",
    "ffuf_content_discovery",
)


@pytest.mark.parametrize(
    "phase",
    (
        "web_attack_channel_review",
        "web_existence_validation",
        "web_access_validation",
    ),
)
def test_validation_phases_offer_the_specialist_tools(phase: str) -> None:
    tools = _required_tool_ids("host_pentest", phase)

    missing = [name for name in SPECIALISTS if name not in tools]
    assert not missing, f"{phase} is missing specialist tools: {missing}"


def test_the_context_only_phase_stays_narrow() -> None:
    """``host_context_bootstrap`` loads context and confirms the handoff; keeping
    its required set narrow is what stops it becoming a probe loop. The tools
    remain callable there -- this only pins the recommendation."""

    bootstrap = _required_tool_ids("host_pentest", "host_context_bootstrap")

    assert "sqlmap_safe_probe" not in bootstrap
    assert "tool_search" in bootstrap
