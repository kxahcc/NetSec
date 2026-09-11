"""Guard for the routing that reaches the skill distiller.

The edge out of ``evidence_judge`` was gated on the top-level
``state.evidence_refs`` only, so a Host-led run -- whose accepted evidence lives
on the Host run -- finished with no skill draft and no recorded reason why. The
distiller is designed to emit either a draft or a rejection reason, so it has to
be reachable whenever the run actually produced something.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.graph_semantics import next_node  # noqa: E402
from netsec_agent_framework.state import NetSecAgentGlobalState  # noqa: E402


def test_a_host_led_run_still_reaches_the_distiller() -> None:
    state = NetSecAgentGlobalState(host_run_ids=("run-1",))

    assert next_node("evidence_judge", state) == "skill_distiller"


def test_a_run_with_top_level_evidence_reaches_the_distiller() -> None:
    state = NetSecAgentGlobalState(evidence_refs=("ev_1",))

    assert next_node("evidence_judge", state) == "skill_distiller"


def test_a_run_that_produced_nothing_goes_straight_to_the_report() -> None:
    state = NetSecAgentGlobalState()

    assert next_node("evidence_judge", state) == "report_recovery"


def test_repair_routing_still_wins_over_distillation() -> None:
    state = NetSecAgentGlobalState(host_run_ids=("run-1",), blockers=("repair_host:run-1",))

    assert next_node("evidence_judge", state) == "host_pentest"
