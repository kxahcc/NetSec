"""The Host stage's own next step is a code the console phrases.

The stage helper used to compose five English sentences, which reached the task center and the
Host page as English in a Chinese console (and, for the states the console's substring table did
not match, as a generic sentence that said something the platform never decided).  The console
already names every one of these states, so the helper publishes the code and the console says
the words.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.app_helpers import _host_stage_next_action  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    HostRunRecord,
    HostRunStatus,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
)

CODE = re.compile(r"^[a-z][a-z0-9_]*(?::[a-z0-9_-]+)?$")
PROSE = re.compile(r"[A-Za-z][A-Za-z'-]*(?:\s+[A-Za-z][A-Za-z'-]*){3,}")


def _run(status: HostRunStatus = HostRunStatus.PREPARED) -> HostRunRecord:
    engagement = InMemoryControlPlaneStore().create_engagement(
        EngagementCreateRequest(engagement_id="eng-stage-1", root_domains=("example.test",))
    )
    handoff = PentestHandoff(
        handoff_id="handoff-stage-1",
        source_package_id="pkg-stage-1",
        target=PentestTarget(asset_id="asset-1", host="www.example.test"),
        approved_asset_ids=("asset-1",),
        scope_snapshot=engagement.scope_snapshot,
        run_isolation=RunIsolation(
            run_namespace="host-stage-1",
            evidence_namespace="evidence-stage-1",
            approval_queue_id="approval-stage-1",
        ),
    )
    return HostRunRecord(
        run_id="host-stage-1",
        engagement_id="eng-stage-1",
        handoff=handoff,
        status=status,
    )


def test_a_scheduled_run_names_the_run_it_keeps_scheduled() -> None:
    value = _host_stage_next_action(_run(), "l1_service_recheck", "planned", ())
    assert value == "keep_scheduled_host_mission:host-stage-1"


def test_a_blocked_stage_points_at_that_run_recovery() -> None:
    value = _host_stage_next_action(
        _run(HostRunStatus.RUNNING), "l4_control_validation", "blocked", ("evidence_gap",)
    )
    assert value == "inspect_host_run_recovery:host-stage-1"


def test_a_judging_phase_is_the_node_whose_step_that_is() -> None:
    run = _run(HostRunStatus.RUNNING)
    assert _host_stage_next_action(run, "host_evidence_judge", "completed", ()) == "host_evidence_judge"
    assert (
        _host_stage_next_action(run, "command_primitive_verification", "completed", ())
        == "command_primitive_verification"
    )


def test_the_fallback_is_the_proof_loop_not_a_sentence() -> None:
    value = _host_stage_next_action(_run(HostRunStatus.RUNNING), "l2_hypothesis_generation", "completed", ())
    assert value == "continue_evidence_driven_proof_loop"


def test_no_branch_publishes_a_sentence() -> None:
    run = _run(HostRunStatus.RUNNING)
    values = {
        _host_stage_next_action(_run(), "l1_service_recheck", "planned", ()),
        _host_stage_next_action(run, "l1_service_recheck", "blocked", ()),
        _host_stage_next_action(run, "host_evidence_judge", "completed", ()),
        _host_stage_next_action(run, "command_primitive_verification", "completed", ()),
        _host_stage_next_action(run, "l3_safe_validation", "completed", ()),
    }
    assert len(values) == 5
    for value in values:
        assert not PROSE.search(value), f"{value!r} is a sentence, not a code"
        assert CODE.match(value), f"{value!r} is not a code the console can phrase"
