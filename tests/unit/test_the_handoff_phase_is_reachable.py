"""The phase that says "the survey is done, hand a target to Host" must be reachable.

It was not.  Its predecessor's completion was read from a ``stage1.summary``
event, and that event only the deleted two-stage methodology graph produced, so
on a live run the anchor read "not finished" forever and the block above
``stage2_handoff`` returned unconditionally.  Measured 2026-09-21: 27
engagements, ``stage2_handoff`` on none of them.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app_helpers import (  # noqa: E402
    _current_flow_phase,
    _flow_survey_is_open,
    _latest_host_run_status,
)


def _phase(
    *,
    approved_assets: tuple = (object(),),
    approved_assessed: tuple = (),
    approved_unmeasured: tuple = (),
    assessment: object | None = None,
    events: tuple = (),
    candidate_assets: tuple = (),
) -> str:
    return _current_flow_phase(
        assets=(object(),),
        candidate_assets=candidate_assets,
        approved_assets=approved_assets,
        approved_assessed=approved_assessed,
        approved_unmeasured=approved_unmeasured,
        assessment=assessment,
        host_runs=(),
        prepared_runs=(),
        running_runs=(),
        events=events,
    )


def test_a_measured_asset_reaches_the_handoff_phase_with_events_on_record() -> None:
    """The live shape: an assessment, an approved asset, a populated event log."""

    phase = _phase(
        approved_assessed=(object(),),
        approved_unmeasured=(object(),),
        assessment=object(),
        events=(object(),),
    )

    assert phase == "stage2_handoff"


def test_a_survey_with_nothing_measured_still_reads_as_the_survey() -> None:
    phase = _phase(
        approved_unmeasured=(object(),),
        assessment=object(),
        events=(object(),),
    )

    assert phase == "web_surface_assessment"


def test_the_survey_reading_has_one_definition() -> None:
    """The same fact the handoff readiness and the pending blocker are built from."""

    assert _flow_survey_is_open(approved_assessed=(), approved_unmeasured=(object(),)) is True
    assert _flow_survey_is_open(approved_assessed=(object(),), approved_unmeasured=()) is False
    # Partial coverage is not "open": what is measured can be handed off.
    assert _flow_survey_is_open(
        approved_assessed=(object(),), approved_unmeasured=(object(),)
    ) is False
    assert _flow_survey_is_open(approved_assessed=(), approved_unmeasured=()) is False


def test_a_direct_ip_target_skips_the_survey_entirely() -> None:
    """The operator's other Stage 2 entry: an exact IP/service asset, no Web survey."""

    phase = _phase(approved_assessed=(object(),), assessment=None, events=(object(),))

    assert phase == "stage2_handoff"


def test_an_active_stage1_worker_cannot_be_projected_as_handoff_ready() -> None:
    asset = SimpleNamespace(asset_id="asset-url")
    task_event = SimpleNamespace(
        event_type="agent_runtime.task_created",
        payload={
            "task": {
                "task_id": "operator.web_surface.1",
                "worker_kind": "web_surface",
                "target_asset_ids": ["asset-url"],
                "status": "running",
                "metadata": {"source": "agent_framework_service_handler"},
            }
        },
    )

    phase = _phase(
        approved_assets=(asset,),
        approved_assessed=(asset,),
        assessment=object(),
        events=(task_event,),
    )

    assert phase == "web_surface_assessment"


def test_the_newest_host_run_controls_phase_instead_of_stale_history() -> None:
    stale_running = SimpleNamespace(
        run_id="host-old-running",
        status="running",
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )
    latest_terminal = SimpleNamespace(
        run_id="host-latest-terminal",
        status="budget_exhausted",
        created_at="2026-01-01T00:10:00Z",
        updated_at="2026-01-01T00:20:00Z",
    )

    assert _latest_host_run_status((stale_running, latest_terminal)) == "budget_exhausted"
    phase = _current_flow_phase(
        assets=(object(),),
        candidate_assets=(),
        approved_assets=(object(),),
        approved_assessed=(object(),),
        approved_unmeasured=(),
        assessment=object(),
        host_runs=(stale_running, latest_terminal),
        prepared_runs=(),
        running_runs=(stale_running,),
    )

    assert phase == "host_run_review"
