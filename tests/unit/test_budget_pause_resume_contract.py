"""Budget exhaustion parks a run as *resumable*; raising the budget continues it.

Design decision 7: exhausting the budget is not a failure.  The run must end up
in a resumable state with a partial result, and a later raise + resume must
continue the same run from the same node -- not create a new run and not replay
the whole engagement.

The daemon gate tests (``test_cost_budget.py``) only prove that work *stops*.
These pin what happens to the run and to its unfinished tasks across the pause
and the resume, which is the half a real run depends on.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from fastapi.testclient import TestClient  # noqa: E402

from netsec_control_plane.app import create_app  # noqa: E402
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.server import ServerSettings  # noqa: E402
from netsec_control_plane.report_export import (  # noqa: E402
    markdown_export,
    missing_narrative_notice,
)
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    AssetType,
    HostRunRecord,
    HostRunStatus,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
)
from netsec_web_intel_agent import DiscoveredAsset  # noqa: E402


def _host_run_fixture():
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-budget-resume", root_domains=("target.test",))
    )
    discovered = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.URL,
                value="http://target.test/",
                source_id="manual-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = discovered.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")
    record = store.get_engagement(engagement.engagement_id)
    store.create_host_run(
        HostRunRecord(
            run_id="run-budget-1",
            engagement_id=engagement.engagement_id,
            status=HostRunStatus.RUNNING,
            handoff=PentestHandoff(
                handoff_id="handoff-budget-1",
                source_package_id="pkg-budget-1",
                target=PentestTarget(asset_id=asset_id, host="target.test", url="http://target.test/"),
                approved_asset_ids=(asset_id,),
                scope_snapshot=record.scope_snapshot,
                run_isolation=RunIsolation(
                    run_namespace="run-budget-1",
                    evidence_namespace="evidence-budget-1",
                    approval_queue_id="approval-budget-1",
                ),
            ),
        ),
        actor="operator",
    )
    client = TestClient(
        create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000))
    )
    return client, store, engagement.engagement_id


def _pool(client: TestClient, engagement_id: str, *, paused: bool) -> dict:
    response = client.put(
        f"/engagements/{engagement_id}/agent-runtime/worker-pool",
        json={
            "enabled": True,
            "paused": paused,
            "actor_id": "operator",
            "reason": "budget gate" if paused else "budget raised",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_budget_pause_parks_the_run_and_resume_continues_it() -> None:
    client, store, engagement_id = _host_run_fixture()

    _pool(client, engagement_id, paused=True)
    paused_run = store.get_host_run(engagement_id, "run-budget-1")
    assert paused_run.status == HostRunStatus.PAUSED, (
        "a budget stop must leave the run resumable, not running and not failed"
    )

    # Raising the budget and resuming returns the *same* run to running: no new
    # run, no restart, no new tasks.
    _pool(client, engagement_id, paused=False)
    resumed_run = store.get_host_run(engagement_id, "run-budget-1")
    assert resumed_run.status == HostRunStatus.RUNNING
    assert resumed_run.run_id == paused_run.run_id

    events = [event.event_type for event in store.list_events(engagement_id)]
    assert "host_run.paused" in events
    assert "host_run.resumed" in events
    assert events.index("host_run.paused") < events.index("host_run.resumed")
    # Nothing was created to "resume" with: the run is the same work item.
    assert [event for event in store.list_events(engagement_id) if event.event_type == "host_run.prepared"] != []
    assert len({event.run_id for event in store.list_events(engagement_id) if event.run_id}) == 1


def test_a_paused_run_still_yields_a_report_marked_partial() -> None:
    """Decision 7: publish what is established, but say it is partial."""

    from netsec_control_plane.app import _build_flow_state
    from netsec_control_plane.reporting import build_engagement_report

    client, store, engagement_id = _host_run_fixture()
    _pool(client, engagement_id, paused=True)

    engagement = store.get_engagement(engagement_id)
    events = tuple(store.list_events(engagement_id))
    report = build_engagement_report(
        engagement=engagement,
        assets=store.list_assets(engagement_id),
        assessment=store.get_web_assessment(engagement_id),
        host_runs=store.list_host_runs(engagement_id),
        events=events,
        flow_state=_build_flow_state(
            engagement_id,
            assets=store.list_assets(engagement_id),
            assessment=store.get_web_assessment(engagement_id),
            host_runs=store.list_host_runs(engagement_id),
            model_provider=None,
            events=events,
        ),
    )

    assert report.is_partial is True, "a paused run cannot produce a final report"
    assert "paused" in report.partial_reason
    assert report.covered_event_count == len(store.list_events(engagement_id))
    # The body belongs to the model (review 16 §7.20): the platform authors no report body, so
    # the partial state has to travel where the reader actually meets it -- the file the export
    # serves while there is no model-written body yet.
    assert report.markdown == "", "the platform does not author the report body"
    notice = markdown_export(report, fallback=missing_narrative_notice(report, language="en-US"))
    assert "No report yet" in notice
    assert "has not finished" in notice and "paused" in notice


def test_a_finished_run_is_not_marked_partial() -> None:
    from netsec_control_plane.app import _build_flow_state
    from netsec_control_plane.reporting import build_engagement_report
    from netsec_v2_contracts import HostRunStatus

    client, store, engagement_id = _host_run_fixture()
    run = store.get_host_run(engagement_id, "run-budget-1")
    store.update_host_run(
        run.model_copy(update={"status": HostRunStatus.SUCCEEDED}),
        actor="operator",
        event_type="host_run.completed",
    )

    events = tuple(store.list_events(engagement_id))
    report = build_engagement_report(
        engagement=store.get_engagement(engagement_id),
        assets=store.list_assets(engagement_id),
        assessment=store.get_web_assessment(engagement_id),
        host_runs=store.list_host_runs(engagement_id),
        events=events,
        flow_state=_build_flow_state(
            engagement_id,
            assets=store.list_assets(engagement_id),
            assessment=store.get_web_assessment(engagement_id),
            host_runs=store.list_host_runs(engagement_id),
            model_provider=None,
            events=events,
        ),
    )
    assert report.is_partial is False
    assert report.partial_reason == ""


def test_a_recon_only_engagement_is_partial() -> None:
    """No deep-test run means the engagement has not reached stage 2.

    The first version of this check looked at *task creation events* and counted
    every task whose creation payload said ready/planned -- i.e. historical
    creations, not currently open work -- so a finished run (r11) reported
    "29 task materialisation(s) without a terminal run" and was called partial.
    Partialness follows the runs' own terminal state.
    """

    from netsec_control_plane.app import _build_flow_state
    from netsec_control_plane.engagements import EngagementCreateRequest
    from netsec_control_plane.reporting import build_engagement_report

    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-recon-only", root_domains=("target.test",))
    )
    events = tuple(store.list_events(engagement.engagement_id))
    report = build_engagement_report(
        engagement=engagement,
        assets=store.list_assets(engagement.engagement_id),
        assessment=store.get_web_assessment(engagement.engagement_id),
        host_runs=(),
        events=events,
        flow_state=_build_flow_state(
            engagement.engagement_id,
            assets=store.list_assets(engagement.engagement_id),
            assessment=store.get_web_assessment(engagement.engagement_id),
            host_runs=(),
            model_provider=None,
            events=events,
        ),
    )
    assert report.is_partial is True
    assert "no host run" in report.partial_reason
