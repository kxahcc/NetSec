"""The report-draft gate: rebuilt when content changed, not on every graph advance.

``_maybe_auto_report_drafts`` decides whether an open draft still matches the run.  Deciding
costs a *full* report rebuild (``current_mission_report`` / ``current_engagement_report``
replay every event and deep-copy the workspace per event), and the graph advance called it
unconditionally.  Measured 2026-09-21: one advance did not finish inside 150s and a single
``/report`` read took 77-120s.

Two pins, each of which fails without its fix:

1. an unchanged event stream returns before the rebuild;
2. a new non-report event re-opens the gate (the pin would otherwise pass by never running it).
"""

from __future__ import annotations

import netsec_control_plane.app as app_module
import netsec_control_plane.report_writer_service as writer_module
from types import SimpleNamespace


class _Event:
    def __init__(self, event_id: str, event_type: str) -> None:
        self.event_id = event_id
        self.event_type = event_type


class _Store:
    def __init__(self, events: list[_Event]) -> None:
        self.events = events
        self.reads = 0

    def list_recent_events(self, engagement_id: str, *, limit: int):
        self.reads += 1
        return tuple(self.events[-limit:])


class _Runtime:
    def __init__(self, store: _Store) -> None:
        self.active_store = store


def test_the_watermark_ignores_the_maintenance_own_writes() -> None:
    store = _Store(
        [
            _Event("ev_1", "host.asset.observed"),
            _Event("ev_2", "report.draft_created"),
            _Event("ev_3", "report.superseded"),
        ]
    )
    assert app_module._report_draft_watermark("eng-x", runtime=_Runtime(store)) == "ev_1"


def test_worker_pool_and_service_plumbing_do_not_reopen_the_report_writer() -> None:
    store = _Store(
        [
            _Event("ev_content", "host.evidence.recorded"),
            _Event("ev_pool", "agent_runtime.worker_pool_configured"),
            _Event(
                "ev_service",
                "agent_runtime.production_service_handler_completed",
            ),
            _Event("ev_graph", "agent_framework.gate_auto_approved"),
        ]
    )

    assert app_module._report_draft_watermark("eng-y", runtime=_Runtime(store)) == (
        "ev_content"
    )
    assert app_module._is_report_maintenance_event(
        _Event("ev_stage1", "stage1.summary")
    )


def test_an_unchanged_stream_returns_before_the_rebuild(monkeypatch) -> None:
    engagement = "eng-x"
    store = _Store([_Event("ev_1", "host.asset.observed")])
    runtime = _Runtime(store)
    rebuilds: list[str] = []
    _stub_maintenance(monkeypatch, rebuilds)
    app_module._report_draft_watermarks.pop(engagement, None)

    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)
    first = len(rebuilds)
    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)

    assert first == 1, "the first call must actually run the maintenance"
    assert len(rebuilds) == 1, (
        "the second call rebuilt the report again although no non-report event arrived"
    )


def test_a_new_event_re_opens_the_gate(monkeypatch) -> None:
    engagement = "eng-y"
    store = _Store([_Event("ev_1", "host.asset.observed")])
    runtime = _Runtime(store)
    rebuilds: list[str] = []
    _stub_maintenance(monkeypatch, rebuilds)
    app_module._report_draft_watermarks.pop(engagement, None)

    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)
    store.events.append(_Event("ev_2", "host.evidence.recorded"))
    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)

    assert len(rebuilds) == 2, "a new event did not re-open the gate"


def test_automatic_report_refresh_never_downgrades_a_model_report() -> None:
    def report(*, risk: str, candidates: int, confirmed: int) -> SimpleNamespace:
        return SimpleNamespace(
            executive_summary="factual summary",
            sections=(
                SimpleNamespace(
                    section_id="summary",
                    items=(
                        {
                            "highest_risk_level": risk,
                            "candidate_finding_count": candidates,
                            "confirmed_finding_count": confirmed,
                        },
                    ),
                ),
                SimpleNamespace(section_id="host_validation", items=(1,) * confirmed),
                SimpleNamespace(section_id="web_findings", items=()),
            ),
        )

    prior = report(risk="critical", candidates=9, confirmed=6)
    live = report(risk="none", candidates=6, confirmed=0)

    assert app_module._report_material_regresses(prior, live) is True
    assert app_module._report_material_regresses(live, prior) is False


class _Empty:
    missions: tuple[object, ...] = ()


class _MissionReports:
    missions = (
        SimpleNamespace(
            mission_id="mission-1",
            primary_conversation_id="conversation-1",
            report_status="draft",
        ),
    )


class _NoRevisions:
    revisions: tuple[object, ...] = ()


def test_project_draft_waits_for_terminal_host_evidence_sync(monkeypatch) -> None:
    engagement = "eng-host-sync-gate"
    store = _Store([_Event("ev_1", "host_run.running")])
    runtime = _Runtime(store)
    runtime.active_model_config_store = object()
    runtime.active_settings = object()
    live_metrics = {
        "host_run_count": 1,
        "terminal_host_run_count": 0,
        "host_evidence_sync_count": 0,
    }
    drafts: list[dict[str, object]] = []
    monkeypatch.setattr(writer_module,
        "current_mission_projection",
        lambda *a, **k: _MissionReports(),
    )
    monkeypatch.setattr(writer_module,
        "_report_lifecycle_projection",
        lambda *a, **k: _NoRevisions(),
    )
    monkeypatch.setattr(writer_module,
        "current_engagement_report",
        lambda *a, **k: SimpleNamespace(metrics=dict(live_metrics)),
    )
    monkeypatch.setattr(writer_module,
        "_create_persisted_report_draft",
        lambda report, **kwargs: drafts.append(kwargs),
    )
    app_module._report_draft_watermarks.pop(engagement, None)

    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)

    assert drafts == []
    assert engagement not in app_module._report_draft_watermarks

    live_metrics.update(terminal_host_run_count=1, host_evidence_sync_count=0)
    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)
    assert drafts == []

    store.events.append(_Event("ev_2", "host_run.evidence_synced"))
    live_metrics["host_evidence_sync_count"] = 1
    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)

    assert len(drafts) == 1
    assert app_module._report_draft_watermarks[engagement] == "ev_2"


def _stub_maintenance(monkeypatch, rebuilds: list[str]) -> None:
    """Replace the two expensive reads with counters, leaving the gate in place."""

    monkeypatch.setattr(writer_module,
        "current_mission_projection",
        lambda *a, **k: rebuilds.append("projection") or _Empty(),
    )
    monkeypatch.setattr(writer_module, "_report_lifecycle_projection", lambda *a, **k: _NoRevisions()
    )
