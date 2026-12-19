"""Report draft watermark and automatic maintenance lifecycle."""

from __future__ import annotations

import sys
from typing import Any, Mapping
from netsec_v2_contracts import (
    MissionType,
)


def _writer_hook(name: str):
    writer = sys.modules.get("netsec_control_plane.report_writer_service")
    app = sys.modules.get("netsec_control_plane.app")
    for module in (writer, app):
        candidate = getattr(module, name, None) if module is not None else None
        if callable(candidate) and getattr(candidate, "__module__", "") != __name__:
            return candidate
    raise RuntimeError(f"report writer hook is unavailable: {name}")


_report_draft_watermarks: dict[str, str] = {}

_REPORT_WATERMARK_PLUMBING_EVENTS: frozenset[str] = frozenset(
    {
        "agent_framework.graph_run",
        "agent_framework.service_handler_executed",
        "agent_runtime.worker_pool_configured",
        "agent_runtime.production_service_handler_completed",
        "stage1.prioritisation.recorded",
        "stage1.summary",
    }
)


def _maybe_auto_report_drafts(
    engagement_id: str, actor_id: str = "system", *, runtime
) -> None:
    """Auto-maintain report drafts when a stage completes.

    Reports are projections of durable state. At stage boundaries the
    system freezes a draft so the operator can review/finalize it; a
    second stage completion updates the live summary but does not spam new
    draft revisions while one is already open.

    The maintenance has one cheap gate in front of it, because the body below *rebuilds the
    whole report* to compare it (``current_mission_report`` / ``current_engagement_report``
    replay every event), and the graph advance calls it on *every* advance.  Measured
    2026-09-21 on the live run: one advance did not finish inside 150s, a single ``/report``
    read took 77s (91s on another engagement), and py-spy caught nine concurrent advance
    handlers with several inside this rebuild -- one holding the GIL in a deepcopy.  A report
    can only change when a non-report event arrives, so the gate is the newest event that is
    not one of this maintenance's own writes.
    """
    response_language = _writer_hook("_resolve_engagement_report_language")(
        engagement_id,
        runtime=runtime,
    )
    watermark = _report_draft_watermark(engagement_id, runtime=runtime)
    if watermark and _report_draft_watermarks.get(engagement_id) == watermark:
        return
    latch_watermark = True
    try:
        projection = _writer_hook("current_mission_projection")(
            engagement_id, runtime=runtime
        )
        for mission in projection.missions:
            conversation_id = mission.primary_conversation_id or ""
            lifecycle = _writer_hook("_report_lifecycle_projection")(
                engagement_id=engagement_id,
                mission_id=mission.mission_id,
                conversation_id=conversation_id,
                document_id=_writer_hook("report_document_id")(
                    engagement_id,
                    mission.mission_id,
                    conversation_id,
                    response_language,
                ),
                active_store=runtime.active_store,
            )
            open_revisions = tuple(
                item
                for item in lifecycle.revisions
                if item.status in {"draft", "in_review"}
            )
            if open_revisions:
                # An open draft is refreshed only when the underlying
                # content actually changed (e.g. ASM re-run added findings,
                # Host terminal evidence synced).  Unchanged drafts are
                # left alone to avoid revision spam.
                prior = _writer_hook("_report_snapshot_by_id")(
                    open_revisions[0].report_id, active_store=runtime.active_store
                )
                live_refresh = _writer_hook("current_mission_report")(
                    mission.mission_id,
                    conversation_id=conversation_id,
                    response_language=response_language,
                    runtime=runtime,
                )
                if _writer_hook("_report_result_signature")(prior) == _writer_hook(
                    "_report_result_signature"
                )(live_refresh):
                    continue
                if _writer_hook("_report_material_regresses")(prior, live_refresh):
                    continue
                # ...but a *finding-level* change is what earns a new frozen
                # revision.  Process prose, counters and event growth change the
                # signature on every stage boundary, which is how one Stage-1 run
                # produced 7 `report.draft_created` / 5 `report.superseded`
                # events.  Measured live on eng_v2d_accept_20260914_dvwa_full_r3.
                if _writer_hook("_report_material_signal")(prior) == _writer_hook(
                    "_report_material_signal"
                )(live_refresh):
                    continue
                _writer_hook("_create_persisted_report_draft")(
                    live_refresh,
                    actor_id=actor_id,
                    note="Auto draft refreshed in place on content change",
                    in_place=True,
                    active_model_config_store=runtime.active_model_config_store,
                    active_settings=runtime.active_settings,
                    active_store=runtime.active_store,
                )
                continue
            if mission.report_status:
                # Finalized/in-review reports are not auto-refreshed.
                continue
            terminal = mission.status in {"completed", "failed", "cancelled"}
            if mission.mission_type is MissionType.HOST_PENTEST:
                run_ids = set(mission.host_run_ids)
                mission_runs = tuple(
                    run
                    for run in runtime.active_store.list_host_runs(engagement_id)
                    if run.run_id in run_ids
                )
                terminal = bool(mission_runs) and all(
                    str(getattr(run.status, "value", run.status))
                    in {"succeeded", "budget_exhausted", "failed", "cancelled"}
                    for run in mission_runs
                )
            if not terminal:
                continue
            live = _writer_hook("current_mission_report")(
                mission.mission_id,
                conversation_id=conversation_id,
                response_language=response_language,
                runtime=runtime,
            )
            _writer_hook("_create_persisted_report_draft")(
                live,
                actor_id=actor_id,
                note="Auto draft after stage completion",
                active_model_config_store=runtime.active_model_config_store,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
        # Project-level draft once the engagement has produced at least one
        # persisted child report.
        project_lifecycle = _writer_hook("_report_lifecycle_projection")(
            engagement_id=engagement_id,
            mission_id="",
            conversation_id="",
            document_id=_writer_hook("report_document_id")(
                engagement_id, "", "", response_language
            ),
            active_store=runtime.active_store,
        )
        open_project_revisions = tuple(
            item
            for item in project_lifecycle.revisions
            if item.status in {"draft", "in_review"}
        )
        project_in_place = False
        if open_project_revisions:
            prior = _writer_hook("_report_snapshot_by_id")(
                open_project_revisions[0].report_id, active_store=runtime.active_store
            )
            live = _writer_hook("current_engagement_report")(
                engagement_id, response_language=response_language, runtime=runtime
            )
            if _writer_hook("_report_result_signature")(prior) == _writer_hook(
                "_report_result_signature"
            )(live):
                return
            if _writer_hook("_report_material_regresses")(prior, live):
                return
            # Same rule as the mission-level branch: a finding-level change
            # refreshes the open project draft *in place*; only prose/counter
            # growth is ignored.  Creating a fresh revision here is what made one
            # document collect 12 replacements in the r9 acceptance run (22
            # `report.draft_created` events for a single project report).
            if _writer_hook("_report_material_signal")(prior) == _writer_hook(
                "_report_material_signal"
            )(live):
                return
            project_in_place = True
        else:
            child_reports = sum(
                1 for mission in projection.missions if mission.report_status
            )
            if child_reports == 0:
                return
            live = _writer_hook("current_engagement_report")(
                engagement_id, response_language=response_language, runtime=runtime
            )
        metrics = live.metrics if isinstance(live.metrics, dict) else {}
        host_run_count = int(metrics.get("host_run_count") or 0)
        terminal_host_run_count = int(metrics.get("terminal_host_run_count") or 0)
        host_evidence_sync_count = int(metrics.get("host_evidence_sync_count") or 0)
        if host_run_count and terminal_host_run_count < host_run_count:
            # Never freeze a project roll-up while a Host lane can still add
            # findings.  The event that terminates the lane re-opens this gate.
            latch_watermark = False
            return
        if terminal_host_run_count and not host_evidence_sync_count:
            # A terminal Host report without its evidence package is a partial
            # pre-sync projection.  Creating it as a draft made the UI show
            # "0 confirmed" until an operator manually regenerated the report.
            latch_watermark = False
            return
        _writer_hook("_create_persisted_report_draft")(
            live,
            actor_id=actor_id,
            note="Auto project draft after stage reports (refreshed on content change)",
            in_place=project_in_place,
            active_model_config_store=runtime.active_model_config_store,
            active_settings=runtime.active_settings,
            active_store=runtime.active_store,
        )
    except Exception as exc:  # noqa: BLE001 - report maintenance is best-effort
        print(f"[auto-report] {engagement_id}: {type(exc).__name__}: {exc}", flush=True)
    finally:
        # Latch the gate even when the body raised: a failing rebuild must not be retried on
        # every later advance of the same unchanged event stream.
        if watermark and latch_watermark:
            _report_draft_watermarks[engagement_id] = watermark


def _report_draft_watermark(engagement_id: str, *, runtime) -> str:
    """The newest event that is not one of the report maintenance's own writes.

    ``report.*`` events are what this maintenance produces, so counting them would make the
    gate re-open on its own output -- a rebuild per advance, which is the shape being fixed.
    The writer also writes an ``agent_runtime.task_created`` for its own task, and that is a
    non-report event: counting it re-opened the writer's own gate (measured in the pin for
    this rule, and it is the same shape in production).
    """

    try:
        recent = runtime.active_store.list_recent_events(engagement_id, limit=256)
    except Exception:  # noqa: BLE001 - an unreadable feed must not block the advance
        return ""
    # ``list_recent_events`` returns oldest -> newest (it reverses the descending query), so
    # the newest candidate is the last one.  Iterating forward made the watermark stick on the
    # oldest event in the window, which is the same as never re-opening the gate.
    for event in reversed(recent):
        if _is_report_maintenance_event(event):
            continue
        return str(getattr(event, "event_id", "") or "")
    return ""


def _is_report_maintenance_event(event: Any) -> bool:
    """Whether this event was written by the report maintenance itself.

    Two families, and both have to be excluded or the gate opens on its own output:
    ``report.*`` (the drafts and their revisions) and the maintenance's own runtime task
    (``agent_runtime.task_created`` carrying ``report_writer: True``).

    A third family turned out to matter: the *plumbing* an advance writes while it moves the
    graph.  None of it can change what a report says, but each one moved the watermark, so a
    finished-but-still-advancing run re-ran the writer every couple of minutes -- measured on
    the fourth acceptance run (2026-09-21), drafts at 09:48, 09:49, 09:51, 09:53, 09:54,
    10:03 and 10:08 with the run's facts unchanged.  The watermark is supposed to move when
    the run learns something, not when the scheduler ticks.
    """

    event_type = str(getattr(event, "event_type", "") or "")
    if event_type.startswith("report."):
        return True
    if event_type.startswith("agent_runtime.report_writer_"):
        return True
    # Runtime lifecycle is scheduler/execution plumbing, not report content.
    # In particular, the host completion path emits a final task_updated after
    # the writer has already launched; counting it produced a second writer for
    # the same facts.  Model/tool/context events from any Agent are likewise
    # accounting rows.  Real security facts arrive as host.*, evidence.*,
    # judgement.*, worker_reported or explicit asset/finding events.
    if event_type.startswith(
        (
            "agent_framework.",
            "agent_runtime.task_",
            "agent_runtime.model_call_",
            "agent_runtime.tool_",
            "agent_runtime.context_",
            "agent_runtime.scheduler_",
            "agent_runtime.dispatch_",
            "agent_runtime.worker_pool_",
            "agent_runtime.production_service_handler_",
            # LangGraph continuation and its service handler are execution
            # plumbing. They do not add report facts, but R135 emitted both
            # while the first report writer was finishing; the next poll then
            # treated them as a new watermark and ran a second writer over the
            # identical ledger.
            "agent_framework.graph_run",
            "agent_framework.service_handler_",
        )
    ):
        return True
    if event_type in _REPORT_WATERMARK_PLUMBING_EVENTS:
        return True
    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return False
    task_id = str(payload.get("task_id") or "").strip()
    if (
        task_id.startswith("task.report.writer.")
        or task_id == "control_plane_hook.report_writer"
    ):
        # A direct writer run emits task/model lifecycle events for the same
        # engagement while it is working.  Counting those as new content makes
        # the writer re-open its own gate after every model call.
        return True
    if str(payload.get("worker_kind") or "").strip() == "report_writer":
        return True
    task = payload.get("task")
    if isinstance(task, Mapping):
        if str(task.get("task_id") or "").startswith("task.report.writer."):
            return True
        # The flag lives in the task's metadata, not on the task itself -- reading it from the
        # top level is why the first version of this rule let the writer re-open its own gate.
        metadata = task.get("metadata")
        if isinstance(metadata, Mapping) and metadata.get("report_writer"):
            return True
    update = payload.get("update")
    return isinstance(update, Mapping) and bool(update.get("report_writer_completed"))
