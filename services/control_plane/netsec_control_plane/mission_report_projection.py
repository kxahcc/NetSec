from __future__ import annotations

import hashlib
import re
import sys
import threading
import time
from functools import partial
from typing import Any, Literal
from urllib.parse import parse_qs, urlparse

from netsec_v2_contracts import AgentEvent, MissionType

from .agent_runtime import (
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    build_agent_runtime_snapshot as _default_build_agent_runtime_snapshot,
    build_runtime_explicit_tasks as _default_build_runtime_explicit_tasks,
)
from .app_helpers import (
    _AGENT_RUNTIME_CACHE_MAX_AGE_SECONDS,
    _MISSION_PROJECTION_CACHE_MAX_AGE_SECONDS,
    _actionable_agent_action_candidates,
    _agent_runtime_cache,
    _agent_runtime_cache_lock,
    _build_flow_state as _default_build_flow_state,
    _host_runs_signature,
    _live_report_cache,
    _mission_conversation_graph_run_id,
    _mission_conversation_id,
    _mission_projection_cache,
    _mission_projection_cache_lock,
    _projected_runtime_explicit_tasks,
    _stateful_event_signature,
    _store_runtime_projection,
)
from .mission_identity import host_mission_id, stage1_mission_id
from .localization import ResponseLanguage
from .missions import build_mission_control_projection as _default_build_mission_control_projection
from .report_writer_projection import _report_bounded_sentences
from .reporting import (
    EngagementReportResponse,
    build_engagement_report,
    build_report_writer_context,
    evidence_number_map_for,
)


def _compat_hook(name: str, default):
    module = sys.modules.get("netsec_control_plane.app")
    candidate = getattr(module, name, None) if module is not None else None
    if (
        candidate is not None
        and getattr(candidate, "__module__", "") == __name__
        and getattr(candidate, "__name__", "") == name
    ):
        candidate = None
    return candidate if callable(candidate) else default


def _build_flow_state(*args, **kwargs):
    return _compat_hook("_build_flow_state", _default_build_flow_state)(*args, **kwargs)


def build_agent_runtime_snapshot(*args, **kwargs):
    return _compat_hook(
        "build_agent_runtime_snapshot",
        _default_build_agent_runtime_snapshot,
    )(*args, **kwargs)


def build_runtime_explicit_tasks(*args, **kwargs):
    return _compat_hook(
        "build_runtime_explicit_tasks",
        _default_build_runtime_explicit_tasks,
    )(*args, **kwargs)


def build_mission_control_projection(*args, **kwargs):
    return _compat_hook(
        "build_mission_control_projection",
        _default_build_mission_control_projection,
    )(*args, **kwargs)


def build_current_engagement_agent_runtime(*args, **kwargs):
    return _compat_hook(
        "build_current_engagement_agent_runtime",
        _default_build_current_engagement_agent_runtime,
    )(*args, **kwargs)


_live_report_cache_lock = threading.RLock()


_live_report_cache_flights: dict[str, threading.Event] = {}


def _live_report_cached(
    cache_key: str,
    signature: str,
    builder,
) -> EngagementReportResponse:
    while True:
        with _live_report_cache_lock:
            now = time.monotonic()
            cached = _live_report_cache.get(cache_key)
            if cached is not None and cached[1] == signature and now - cached[0] <= 300.0:
                return cached[2]
            flight = _live_report_cache_flights.get(cache_key)
            if flight is None:
                flight = threading.Event()
                _live_report_cache_flights[cache_key] = flight
                break
        flight.wait()

    try:
        report = builder()
        with _live_report_cache_lock:
            _live_report_cache[cache_key] = (time.monotonic(), signature, report)
            if len(_live_report_cache) > 128:
                for key in list(_live_report_cache)[:64]:
                    _live_report_cache.pop(key, None)
        return report
    finally:
        with _live_report_cache_lock:
            _live_report_cache_flights.pop(cache_key, None)
            flight.set()


def _zh_report_stage_label(node: str) -> str:
    value = str(node or "").strip()
    mapping = {
        "asm": "Web 资产情报",
        "web_asset_intelligence": "Web 资产情报",
        "web": "Web 资产情报",
        "host": "Host 渗透测试",
        "host_pentest": "Host 渗透测试",
        "host_stage_start": "Host 阶段启动",
        "host_stage_review": "Host 证据复核",
        "host_stage_tool_loop": "Host 工具循环",
        "host_run_start": "Host 运行启动",
        "host_run_complete": "Host 运行完成",
        "host_session_start": "Host 会话启动",
        "host_session_complete": "Host 会话完成",
        "host_agent_turn": "Host 决策回合",
        "host_tool_batch": "Host 工具批次",
        "report_writer": "报告生成",
        "report": "报告生成",
    }
    if value in mapping:
        return mapping[value]
    lowered = value.lower().replace("_", " ").replace("-", " ")
    return lowered[:1].upper() + lowered[1:] if lowered else "未知阶段"


def _build_evidence_material_index(engagement_id: str, *, active_store) -> dict[str, dict[str, str]]:
    """Map evidence ids to structured material from tool envelopes.

    The Report Writer agent needs the actual probe/command details behind
    each evidence id (tool, method, URL, command, result, key facts) so it
    can write concrete PoC/repro/target fields instead of "未提供".
    """
    index: dict[str, dict[str, str]] = {}
    try:
        events = active_store.list_events(engagement_id)
    except Exception:  # noqa: BLE001 - best-effort material index
        return index
    for event in events:
        if str(getattr(event, "event_type", "") or "") != "agent_runtime.tool_loop_turn_recorded":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        for env in (payload.get("tool_result_envelopes") or ()):
            if not isinstance(env, dict):
                continue
            refs = env.get("evidence_refs") or ()
            if not refs:
                continue
            tool_id = str(env.get("tool_id") or "")
            args = env.get("request_arguments") or {}
            method = str(args.get("method") or "")
            url = str(args.get("url") or "")
            command = env.get("command")
            if isinstance(command, list):
                command = " ".join(str(x) for x in command)
            command = str(command or "").strip()
            summary = str(env.get("summary") or "").strip().replace("\n", " ")[:260]
            key_facts = env.get("key_facts") or ()
            facts = "；".join(
                f"{str(x.get('type') or '')}={str(x.get('status') or '')}"
                for x in key_facts if isinstance(x, dict) and x.get("type")
            )[:160]
            def _probe_param(raw_url: str, raw_command: str) -> str:
                if raw_url:
                    try:
                        parsed = urlparse(raw_url if "://" in raw_url else f"//{raw_url}")
                        if parsed.query:
                            qs = parse_qs(parsed.query, keep_blank_values=True)
                            if qs:
                                return next(iter(qs))
                    except Exception:  # noqa: BLE001 - best-effort param extraction
                        pass
                candidates: dict[str, int] = {}

                def _add(key: str, score: int) -> None:
                    key = key.strip()
                    if not key or len(key) > 40 or key.isupper():
                        return
                    candidates[key] = max(candidates.get(key, 0), score)

                for matched in re.finditer(
                    r"(?:--data-urlencode|--data(?:-binary)?|-d)\s*[\"']?([A-Za-z_][A-Za-z0-9_.-]*)\s*=",
                    raw_command,
                ):
                    _add(matched.group(1), 4)
                for matched in re.finditer(
                    r"[\?&]([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*[^&\"'\s]",
                    raw_command,
                ):
                    _add(matched.group(1), 3)
                for matched in re.finditer(
                    r"[\"']([a-z][A-Za-z0-9_.-]*)\s*=\s*[^&\"'\s]",
                    raw_command,
                ):
                    _add(matched.group(1), 1)
                if not candidates:
                    return ""
                vuln_zone = re.search(
                    r"(vulnerabilities/|exec|sqli|xss|upload|setup|config|backup|id=)",
                    raw_command,
                    re.I,
                )
                if vuln_zone:
                    zone_start = max(0, vuln_zone.start() - 100)
                    zone_end = min(len(raw_command), vuln_zone.end() + 220)
                    zone = raw_command[zone_start:zone_end]
                    for key in list(candidates):
                        if key in zone:
                            candidates[key] += 2
                best_key, best_score, best_pos = "", -1, 10**9
                for key, score in candidates.items():
                    pos = raw_command.find(key)
                    if score > best_score or (score == best_score and pos != -1 and pos < best_pos):
                        best_key, best_score, best_pos = key, score, pos
                return best_key

            def _command_context(raw_command: str) -> str:
                # Context comes from the request the command itself carries: the
                # URL it asks for.  A fixed list of interesting paths can only
                # recognise the target it was written for (design review 09,
                # action 1), so the window is centred on the first URL/path in
                # the command instead of on a guessed name.
                match = re.search(r"https?://[^\s\"'<>]+|(?:^|\s)/(?:[\w.\-]+/)*[\w.\-]*", raw_command)
                if not match:
                    return raw_command[:260]
                idx = match.start()
                return raw_command[max(0, idx - 160):idx + 360]

            material = {
                "tool_id": tool_id,
                "method": method,
                "url": url,
                "param": _probe_param(url, command)[:48],
                "command": _report_bounded_sentences(_command_context(command), 420),
                "summary": _report_bounded_sentences(summary, 260),
                "facts": _report_bounded_sentences(facts, 160),
            }
            for ref in refs:
                if not isinstance(ref, dict):
                    continue
                eid = str(ref.get("evidence_id") or "").strip()
                if eid and eid not in index:
                    index[eid] = material
    return index


def _default_build_current_engagement_agent_runtime(
    *,
    engagement_id: str,
    engagement: Any,
    assets: Any,
    assessment: Any,
    host_runs: Any,
    events: Any,
    lightweight: bool = False,
    prebuilt_explicit_tasks: tuple[AgentRuntimeTask, ...] | None = None,
    active_model_config_store,
) -> AgentRuntimeSnapshot:
    try:
        flow_model_provider = active_model_config_store.get_role_status("supervisor")
    except ValueError:
        flow_model_provider = None
    flow_state = _build_flow_state(
        engagement_id,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        model_provider=flow_model_provider,
        events=events,
    )
    try:
        role_profiles = active_model_config_store.list_role_statuses()
    except ValueError:
        role_profiles = ()
    return build_agent_runtime_snapshot(
        engagement=engagement,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        events=events,
        flow_state=flow_state,
        role_profiles=role_profiles,
        lightweight=lightweight,
        prebuilt_explicit_tasks=prebuilt_explicit_tasks,
    )


def current_engagement_agent_runtime(
    engagement_id: str,
    *,
    lightweight: bool = False,
    force_refresh: bool = False,
    event_snapshot: tuple[AgentEvent, ...] | None = None,
 active_model_config_store, active_store) -> AgentRuntimeSnapshot:
    cache_key = f"{engagement_id}:{1 if lightweight else 0}"
    if event_snapshot is None:
        full_rebuild_events: tuple[AgentEvent, ...] | None = None
        events = tuple(active_store.list_recent_events(engagement_id, limit=600))
    else:
        # A caller that already decoded the ledger for a Host projection can
        # lend that immutable snapshot to the runtime projection.  Re-reading
        # it here doubled JSON decoding in every Host state request and made
        # InMemory/list-based stores reread the complete ledger twice.
        full_rebuild_events = tuple(event_snapshot)
        events = full_rebuild_events[-600:]
    signature = _stateful_event_signature(events)
    with _agent_runtime_cache_lock:
        cached = _agent_runtime_cache.get(cache_key)
        if not force_refresh and (
            cached is not None
            and cached[1] == signature
            and time.monotonic() - cached[0] <= _AGENT_RUNTIME_CACHE_MAX_AGE_SECONDS
        ):
            return cached[2]
    engagement = active_store.get_engagement(engagement_id)
    assets = active_store.list_assets(engagement_id)
    assessment = active_store.get_web_assessment(engagement_id)
    host_runs = active_store.list_host_runs(engagement_id)
    prebuilt = _projected_runtime_explicit_tasks(
        engagement_id,
        events,
        current_phase="unknown",
        host_runs=host_runs,
    )
    if prebuilt is not None:
        result = build_current_engagement_agent_runtime(
            engagement_id=engagement_id,
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=events,
            lightweight=lightweight,
            prebuilt_explicit_tasks=prebuilt,
            active_model_config_store=active_model_config_store,
        )
    else:
        # No warm incremental projection (e.g. process restart): the
        # 600-event recent window is NOT enough to rebuild explicit
        # tasks -- early task_created events for persistent run agents
        # fall outside it and the run agent vanishes from the snapshot,
        # so the daemon can never claim the node (deadlock).  Rebuild
        # from the full event ledger once, then keep the projection warm.
        rebuild_events = (
            full_rebuild_events
            if full_rebuild_events is not None
            else (active_store.list_events(engagement_id) or events)
        )
        result = build_current_engagement_agent_runtime(
            engagement_id=engagement_id,
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=rebuild_events,
            lightweight=lightweight,
            active_model_config_store=active_model_config_store,
        )
        if rebuild_events:
            from .agent_runtime import AgentRuntimeContextWindow

            explicit = build_runtime_explicit_tasks(
                engagement_id=engagement_id,
                events=rebuild_events,
                current_phase=result.current_phase,
                context_window=AgentRuntimeContextWindow(
                    schema_version="netsec.agent_context_window/1",
                    strategy="lightweight",
                    max_context_tokens=1,
                    estimated_input_tokens=0,
                    retained_tokens=0,
                    compressed_tokens=0,
                    raw_item_count=0,
                    retained_item_count=0,
                    compressed_item_count=0,
                    overflow_state="ok",
                    pinned_refs=(),
                    sections=(),
                ),
            )
            _store_runtime_projection(
                engagement_id,
                explicit,
                watermark=str(getattr(rebuild_events[-1], "event_id", "") or ""),
                current_phase=result.current_phase,
            )
    # Task lifecycle comes from the event reducer; lease ownership comes from the
    # row-locked lease authority.  Only active lease rows are attached, so a
    # released/expired lease cannot resurrect through this read model.
    leases = {
        task_id: lease
        for task_id, lease in active_store.list_runtime_leases(
            engagement_id
        ).items()
        if lease.status == "active"
    }
    if leases:
        result = result.model_copy(
            update={
                "tasks": tuple(
                    task.model_copy(update={"lease": leases[task.task_id]})
                    if task.task_id in leases
                    else task
                    for task in result.tasks
                )
            }
        )
    with _agent_runtime_cache_lock:
        _agent_runtime_cache[cache_key] = (time.monotonic(), signature, result)
        if len(_agent_runtime_cache) > 64:
            for key in list(_agent_runtime_cache)[:32]:
                _agent_runtime_cache.pop(key, None)
    return result


def _current_mission_projection(
    engagement_id: str,
    *,
    include_events: bool,
    active_model_config_store,
    active_store,
    conversations_view_cache,
    missions_view_cache,
    engagements_view_cache=None,
    daemon_engagements_view_cache=None,
):
    engagement = active_store.get_engagement(engagement_id)
    assets = active_store.list_assets(engagement_id)
    assessment = active_store.get_web_assessment(engagement_id)
    host_runs = active_store.list_host_runs(engagement_id)
    now = time.monotonic()
    host_signature = _host_runs_signature(host_runs)
    # The projection cache is validated on every read, so its change signal must
    # be cheap.  Reading the last 600 event *views* per Engagement per polling
    # cycle was the single largest recurring cost on the console (the whole
    # ledger of every project, JSON-decoded, several times a minute).  A
    # two-column index aggregate answers "did anything change" instead.
    ledger_signature_reader = getattr(active_store, "event_ledger_signature", None)
    if callable(ledger_signature_reader):
        try:
            event_count, latest_sequence = ledger_signature_reader(engagement_id)
            signature = f"{int(event_count)}:{int(latest_sequence)}|{host_signature}"
        except Exception:  # noqa: BLE001 - fall back to the exact signature below.
            signature = ""
    else:
        signature = ""
    if not signature:
        event_views = active_store.list_recent_event_views(engagement_id, limit=600)
        signature = hashlib.sha256(
            (_stateful_event_signature(event_views) + "|" + host_signature).encode("utf-8")
        ).hexdigest()[:24]
    with _mission_projection_cache_lock:
        cached = _mission_projection_cache.get(engagement_id)
        if (
            cached is not None
            and cached[1] == signature
            and now - cached[0] <= _MISSION_PROJECTION_CACHE_MAX_AGE_SECONDS
        ):
            if not include_events:
                return cached[2], ()
            events = (
                active_store.list_events(engagement_id)
                or active_store.list_recent_events(engagement_id, limit=1000)
            )
            return cached[2], events
    # A projection recompute means the event signature changed (or the
    # cache aged out).  Drop the product list caches so archived/restored
    # conversations, new missions and phase transitions become visible
    # immediately instead of lingering behind their TTL.
    conversations_view_cache.mark_stale()
    missions_view_cache.mark_stale()
    if engagements_view_cache is not None:
        engagements_view_cache.mark_stale()
    if daemon_engagements_view_cache is not None:
        daemon_engagements_view_cache.mark_stale()
    # Full ledger, not a fixed window: action requests, host-run gates and
    # missions created earlier than the last ~1000 events otherwise
    # silently vanish from the projection and cannot be decided/resumed
    # (observed: host_runtime_start gate of an attack-chain successor was
    # unreachable after the ledger passed 1000 events).  The projection
    # cache keeps repeated reads cheap.
    events = active_store.list_events(engagement_id) or active_store.list_recent_events(engagement_id, limit=1000)
    projection = build_mission_control_projection(
        engagement=engagement,
        snapshot=build_current_engagement_agent_runtime(
            engagement_id=engagement_id,
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=events,
            lightweight=True,
            active_model_config_store=active_model_config_store,
        ),
        host_runs=host_runs,
        events=events,
    )
    with _mission_projection_cache_lock:
        # Do not retain the full event ledger here.  The cache exists to keep
        # the expensive projection cheap; callers that need raw events read
        # them from the store on the current request only.
        _mission_projection_cache[engagement_id] = (time.monotonic(), signature, projection)
        if len(_mission_projection_cache) > 16:
            for key in list(_mission_projection_cache)[:8]:
                _mission_projection_cache.pop(key, None)
    return projection, events if include_events else ()


def current_mission_projection(engagement_id: str, *, runtime):
    projection, _events = _current_mission_projection(
        engagement_id,
        include_events=False,
        active_model_config_store=runtime.active_model_config_store,
        active_store=runtime.active_store,
        conversations_view_cache=runtime.conversations_view_cache,
        missions_view_cache=runtime.missions_view_cache,
        engagements_view_cache=getattr(runtime, "engagements_view_cache", None),
        daemon_engagements_view_cache=getattr(
            runtime, "daemon_engagements_view_cache", None
        ),
    )
    return projection


def current_engagement_report(
    engagement_id: str,
    *,
    response_language: ResponseLanguage = "en-US",
    report_kind: Literal["results", "audit"] = "results", runtime
) -> EngagementReportResponse:
    engagement = runtime.active_store.get_engagement(engagement_id)
    assets = runtime.active_store.list_assets(engagement_id)
    assessment = runtime.active_store.get_web_assessment(engagement_id)
    host_runs = runtime.active_store.list_host_runs(engagement_id)
    cache_key = f"report:{engagement_id}:::{response_language}:{report_kind}"
    ledger_signature_reader = getattr(
        runtime.active_store,
        "event_ledger_signature",
        None,
    )
    if callable(ledger_signature_reader):
        event_count, latest_sequence = ledger_signature_reader(engagement_id)
        event_signature = f"{int(event_count)}:{int(latest_sequence)}"
    else:
        event_signature = _stateful_event_signature(
            runtime.active_store.list_recent_events(engagement_id, limit=600)
        )
    signature = (
        f"{event_signature}|{_host_runs_signature(host_runs)}|{len(assets)}|"
        f"{len(assessment.candidate_findings) if assessment else 0}"
    )

    def _build() -> EngagementReportResponse:
        events = runtime.active_store.list_events(engagement_id)
        try:
            model_provider = runtime.active_model_config_store.get_role_status("host_pentest")
        except ValueError:
            model_provider = None
        flow_state = _build_flow_state(
            engagement_id,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            model_provider=model_provider,
            events=events,
        )
        aggregates_from = tuple(
            dict.fromkeys(
                (
                    stage1_mission_id(engagement.engagement_id),
                    *(run.mission_id or host_mission_id(engagement.engagement_id, run.run_id) for run in host_runs),
                )
            )
        )
        child_mission_reports: list[dict[str, Any]] = []
        try:
            projection = current_mission_projection(engagement_id, runtime=runtime)
            for mission in projection.missions:
                child_mission_reports.append(
                    {
                        "mission_id": mission.mission_id,
                        "mission_type": str(getattr(mission, "mission_type", "") or ""),
                        "title": str(getattr(mission, "title", "") or ""),
                        "report_status": str(getattr(mission, "report_status", "") or "none"),
                        "report_id": str(getattr(mission, "report_id", "") or ""),
                        "report_revision": int(getattr(mission, "report_revision", 0) or 0),
                    }
                )
        except Exception:  # noqa: BLE001 - roll-up is best-effort
            child_mission_reports = []
        return build_engagement_report(
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=events,
            flow_state=flow_state,
            readiness=None,
            conformance=None,
            response_language=response_language,
            report_level="project",
            report_kind=report_kind,
            aggregates_from=aggregates_from,
            child_mission_reports=tuple(child_mission_reports),
            # The console hides worker-report cards whose source task is gone or
            # already requeued; the report must count the same set, so the
            # runtime projection is injected here instead of guessed.
            agent_action_filter=partial(
    _actionable_agent_action_candidates,
                engagement_id,
                host_runs=host_runs,
                runtime_snapshot_builder=partial(
                    current_engagement_agent_runtime,
                    active_model_config_store=runtime.active_model_config_store,
                    active_store=runtime.active_store,
                ),
            ),
        )

    return _live_report_cached(cache_key, signature, _build)


def locate_mission(mission_id: str, *, runtime):
    # Mission ids are globally unique and the creation record already carries
    # their Engagement. Resolve that one fact from the type index before
    # building projections; walking every historical Engagement made an
    # unscoped 282-byte report-version response take about 20 seconds.
    try:
        creation_events = runtime.active_store.list_events_by_types_globally(
            ("mission.created",)
        )
    except Exception:  # noqa: BLE001 - fall back to the exact projection scan.
        creation_events = ()
    for event in reversed(creation_events):
        if str(event.mission_id or "") != mission_id:
            continue
        projection = current_mission_projection(
            event.engagement_id,
            runtime=runtime,
        )
        mission = next(
            (
                item
                for item in projection.missions
                if item.mission_id == mission_id
            ),
            None,
        )
        if mission is not None:
            return event.engagement_id, mission, projection
    for engagement in runtime.active_store.list_engagements():
        projection = current_mission_projection(engagement.engagement_id, runtime=runtime)
        mission = next((item for item in projection.missions if item.mission_id == mission_id), None)
        if mission is not None:
            return engagement.engagement_id, mission, projection
    raise ValueError(f"unknown mission {mission_id}")


def current_mission_report(
    mission_id: str,
    *,
    engagement_id: str = "",
    conversation_id: str = "",
    response_language: ResponseLanguage = "en-US",
    report_kind: Literal["results", "audit"] = "results", runtime
) -> EngagementReportResponse:
    if engagement_id:
        runtime.active_store.get_engagement(engagement_id)
        projection = current_mission_projection(engagement_id, runtime=runtime)
        mission = next(
            (item for item in projection.missions if item.mission_id == mission_id),
            None,
        )
        if mission is None:
            raise ValueError(f"unknown mission {mission_id} in engagement {engagement_id}")
    else:
        engagement_id, mission, projection = locate_mission(mission_id, runtime=runtime)
    selected_conversation_id = _mission_conversation_id(
        mission=mission,
        projection=projection,
        requested_conversation_id=conversation_id,
    )
    selected_graph_run_id = _mission_conversation_graph_run_id(
        mission=mission,
        projection=projection,
        conversation_id=selected_conversation_id,
    )
    engagement = runtime.active_store.get_engagement(engagement_id)
    all_assets = runtime.active_store.list_assets(engagement_id)
    all_host_runs = runtime.active_store.list_host_runs(engagement_id)
    assessment = runtime.active_store.get_web_assessment(engagement_id)
    if mission.mission_type is MissionType.HOST_PENTEST:
        host_run_ids = set(mission.host_run_ids)
        host_runs = tuple(run for run in all_host_runs if run.run_id in host_run_ids)
        target_asset_ids = {run.handoff.target.asset_id for run in host_runs}
        assets = tuple(asset for asset in all_assets if asset.asset_id in target_asset_ids)
    else:
        host_runs = ()
        assets = all_assets
    host_run_ids = set(mission.host_run_ids)
    cache_key = f"report:{engagement_id}:{mission_id}:{selected_conversation_id}:{response_language}:{report_kind}"
    ledger_signature_reader = getattr(
        runtime.active_store,
        "event_ledger_signature",
        None,
    )
    if callable(ledger_signature_reader):
        event_count, latest_sequence = ledger_signature_reader(engagement_id)
        event_signature = f"{int(event_count)}:{int(latest_sequence)}"
    else:
        event_signature = _stateful_event_signature(
            runtime.active_store.list_recent_events(engagement_id, limit=600)
        )
    signature = (
        f"{event_signature}|{_host_runs_signature(host_runs)}|{len(assets)}|"
        f"{len(assessment.candidate_findings) if assessment else 0}"
    )

    def _build() -> EngagementReportResponse:
        engagement_events = runtime.active_store.list_events(engagement_id)
        events = tuple(
            event
            for event in engagement_events
            if event.conversation_id == selected_conversation_id
            or event.graph_run_id == selected_graph_run_id
            or (
                event.mission_id == mission_id
                and event.conversation_id in {None, selected_conversation_id}
                and event.graph_run_id in {None, selected_graph_run_id}
            )
            or (
                event.run_id in host_run_ids
                and event.conversation_id is None
                and event.graph_run_id is None
            )
        )
        try:
            model_provider = runtime.active_model_config_store.get_role_status("host_pentest")
        except ValueError:
            model_provider = None
        flow_state = _build_flow_state(
            engagement_id,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            model_provider=model_provider,
            events=events,
        )
        return build_engagement_report(
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=events,
            coverage_events=engagement_events,
            flow_state=flow_state,
            readiness=None,
            conformance=None,
            response_language=response_language,
            report_level="mission_host" if mission.mission_type is MissionType.HOST_PENTEST else "mission_asm",
            report_kind=report_kind,
            mission_id=mission_id,
            conversation_id=selected_conversation_id,
            mission_title=str(getattr(mission, "title", "") or ""),
            # Engagement-wide, like the evidence browser: this mission's own events are a
            # subset, and a number that resolves in the browser is the only one a reader can
            # check.  See ``evidence_number_map_for``.
            evidence_number_map=evidence_number_map_for(
                assessment_refs=assessment.evidence_refs if assessment else (),
                host_events=engagement_events,
            ),
        )

    return _live_report_cached(cache_key, signature, _build)


def _report_writer_dossier(
    engagement_id: str,
    response_language: ResponseLanguage,
    mission_id: str = "", *, runtime
) -> dict[str, Any]:
    mission_type = ""
    if mission_id:
        _mission_engagement_id, _mission_obj, _mission_projection = locate_mission(mission_id, runtime=runtime)
        mission_type = str(getattr(_mission_obj, "mission_type", "") or "")
        results = current_mission_report(
            mission_id,
            response_language=response_language,
            report_kind="results", runtime=runtime
        )
        audit = current_mission_report(
            mission_id,
            response_language=response_language,
            report_kind="audit", runtime=runtime
        )
        engagement_id = results.engagement_id
    else:
        results = current_engagement_report(
            engagement_id,
            response_language=response_language,
            report_kind="results", runtime=runtime
        )
        audit = current_engagement_report(
            engagement_id,
            response_language=response_language,
            report_kind="audit", runtime=runtime
        )
    findings: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    execution_integrity_rows: list[dict[str, Any]] = []
    evidence_ids: list[str] = []
    for section in results.sections:
        if section.section_id == "vulnerability_findings":
            for item in section.items:
                # The writer is given the row's own rating.  It used to be handed a
                # class -> CVSS baseline and a risk band recomputed from it, which
                # is how a table's number ended up published as this finding's
                # rating; an unstated row now reaches the writer as unstated
                # (I6.1).
                findings.append(
                    {
                        "finding_id": str(item.get("finding_id") or ""),
                        "title": str(item.get("title") or ""),
                        "category": str(item.get("category") or ""),
                        "category_label": str(item.get("category_label") or ""),
                        "cwe": str(item.get("cwe") or ""),
                        "risk_level": str(item.get("risk_level") or ""),
                        "cvss_score": item.get("cvss_score"),
                        "cvss_vector": str(item.get("cvss_vector") or ""),
                        "target": str(item.get("target") or ""),
                        "param": str(item.get("param") or ""),
                        "method": str(item.get("method") or ""),
                        "evidence_ids": list(item.get("evidence_ids") or []),
                        "poc": str(item.get("poc") or ""),
                        "repro": str(item.get("repro") or ""),
                        "description": str(item.get("description") or "")[:500],
                        "impact": str(item.get("impact") or "")[:400],
                        "remediation": str(item.get("remediation") or "")[:500],
                        "test_tool": str(item.get("test_tool") or ""),
                        "test_command": str(item.get("test_command") or "")[:400],
                        "host_proof_refs": list(item.get("host_proof_refs") or []),
                        "evidence_notes": list(item.get("evidence_notes") or []),
                        "evidence_targets": list(item.get("evidence_targets") or []),
                        "evidence_methods": list(item.get("evidence_methods") or []),
                        "artifact_uris": list(item.get("artifact_uris") or []),
                        "verified": bool(item.get("verified")),
                    }
                )
                evidence_ids.extend(item.get("evidence_ids") or [])
        elif section.section_id == "attack_surface_observations":
            # The observations are a separate module of the report.  They must
            # still reach the writer (the operator wants them documented), just
            # not mixed into the findings list.
            for item in section.items:
                observations.append(
                    {
                        "observation": str(item.get("observation") or ""),
                        "category": str(item.get("category") or ""),
                        "target": str(item.get("target") or ""),
                        "parameter": str(item.get("parameter") or ""),
                        "evidence_count": int(item.get("evidence_count") or 0),
                        "evidence_refs": str(item.get("evidence_refs") or ""),
                        "verdict": str(item.get("verdict") or ""),
                        "next_step": str(item.get("next_step") or ""),
                    }
                )
        elif section.section_id == "execution_integrity":
            execution_integrity_rows.extend(dict(item) for item in section.items)
    # Mission reports must stay focused on their own stage: a Host mission
    # report shows verified host findings, an ASM mission report shows the
    # web candidates; the project report aggregates everything.
    if mission_type == "host_pentest":
        findings = [item for item in findings if item.get("verified")]
    elif mission_type == "web_asset":
        findings = [item for item in findings if not item.get("verified")]
    evidence_ids = [ref for item in findings for ref in (item.get("evidence_ids") or [])]
    judgement_rows: list[dict[str, Any]] = []
    proof_channels: list[str] = []
    submission_rows: list[dict[str, Any]] = []
    for section in results.sections:
        if section.section_id != "judgement":
            continue
        for item in section.items:
            judgement_rows.extend(item.get("judgements") or [])
            if item.get("proof_channels"):
                proof_channels = list(item.get("proof_channels") or [])
            if item.get("submissions"):
                submission_rows = list(item.get("submissions") or [])
    scope_section = next(
        (section for section in results.sections if section.section_id == "scope"),
        None,
    )
    scope_item = scope_section.items[0] if scope_section and scope_section.items else {}
    process_stats: list[dict[str, Any]] = []
    for section in audit.sections:
        if section.section_id == "process_stats":
            process_stats = [dict(item) for item in section.items]
    aggregated_stats: dict[str, Any] = {}
    for bucket in process_stats:
        for key in (
            "model_call_count",
            "completed_calls",
            "failed_calls",
            "tool_call_count",
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "cached_prompt_tokens",
            "uncached_prompt_tokens",
            "duration_ms",
        ):
            aggregated_stats[key] = int(aggregated_stats.get(key) or 0) + int(bucket.get(key) or 0)
        aggregated_stats["estimated_cost_usd"] = round(
            float(aggregated_stats.get("estimated_cost_usd") or 0.0)
            + float(bucket.get("estimated_cost_usd") or 0.0),
            6,
        )
    cached = int(aggregated_stats.get("cached_prompt_tokens") or 0)
    uncached = int(aggregated_stats.get("uncached_prompt_tokens") or 0)
    aggregated_stats["cache_hit_rate"] = round(cached / (cached + uncached), 4) if cached + uncached > 0 else 0.0
    for item in findings:
        evidence_count = len(item.get("evidence_ids") or [])
        item["evidence_note"] = (
            f"{evidence_count} 条目标绑定证据（详见审计报告）"
            if evidence_count
            else "暂无已绑定证据（保持候选）"
        )
        if item.get("verified"):
            item["verification_summary"] = str(item.get("description") or item.get("repro") or "")[:600]
    timeline_rows: list[dict[str, Any]] = []
    for section in audit.sections:
        if section.section_id != "process_timeline":
            continue
        for item in section.items:
            stage = str(
                item.get("阶段")
                or item.get("stage")
                or item.get("node")
                or ""
            ).strip()
            if not stage:
                continue
            timeline_rows.append(
                {
                    "阶段": _zh_report_stage_label(stage),
                    "推进次数": str(item.get("推进次数") or item.get("count") or ""),
                    "状态分布": str(item.get("状态分布") or item.get("statuses") or ""),
                    "起止": str(
                        item.get("起止")
                        or item.get("window")
                        or ""
                    ),
                    "耗时": str(item.get("耗时") or item.get("duration") or ""),
                }
            )
            if len(timeline_rows) >= 30:
                break
    evidence_material_index = _build_evidence_material_index(engagement_id, active_store=runtime.active_store)
    for item in findings:
        material = [
            evidence_material_index.get(eid, {})
            for eid in (item.get("evidence_ids") or ())
        ]
        material = [dict(m) for m in dict.fromkeys(tuple(sorted(m.items())) for m in material) if m][:6]
        item["evidence_material"] = material
    # Global evidence numbering shared with the evidence browser
    # (/engagements/{id}/evidence). The report references "Evidence 1..N"
    # by these numbers so every cited entry is directly indexable in the
    # web evidence explorer.
    #
    # The report already computes it (``build_engagement_report``), and the document is
    # rendered from that same map.  Recomputing it here made a second copy that could drift
    # from the rendered one; the writer and the document now share one number space.
    evidence_number_map = dict(results.evidence_number_map)
    tool_activity: dict[tuple[str, str], dict[str, Any]] = {}
    seen_tool_calls: set[str] = set()
    for event in runtime.active_store.list_events(engagement_id):
        event_type = str(getattr(event, "event_type", "") or "")
        payload = event.payload if isinstance(getattr(event, "payload", None), dict) else {}
        if event_type == "agent_runtime.tool_call_completed":
            tool_id = str(payload.get("tool_id") or "")
            call_id = str(payload.get("tool_call_id") or "")
            status = str(payload.get("status") or "completed")
            evidence_count = len(tuple(getattr(event, "evidence_refs", ()) or ()))
            if tool_id and (not call_id or call_id not in seen_tool_calls):
                if call_id:
                    seen_tool_calls.add(call_id)
                row = tool_activity.setdefault(
                    (tool_id, status),
                    {
                        "tool": tool_id,
                        "status": status,
                        "calls": 0,
                        "evidence_refs": 0,
                    },
                )
                row["calls"] += 1
                row["evidence_refs"] += evidence_count
        elif event_type == "host.tool_batch.completed":
            for result in payload.get("recent_results") or ():
                if not isinstance(result, dict):
                    continue
                tool_id = str(result.get("tool_id") or "")
                call_id = str(result.get("call_id") or result.get("envelope_id") or "")
                status = str(result.get("status") or "")
                if not tool_id or (call_id and call_id in seen_tool_calls):
                    continue
                if call_id:
                    seen_tool_calls.add(call_id)
                row = tool_activity.setdefault(
                    (tool_id, status),
                    {
                        "tool": tool_id,
                        "status": status,
                        "calls": 0,
                        "evidence_refs": 0,
                    },
                )
                row["calls"] += 1
                row["evidence_refs"] += len(result.get("evidence_refs") or ())
    tool_activity_rows = sorted(
        tool_activity.values(),
        key=lambda item: (-int(item["calls"]), str(item["tool"]), str(item["status"])),
    )

    def _audit_items(section_id: str) -> list[dict[str, Any]]:
        section = next((s for s in audit.sections if s.section_id == section_id), None)
        if section is None:
            return []
        return [dict(item) for item in section.items]

    audit_section_meta = [
        {"section_id": section.section_id, "title": section.title, "item_count": len(section.items)}
        for section in audit.sections
    ]
    operator_objective = ""
    scope_roots: list[str] = []
    try:
        engagement_record = runtime.active_store.get_engagement(engagement_id)
        scope_snapshot = engagement_record.scope_snapshot
        live_title = str(scope_snapshot.title or "").strip()
        operator_objective = str(scope_snapshot.objectives or "").strip()
        scope_roots = [str(item) for item in (scope_snapshot.allowed_roots or ()) if str(item)]
    except Exception:  # noqa: BLE001 - title fallback is best-effort
        live_title = ""
    project_name = live_title or (results.title or "").replace(" 测试报告", "").replace(" Test Report", "")
    verified_finding_rows = [item for item in findings if item.get("verified")]
    candidate_finding_rows = [item for item in findings if not item.get("verified")]
    return {
        "project_name": project_name,
        "executive_summary_draft": results.executive_summary,
        "confirmed_count": len([item for item in findings if item.get("verified")]),
        "candidate_count": len([item for item in findings if not item.get("verified")]),
        "highest_risk": str(
            next(
                (item.get("highest_risk_level") for section in results.sections if section.section_id == "summary" for item in section.items),
                "none",
            )
        ),
        "targets": list(dict.fromkeys(str(item.get("target") or "") for item in findings)),
        "scope": {
            **scope_item,
            "report_scope": "project",
            "operator_objective": operator_objective,
            "authorized_roots": scope_roots,
            "confirmed_finding_count": len(verified_finding_rows),
            "candidate_finding_count": len(candidate_finding_rows),
        },
        "operator_objective": operator_objective,
        "confirmed_finding_count": len(verified_finding_rows),
        "candidate_finding_count": len(candidate_finding_rows),
        "poc_available": any(
            str(item.get("poc") or "").strip()
            for item in verified_finding_rows
        ),
        "timeline_available": bool(timeline_rows),
        "findings": findings,
        "verified_findings": verified_finding_rows,
        "candidate_findings": candidate_finding_rows,
        "observations": observations,
        "observation_count": len(observations),
        "execution_integrity_rows": execution_integrity_rows,
        "judgement_rows": judgement_rows,
        "proof_channels": proof_channels,
        "submission_rows": submission_rows,
        "evidence_ids": list(dict.fromkeys(evidence_ids)),
        "evidence_number_map": evidence_number_map,
        "aggregated_stats": aggregated_stats,
        "audit_metrics": dict(audit.metrics),
        "audit_sections": audit_section_meta,
        "timeline_rows": timeline_rows,
        "stage_stats": _audit_items("process_stats"),
        "host_run_rows": _audit_items("host_runs"),
        "tool_activity_rows": tool_activity_rows,
        "tool_runtime_rows": _audit_items("host_tool_runtime"),
        "evidence_rows": _audit_items("host_evidence"),
        "agent_action_rows": _audit_items("agent_actions"),
        "audit_event_rows": _audit_items("audit"),
        "report_context": build_report_writer_context(
            engagement_id,
            runtime.active_store.list_events(engagement_id),
        ),
    }


__all__ = [
    "_build_evidence_material_index",
    "_current_mission_projection",
    "_live_report_cache",
    "_live_report_cached",
    "_live_report_cache_flights",
    "_live_report_cache_lock",
    "_mission_projection_cache",
    "_report_writer_dossier",
    "_zh_report_stage_label",
    "build_current_engagement_agent_runtime",
    "build_mission_control_projection",
    "current_engagement_agent_runtime",
    "current_engagement_report",
    "current_mission_projection",
    "current_mission_report",
    "locate_mission",
]
