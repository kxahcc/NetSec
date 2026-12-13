from __future__ import annotations
# ruff: noqa: E402

import json
import sys
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit
from netsec_agent_framework import (
    AgentGraphServiceResult,
    NetSecAgentGlobalState,
    canonical_graph_spec,
)
from netsec_v2_contracts import (
    AgentEvent,
    AssetType,
    AssetStatus,
)
from .event_emitter import emit_control_plane_event
from .agent_framework_asset_resolution import (
    _asset_host as _asset_host,
    _auto_resolve_candidate_assets as _auto_resolve_candidate_assets,
    _host_in_scope as _host_in_scope,
    _host_of as _host_of,
    _obligation_hosts as _obligation_hosts,
    _relation_rows_from_store_events as _relation_rows_from_store_events,
    _scope_domain_roots as _scope_domain_roots,
    _service_host as _service_host,
    _stage2_batch_selection as _stage2_batch_selection,
)
from .agent_framework_read_model import (
    EngagementAgentGraphRunHistoryRecord as EngagementAgentGraphRunHistoryRecord,
    EngagementAgentGraphRunHistoryResponse as EngagementAgentGraphRunHistoryResponse,
    _all_evidence_refs as _all_evidence_refs,
    _autonomy_mode_for_risk as _autonomy_mode_for_risk,
    _dedupe_tuple as _dedupe_tuple,
    _derive_blockers as _derive_blockers,
    _derive_current_node_and_phase as _derive_current_node_and_phase,
    _derive_current_node_and_phase_raw as _derive_current_node_and_phase_raw,
    _dict as _dict,
    _dicts as _dicts,
    _durable_selected_target_ids as _durable_selected_target_ids,
    _event_digest as _event_digest,
    _extract_knowledge_refs as _extract_knowledge_refs,
    _extract_skill_refs as _extract_skill_refs,
    _freeze_mission_coverage_once as _freeze_mission_coverage_once,
    _history_record_from_event as _history_record_from_event,
    _intake_start_phase as _intake_start_phase,
    _latest_operator_intake_plan_payload as _latest_operator_intake_plan_payload,
    _latest_selected_target_ids as _latest_selected_target_ids,
    _metrics as _metrics,
    _model_dump as _model_dump,
    _next_action_code as _next_action_code,
    _operator_intake_route_payload as _operator_intake_route_payload,
    _operator_intent as _operator_intent,
    _sha256 as _sha256,
    _skill_name_from_ref as _skill_name_from_ref,
    _source_hash as _source_hash,
    _source_ids_from_knowledge_hits as _source_ids_from_knowledge_hits,
    _stage1_discovery_attempted as _stage1_discovery_attempted,
    _stage1_discovery_generation_status as _stage1_discovery_generation_status,
    _strings as _strings,
    _tool_manifest_hashes as _tool_manifest_hashes,
    _warnings as _warnings,
    _web_surface_summary as _web_surface_summary,
    build_engagement_agent_graph_run_history as build_engagement_agent_graph_run_history,
    build_engagement_agent_graph_run_history_from_store as build_engagement_agent_graph_run_history_from_store,
    graph_worker_generation_status as graph_worker_generation_status,
    web_assessment_id as web_assessment_id,
)
from .agent_framework_task_projection import (
    _EVAL_MAX_ROUNDS as _EVAL_MAX_ROUNDS,
    _EVAL_ROUTING_NODES as _EVAL_ROUTING_NODES,
    _NODE_MODEL_HINTS as _NODE_MODEL_HINTS,
    _STAGE1_TARGET_NOTE_IDS as _STAGE1_TARGET_NOTE_IDS,
    _RuntimeTaskSpec as _RuntimeTaskSpec,
    _eval_retry_spec_for_node as _eval_retry_spec_for_node,
    _evidence_judge_input_refs as _evidence_judge_input_refs,
    _host_run_evidence_lifecycle as _host_run_evidence_lifecycle,
    _host_run_requires_explicit_runtime_start as _host_run_requires_explicit_runtime_start,
    _latest_eval_report as _latest_eval_report,
    _single_host_run_id as _single_host_run_id,
    _skill_distillation_input_refs as _skill_distillation_input_refs,
    _stage1_target_batch_note as _stage1_target_batch_note,
    _task_specs_for_graph_node as _task_specs_for_graph_node,
    _web_surface_target_asset_ids as _web_surface_target_asset_ids,
    _web_target_batch as _web_target_batch,
)
from .store import ControlPlaneStore


# Obligation experiment/verdict lifecycle moved from the graph bridge.

_COMPAT_DEFAULTS = {}


def _bridge_hook(name: str, default):
    original = _COMPAT_DEFAULTS.setdefault(name, default)
    current = globals().get(name, default)
    if current is not original and callable(current):
        return current
    bridge = sys.modules.get("netsec_control_plane.agent_framework_bridge")
    candidate = getattr(bridge, name, None) if bridge is not None else None
    if candidate is not None and candidate is not original and callable(candidate):
        return candidate
    return default


def _record_host_lane_gap(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    actor: str,
    token: str,
    selected: tuple[str, ...] = (),
    existing: tuple[str, ...] = (),
    reason: str = "",
) -> None:
    """Write one durable "the disposal lane could not start, and why" record.

    One place, because the token is produced by more than one path: the lane entry's own
    failing returns, and the open-mode auto-approval when it declines to approve a gate it
    cannot fill.  A returned token reaches a caller that may drop it; a recorded one
    survives the caller and is what a reader finds afterwards.
    """

    try:
        emit_control_plane_event(
            store,
            engagement_id,
            event_type=HOST_LANE_ENTRY_GAP_EVENT,
            actor=actor,
            payload={
                "schema_version": "netsec.host_lane_entry_gap/1",
                "token": token,
                "selected_asset_ids": list(selected),
                "existing_host_run_ids": list(existing),
                "reason": reason,
            },
        )
    except Exception:  # noqa: BLE001 - the gap must not mask the failure it names
        pass


def _within_deep_test_quota(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    selected: Sequence[str],
) -> tuple[tuple[str, ...], tuple[str, ...], int]:
    """The targets a platform-chosen batch may dispatch, and the ones the cap defers.

    ``deep_test_targets`` is the operator's capacity for deep testing, not a conclusion
    about a target, so a batch the *platform* chose takes what fits and names the rest --
    one selection over the cap used to be refused outright, which failed the whole lane
    entry and left a run with eligible targets and no Host run.  An operator's own
    selection never passes through here: a request over the cap is refused where the
    operator made it, with a number they can act on.

    The third value is the cap that was read, or ``-1`` when it could not be read at all;
    an unreadable cap must not invent one.
    """

    wanted = tuple(str(item) for item in selected if str(item).strip())
    if not wanted:
        return (), (), 0
    # Resolved outside the try: a missing reader is a programming error, and the fallback
    # below exists for "this engagement's cap could not be read", not for swallowing a
    # NameError and trimming nothing (which is how the first version of this rule silently
    # did nothing at all).
    from .app_helpers import _active_quotas_for_engagement  # noqa: PLC0415

    try:
        quotas = _active_quotas_for_engagement(store, engagement_id)
        cap = int(getattr(quotas, "deep_test_targets", -1))
    except Exception:  # noqa: BLE001 - a cap nobody can read is not a cap of zero
        return wanted, (), -1
    if cap < 0:
        return wanted, (), -1
    return wanted[:cap], wanted[cap:], cap


def _ensure_host_lane_run(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    state: NetSecAgentGlobalState,
    actor: str,
    reason: str,
    handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]] | None,
) -> tuple[tuple[str, ...], str]:
    """Make sure the lane that proves web/host obligations is running, once.

    Both lanes prove through the same machinery today (the Host run's channel
    validation), so "enter the lane" means "the run for this target exists".  It is
    created at most once per engagement: a second tick must reuse it, otherwise every
    pass would hand off another run for the same targets -- two decisions for one fact.

    Returns ``(host_run_ids, failure)``; the failure is a token a caller can put in a
    blocker, never a silent empty tuple.
    """

    # The durable selection is resolved before the "a run already exists" branch,
    # because the handoff is a fact about the *targets*, not about who created the
    # run.  Measured on eng_accept_20260917_dvwa_full_r22 and
    # eng_probe_20260918_s18: both have host runs and **zero**
    # ``mission.handoff_recorded`` events, because a run that already existed
    # returned here before the handoff was written -- and the mapping ledger reads
    # that event to close the units it enumerated but never fetched.
    selected = _durable_selected_target_ids(state, store)
    deferred_targets: tuple[str, ...] = ()
    existing = tuple(run.run_id for run in store.list_host_runs(engagement_id))
    if existing:
        if selected:
            _close_handed_off_obligations(
                store=store,
                engagement_id=engagement_id,
                mission_id=_state_mission_id(state),
                selected_asset_ids=selected,
                host_run_ids=existing,
                actor=actor,
            )
        return existing, ""

    def _gap(token: str) -> tuple[tuple[str, ...], str]:
        """Report a lane entry that could not start, durably, once.

        The token used to be returned to a caller that could drop it: the legacy
        ``target_selection`` branch is unreachable under the obligation graph, and a
        handler that returns early records no event either.  Measured on the fifth
        acceptance run: the gate selected its targets at 11:55:30, the first Host run
        appeared at 13:04:54, and nothing in between said why -- no failure event, no
        token, no gap.  One place records it now, for every failing path.
        """

        _record_host_lane_gap(
            store=store,
            engagement_id=engagement_id,
            actor=actor,
            token=token,
            selected=selected,
            existing=existing,
            reason=reason,
        )
        return (), token

    if handoff_fn is None:
        return _gap("host_lane_handoff_unavailable")
    if not selected:
        selected = _stage2_eligible_asset_ids(store, engagement_id, state)
        # The cap is the operator's capacity for deep testing, not a conclusion about a
        # target: the platform's own selection takes what fits and *names* the rest.  A
        # batch over the cap used to be refused outright, which failed the whole lane
        # entry -- a run could hold eligible targets and still never open a Host run.
        selected, deferred_targets, cap = _within_deep_test_quota(
            store=store, engagement_id=engagement_id, selected=selected
        )
        if deferred_targets:
            _record_host_lane_gap(
                store=store,
                engagement_id=engagement_id,
                actor=actor,
                token="stage2_target_quota_limited",
                selected=selected,
                existing=existing,
                reason=(
                    f"the deep-test target cap is {cap}; {len(deferred_targets)} eligible "
                    "target(s) were left for a later batch: "
                    + ", ".join(deferred_targets[:20])
                ),
            )
        if selected:
            try:
                store.select_targets(
                    engagement_id,
                    selected,
                    actor_id=actor,
                    reason=reason
                    or "obligation lane entry selected the eligible targets",
                )
            except Exception:  # noqa: BLE001 - reported through the caller's blocker
                return _gap("host_lane_target_selection_failed")
    if not selected:
        if deferred_targets:
            return _gap("host_lane_target_quota_exhausted")
        return _gap("host_lane_no_eligible_target")
    try:
        run_ids = tuple(handoff_fn(selected, actor, reason))
    except Exception as exc:  # noqa: BLE001 - the lane says why it could not start
        return _gap(f"host_lane_handoff_failed:{type(exc).__name__}")
    if not run_ids:
        return _gap("host_lane_handoff_returned_no_runs")
    _close_handed_off_obligations(
        store=store,
        engagement_id=engagement_id,
        mission_id=_state_mission_id(state),
        selected_asset_ids=selected,
        host_run_ids=run_ids,
        actor=actor,
    )
    return run_ids, ""


def _handed_off_hosts(
    store: ControlPlaneStore, engagement_id: str, selected_asset_ids: Sequence[str]
) -> tuple[str, ...]:
    """The host strings the handed-off assets stand for (url host, domain or ip)."""

    wanted = {str(item).strip() for item in selected_asset_ids if str(item).strip()}
    if not wanted:
        return ()
    hosts: list[str] = []
    try:
        assets = tuple(store.list_assets(engagement_id))
    except Exception:  # noqa: BLE001 - no asset list means no hosts, and nothing is closed
        return ()
    for asset in assets:
        if str(getattr(asset, "asset_id", "") or "") not in wanted:
            continue
        value = str(getattr(asset, "value", "") or "").strip()
        if not value:
            continue
        if "://" in value:
            value = urlsplit(value).hostname or value
        value = value.split("/")[0].strip().lower()
        if value:
            hosts.append(value)
    return tuple(dict.fromkeys(hosts))


def _close_handed_off_obligations(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    mission_id: str,
    selected_asset_ids: Sequence[str],
    host_run_ids: Sequence[str],
    actor: str,
) -> int:
    """Record that this mission handed its targets to phase 2.

    Phase 1 enumerates more than it can settle: a URL a page referenced but nothing fetched is
    an open obligation, and the lane that fetches it is phase 2.  Leaving it open costs three
    verdict attempts and then a platform-authored ``inconclusive`` -- a worse answer than what
    actually happened ("handed to the host lane, host run <id>").

    The handoff is recorded as one event, and the mapping ledger *reads* it: a unit whose
    target was handed off becomes terminal ``not_attempted`` with ``no_capability`` and the
    host run in its reason.  Recording it as a judgement would not work -- a coverage unit's
    identity belongs to the mapping domain, and a judgement row cannot carry it -- and
    inventing a second ledger to hold it is exactly the copying this platform removes.
    """

    hosts = _handed_off_hosts(store, engagement_id, selected_asset_ids)
    if not hosts:
        return 0
    events = tuple(store.list_events(engagement_id))
    reference = ", ".join(str(item) for item in host_run_ids if str(item))
    already = any(
        str(getattr(event, "event_type", "") or "") == MISSION_HANDOFF_EVENT
        and str(getattr(event, "mission_id", "") or "") == str(mission_id or "")
        and tuple((getattr(event, "payload", None) or {}).get("host_run_ids") or ())
        == tuple(host_run_ids)
        for event in events
    )
    if already:
        return 0
    emit_control_plane_event(
        store,
        engagement_id,
        event_type=MISSION_HANDOFF_EVENT,
        actor=actor,
        mission_id=mission_id or None,
        payload={
            "schema_version": "netsec.mission_handoff/1",
            "mission_id": mission_id,
            "selected_asset_ids": [str(item) for item in selected_asset_ids],
            "host_run_ids": [str(item) for item in host_run_ids],
            "hosts": list(hosts),
            "reason": (
                "this mission handed its targets to the host lane for phase-2 validation "
                f"(host run {reference or 'unnamed'})"
            ),
        },
    )
    return 1


def _stage2_eligible_asset_ids(
    store: ControlPlaneStore,
    engagement_id: str,
    state: NetSecAgentGlobalState,
) -> tuple[str, ...]:
    """Resolve the asset set an open_mode Stage 2 target-selection gate must
    select.

    One rule, one place -- see ``_stage2_eligible_selection``.  An empty tuple means no
    eligible target exists and the gate must stay parked instead of selecting nothing.
    """

    return _bridge_hook("_stage2_eligible_selection", _stage2_eligible_selection)(
        store, engagement_id, state
    )[0]


def _stage2_eligible_selection(
    store: ControlPlaneStore,
    engagement_id: str,
    state: NetSecAgentGlobalState,
) -> tuple[tuple[str, ...], str]:
    """The eligible ids *and* which reading produced them.

    One rule, three readings, in that order:

    1. **the run's recorded obligation batch** -- the order the model chose.  Its units name
       the targets the run is working on, so in open mode the *auto-approved* set is the
       targets that batch covers.  This is what makes "the platform auto-approved these
       targets" and "the model chose to work on them" the same statement.
    2. the exact ``eligible_asset_ids`` persisted with the gate's action request (the set
       the operator was shown), otherwise
    3. the run's own ``stage2_ready_asset_ids``.

    The reading travels with the ids and lands in ``targets.selected.routes`` as the reason
    each target is in the batch.  A recorded batch that names no eligible target falls
    through to the readiness reading rather than handing off nothing.

    There used to be a third source -- "otherwise every approved asset" -- and it was the
    one that let the platform hand the whole approved set to the disposal lanes with no
    reading saying those targets were ready.  It is not needed for the direct-entry case:
    ``stage2_ready_asset_ids`` comes from ``stage2_ready_assets(approved, assessment)``,
    which already includes an approved IP/service asset that may enter Host testing without
    Web coverage.  Dropping it is what makes both callers answer from one rule.
    """

    declared, declared_source = _stage2_declared_selection(store, engagement_id, state)
    prioritised, prioritisation_source = _stage1_prioritized_selection(
        store,
        engagement_id,
        declared,
    )
    if prioritised:
        return prioritised, prioritisation_source
    if prioritisation_source:
        # A model prioritisation is the model's target decision.  If every
        # prioritised unit is outside the Stage-2-ready set, that is a named
        # mismatch, not permission for the platform to choose every asset.
        return (), prioritisation_source
    from_batch, batch_source = _stage2_batch_selection(
        store, engagement_id, state, declared
    )
    if from_batch:
        return from_batch, batch_source
    if batch_source:
        # A recorded model batch is authoritative about what it chose. If it
        # names no eligible target, handing over every ready asset converts a
        # model gap into a platform decision and hides that failure on a
        # single-target lab.
        return (), batch_source
    return declared, declared_source


def _stage1_prioritized_selection(
    store: ControlPlaneStore,
    engagement_id: str,
    declared: tuple[str, ...],
) -> tuple[tuple[str, ...], str]:
    """Map the mapping agent's own priority decisions onto Stage-2 targets.

    Stage 1 does not exist to fill a vulnerability-obligation matrix.  It may
    finish with a complete asset surface and zero obligations while still having
    a model-authored priority over the assets it observed.  Reading only the
    obligation batch made that valid state look like "nobody chose a target", so
    open mode parked even though the mapping agent had made the decision.

    ``stage1_prioritisation`` accepts an asset id, finding id, finding URL, or
    unit URL as the model's unit.  A finding/URL is resolved to the eligible
    asset whose host it names.  Priority order is high, medium, low; matching
    identifiers within one priority keep the model's event order.
    """

    if not declared:
        return (), ""
    try:
        from .stage1_prioritisation import latest_prioritisation  # noqa: PLC0415

        decided = latest_prioritisation(store.list_events(engagement_id))
    except Exception:  # noqa: BLE001 - an unreadable decision is no decision
        return (), ""
    if not decided:
        return (), ""

    assets_by_id: dict[str, Any] = {}
    for asset_id in declared:
        try:
            assets_by_id[asset_id] = store.get_asset(engagement_id, asset_id)
        except Exception:  # noqa: BLE001 - an unreadable asset cannot be selected
            continue
    if not assets_by_id:
        return (), "model_prioritisation_no_eligible_target"

    finding_hosts: dict[str, str] = {}
    get_assessment = getattr(store, "get_web_assessment", None)
    if callable(get_assessment):
        try:
            assessment = get_assessment(engagement_id)
        except Exception:  # noqa: BLE001 - the asset rows still carry enough identity
            assessment = None
        for finding in getattr(assessment, "candidate_findings", ()) or ():
            finding_id = str(getattr(finding, "finding_id", "") or "").strip()
            finding_url = str(getattr(finding, "url", "") or "").strip()
            host = _host_of(finding_url)
            if finding_id and host:
                finding_hosts[finding_id] = host

    rank = {"high": 0, "medium": 1, "low": 2}
    ordered = sorted(
        decided.items(),
        key=lambda item: (rank.get(item[1].priority, 3), item[0]),
    )
    selected: list[str] = []
    for unit, decision in ordered:
        unit_text = str(unit or "").strip()
        if not unit_text:
            continue
        unit_host = _host_of(unit_text) or finding_hosts.get(unit_text, "")
        for asset_id, asset in assets_by_id.items():
            asset_value = str(getattr(asset, "value", "") or "").strip()
            asset_host = _host_of(asset_value)
            if (
                unit_text == asset_id
                or unit_text == asset_value
                or bool(unit_host and asset_host and unit_host == asset_host)
            ) and asset_id not in selected:
                selected.append(asset_id)
    if selected:
        return tuple(selected), "model_prioritisation"
    return (), "model_prioritisation_no_eligible_target"


def _stage2_declared_selection(
    store: ControlPlaneStore,
    engagement_id: str,
    state: NetSecAgentGlobalState,
) -> tuple[tuple[str, ...], str]:
    """The gate's persisted set, otherwise the run's own readiness reading."""

    for event in reversed(store.list_events(engagement_id)):
        if event.event_type != "action_request.created":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        action = payload.get("action_request")
        if not isinstance(action, dict):
            continue
        resume_payload = action.get("resume_payload")
        if not isinstance(resume_payload, dict):
            continue
        if resume_payload.get("interrupt_id") != "select_stage2_targets":
            continue
        ids = tuple(_strings(resume_payload.get("eligible_asset_ids")))
        if ids:
            return ids, "gate_eligible"
    metadata = state.metadata if isinstance(state.metadata, dict) else {}
    ids = tuple(_strings(metadata.get("stage2_ready_asset_ids")))
    if ids:
        return ids, "stage2_ready"
    return (), "no_ready_target"


def _obligation_progress_refresher(
    *, store: ControlPlaneStore, engagement_id: str
) -> Any:
    """Republish the run's obligation progress after every graph node.

    The obligation graph decides what to work on from this reading, so it has to be
    recomputed from what the run has recorded so far -- not carried forward from the
    state the run started with.  The derivation lives with the obligation ledger
    (one source); this only publishes its summary under the metadata key the graph
    reads.
    """

    def refresh(_state: Any) -> dict[str, Any]:
        from .obligation_runtime import obligation_summary_from_events

        events = store.list_events(engagement_id)
        summary = obligation_summary_from_events(events)
        return {
            "metadata": {
                "obligation_summary": summary,
                # Provenance: a reader has to be able to tell "nothing was enumerated"
                # from "this reading was derived from nothing".
                "obligation_summary_source": {
                    "publisher": "obligation_progress_refresher",
                    "events": len(events),
                },
            }
        }

    return refresh


def _state_mission_id(state: Any) -> str:
    """The mission a node handler is running for, from either state shape."""

    value = getattr(state, "mission_id", None)
    if value is None and isinstance(state, Mapping):
        value = state.get("mission_id")
    return str(value or "").strip()


def _obligation_close_gate(
    *, store: ControlPlaneStore, engagement_id: str, mission_id: str = ""
) -> dict[str, Any]:
    """Whether the run's obligation ledger lets the graph close, and what is missing.

    Read only, from the run's own events.  The obligation graph's terminal role is
    the report/recovery node, so under that graph this is the completion gate: a run
    may not report completion while an obligation is open, nor while nothing has
    been enumerated at all.

    **The ledger is read for the mission that is asking** (2026-09-18).  One engagement
    holds both lanes of the two-stage flow, so an engagement-wide ledger made one
    mission's completion depend on work another lane had not started yet -- and let a
    finished mission's reading move when its sibling recorded something new.  Events
    with no owner are the engagement's own facts and stay in the reading.
    """

    from .obligation_runtime import (
        close_state,
        events_of_mission,
        obligation_ledger_from_events,
    )
    from .objective_scope import ObjectiveScope, scope_obligation_ledger

    events = events_of_mission(store.list_events(engagement_id), mission_id)
    scope_objectives = ""
    try:
        engagement = store.get_engagement(engagement_id)
        scope_objectives = str(
            getattr(getattr(engagement, "scope_snapshot", None), "objectives", "") or ""
        )
    except Exception:  # noqa: BLE001 - old stores/tests without the reader stay general
        pass
    scope = ObjectiveScope.parse(scope_objectives)
    return close_state(
        scope_obligation_ledger(
            obligation_ledger_from_events(events),
            scope,
        )
    )


def _with_obligation_close_gate(
    caller: Callable[[Any, NetSecAgentGlobalState], Any],
    *,
    store: ControlPlaneStore,
    engagement_id: str,
) -> Callable[[Any, NetSecAgentGlobalState], Any]:
    """Refuse a completion that the obligation ledger does not support.

    Only the obligation graph is guarded: the methodology graph's completion is
    decided by its own gate, and changing that here would be a second rule for the
    same fact.
    """

    def guarded(call: Any, global_state: NetSecAgentGlobalState) -> Any:
        result = caller(call, global_state)
        # The closing role is the node that ends a run, so the close gate rides it.  It
        # used to be keyed on the legacy node name the role was dispatched under, which is
        # how the gate could be skipped -- and the run could report "completed" with the
        # ledger still open.
        if str(getattr(call, "node_id", "")) != "close":
            return result
        if canonical_graph_spec().graph_id != "netsec-v2-obligation-graph":
            return result
        mission_id = _state_mission_id(global_state)
        gate = _obligation_close_gate(
            store=store, engagement_id=engagement_id, mission_id=mission_id
        )
        if gate.get("ready"):
            return result
        # C65: an empty ledger *after* enumeration is a terminal fact with a name, not a
        # run that keeps looking until its node budget runs out.  The name says which of
        # the two empty-ledger cases this is, so the operator can act on it.
        marker = (getattr(global_state, "metadata", None) or {}).get(
            "obligation_enumeration"
        )
        empty_after_enumeration = bool(
            gate.get("obligations_empty")
            and isinstance(marker, Mapping)
            and marker.get("recorded")
        )
        state_patch = dict(getattr(result, "state_patch", None) or {})
        state_patch["metadata"] = {
            **(state_patch.get("metadata") or {}),
            "obligation_close_gate": {
                "mission_id": mission_id,
                "gap_count": gate.get("gap_count", 0),
                "gaps": list(gate.get("gaps") or ())[:20],
                "summary": gate.get("summary") or {},
                "obligations_empty": bool(gate.get("obligations_empty")),
                "empty_after_enumeration": empty_after_enumeration,
            },
        }
        if empty_after_enumeration:
            # The graph spec treats this as a terminal fact.  Keep the gap in
            # metadata, but do not turn a named empty result into a blocked run.
            return result.model_copy(
                update={
                    "status": "completed",
                    "blockers": (),
                    "state_patch": state_patch,
                }
            )
        blockers = tuple(result.blockers or ()) + ("obligation_ledger_not_closed",)
        return result.model_copy(
            update={
                "status": "deferred",
                "blockers": blockers,
                "state_patch": state_patch,
            }
        )

    return guarded


def _prove_obligation_by_experiment(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    obligation: Mapping[str, Any],
    model_hook: Callable[[Mapping[str, Any]], Any] | None,
    session_store: Any = None,
    skill_registry: Any = None,
    knowledge_registry: Any = None,
    actor: str,
) -> dict[str, Any]:
    """Work one obligation as a bounded loop of model-chosen actions.

    The reading always says what happened: which actions the model took, what came back,
    and the evidence reference the judge can cite.  A request that cannot run leaves its
    reason in the transcript and the model gets the next move; a request that runs is the
    evidence.  The login action goes through the platform's one bounded form-login
    capability, so a session it establishes is the *recorded* session the rest of the run
    reuses, and the attempt count has one answer.

    The request runs with the platform's recorded session for the unit's origin when
    there is one, and the reading says which session produced the answer either way.
    """

    from .obligation_consult import consult, consultation_reading
    from .obligation_prove import record_experiment, run_prove_loop
    from .web_login_service import run_form_login

    # What the judge said about the last evidence this obligation produced.  Without it the
    # proof loop was asked blind the second time: it saw its own transcript, but not the
    # verdict that came back, so nothing told it that repeating the same request would get
    # the same answer.  Measured on r25 (2026-09-20): one obligation collected 15
    # experiments and three identical verdicts, and 10 of the run's 13 graph advances ended
    # at ``decide`` with nothing decided.  The judge's own named gap is the most specific
    # instruction the model can be given, so it travels with the obligation.
    previous_verdict = _previous_verdict_for_obligation(
        tuple(store.list_events(engagement_id)),
        str(obligation.get("obligation_id") or ""),
    )
    if previous_verdict:
        obligation = {**dict(obligation), "judge_verdict": previous_verdict}

    session = _session_for_obligation_unit(
        store=store,
        engagement_id=engagement_id,
        obligation=obligation,
        session_store=session_store,
    )

    def _login_runner(action: Mapping[str, Any]) -> Mapping[str, Any]:
        """The model's credentials, spent against the platform's bounded capability."""

        return run_form_login(
            store=store,
            engagement_id=engagement_id,
            target=str(action.get("url") or ""),
            credentials=[
                {
                    "username": str(entry.get("username") or ""),
                    "password": str(entry.get("password") or ""),
                    "why": str(entry.get("why") or ""),
                }
                for entry in (action.get("credentials") or ())
                if isinstance(entry, Mapping)
            ],
            actor_id=actor,
            reason=str(action.get("rationale") or ""),
            session_store=session_store,
            username_field=str(action.get("username_field") or "username"),
            password_field=str(action.get("password_field") or "password"),
            extra_fields=action.get("extra_fields") or {},
        )

    def _session_refresh() -> Mapping[str, Any]:
        return _session_for_obligation_unit(
            store=store,
            engagement_id=engagement_id,
            obligation=obligation,
            session_store=session_store,
        )

    def _consult_runner(action: Mapping[str, Any]) -> Mapping[str, Any]:
        """Read the run's own corpora for this obligation, and record that it did.

        The reading is attributed to the obligation, so "what did this proof look up"
        is one fact in the run's history rather than a background read nobody can
        trace -- and a miss is recorded as loudly as a hit.
        """

        reading = consult(
            kind=str(action.get("kind") or ""),
            query=str(action.get("query") or ""),
            skill_registry=skill_registry,
            knowledge_registry=knowledge_registry,
        )
        emit_control_plane_event(
            store,
            engagement_id,
            event_type="agent_runtime.obligation_consultation",
            actor=actor,
            payload=consultation_reading(
                reading,
                obligation_id=str(
                    obligation.get("obligation_id") or obligation.get("id") or ""
                ),
            ),
        )
        return reading

    def _load_runner(action: Mapping[str, Any]) -> Mapping[str, Any]:
        """Hand the proof the body of a skill it found, and record that it read it.

        A search says a skill exists; the body is the method.  Measured on
        eng_8de26749375f4715b088: six skill searches and zero ``skill_load`` calls, so no
        methodology reached any proof -- the corpus was fine, the loop had no way to ask
        for the text.  The reading stays attributed to the obligation, and the event keeps
        the name, size and hash rather than a second copy of the corpus.
        """

        from .obligation_consult import load_body, loaded_reading

        reading = load_body(
            kind=str(action.get("kind") or "skill"),
            name=str(action.get("name") or ""),
            skill_registry=skill_registry,
        )
        emit_control_plane_event(
            store,
            engagement_id,
            event_type="agent_runtime.obligation_skill_loaded",
            actor=actor,
            payload=loaded_reading(
                reading,
                obligation_id=str(
                    obligation.get("obligation_id") or obligation.get("id") or ""
                ),
            ),
        )
        return reading

    def _login_recorder(
        action: Mapping[str, Any], sweep: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        """Record the login attempt as this obligation's own observation.

        The class standard for ``default_credentials`` and ``brute_force`` is
        ``credential_accepted``: the proof is that the target accepted the credential.  The
        platform's bounded form-login already produces exactly that reading (outcome,
        landing URL, session cookies, which usernames were tried and why) -- but it only
        reached the *transcript*, which the next proof turn reads and the judge does not.
        So the obligation's evidence said "a GET read back the login form" while the run had
        an accepted credential, and the verdict honestly answered "no credential pair was
        ever submitted" (r25, 2026-09-20).

        The password is never recorded: the reading names the credential by username and by
        the caller's own reason for believing in it, which is also what the standard
        requires.
        """

        attempted = [
            {
                "username": str(item.get("username") or ""),
                "why": str(item.get("why") or ""),
                "outcome": str(item.get("outcome") or ""),
                "reason": str(item.get("reason") or ""),
            }
            for item in (sweep.get("attempted") or ())
            if isinstance(item, Mapping)
        ]
        outcome = str(sweep.get("outcome") or "")
        established = outcome == "established"
        facts = {
            "outcome": outcome,
            "reason": str(sweep.get("reason") or ""),
            "attempts_used": sweep.get("attempts_used"),
            "attempts_allowed": sweep.get("attempts_allowed"),
            "attempted": attempted,
            "post_login_url": str(sweep.get("post_login_url") or ""),
            "cookie_names": [str(item) for item in (sweep.get("cookie_names") or ())],
        }
        recorded = record_experiment(
            store=store,
            engagement_id=engagement_id,
            obligation=obligation,
            plan={
                "method": "POST",
                "url": str(action.get("url") or ""),
                # The keys say a credential was submitted; the values are never kept.
                "data": {"username": "", "password": ""},
                "expectation": (
                    "the target accepts this credential and answers with its authenticated "
                    "view instead of the login form"
                ),
                "rationale": str(action.get("rationale") or ""),
                "evidence_shape": "credential_accepted",
                "planned_by": "model",
            },
            observation={
                "ok": established,
                "reason": "" if established else str(sweep.get("reason") or outcome),
                "status": None,
                "observation": json.dumps(facts, ensure_ascii=False, sort_keys=True)[
                    :1500
                ],
                "session_state": "session_present" if established else "no_session",
                "session_id": str(sweep.get("session_id") or ""),
                "login": facts,
            },
            actor=actor,
        )
        return recorded

    loop = run_prove_loop(
        model_hook=model_hook,
        obligation=obligation,
        session=session,
        session_refresh=_session_refresh,
        login_runner=_login_runner,
        consult_runner=_consult_runner,
        load_runner=_load_runner,
        login_recorder=_login_recorder,
    )
    plan = loop.get("plan") or {}
    observation = loop.get("observation") or {}
    reading: dict[str, Any] = {
        "obligation_id": str(obligation.get("obligation_id") or ""),
        "planned": bool(plan),
        "plan_reason": str(loop.get("reason") or ""),
        "method": str(plan.get("method") or ""),
        "url": str(plan.get("url") or ""),
        "rationale": str(plan.get("rationale") or ""),
        "expectation": str(plan.get("expectation") or ""),
        "turns": loop.get("turns"),
        "transcript": list(loop.get("transcript") or ()),
        "missing": list(loop.get("missing") or ()),
        "session_state": str(session.get("session_state") or ""),
        "session_reason": str(session.get("reason") or ""),
    }
    if not loop.get("ok"):
        return reading
    reading.update(
        {
            "executed": bool(observation.get("ok")),
            "status": observation.get("status"),
            "reason": str(observation.get("reason") or ""),
            "body_chars": observation.get("body_chars"),
            "session_state": str(observation.get("session_state") or ""),
            "session_reason": str(observation.get("session_reason") or ""),
        }
    )
    recorded = record_experiment(
        store=store,
        engagement_id=engagement_id,
        obligation=obligation,
        plan=plan,
        observation=observation,
        actor=actor,
    )
    reading["evidence_ref"] = recorded.get("evidence_ref", "")
    return reading


_VERDICT_STATUSES = ("accepted", "refuted", "inconclusive", "not_attempted")


MISSION_HANDOFF_EVENT = "mission.handoff_recorded"


HOST_LANE_ENTRY_GAP_EVENT = "agent_framework.host_lane_entry_gap"


def _session_for_obligation_unit(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    obligation: Mapping[str, Any],
    session_store: Any,
) -> dict[str, Any]:
    """The recorded session for the obligation's unit origin, or the reason there is none.

    Same resolver the deterministic Web probe uses, so the two cannot disagree about
    whether an origin is authenticated.  An experiment run without a session is not a
    failure: it is an unauthenticated observation, and the reading says so.
    """

    from netsec_v2_contracts.endpoints import endpoint_origin  # noqa: PLC0415

    from .obligation_prove import obligation_unit  # noqa: PLC0415

    unit = obligation_unit(obligation)
    origin = endpoint_origin(unit) if unit else ""
    if not origin:
        return {
            "cookies": (),
            "headers": (),
            "session_id": "",
            "origin": "",
            "reason": "the unit is not a URL, so no browser session applies",
            "session_state": "not_applicable",
        }
    from .app_helpers import session_binding_for_origin  # noqa: PLC0415

    binding = session_binding_for_origin(
        engagement_id, origin, browser_session_store=session_store
    )
    # ``authenticated`` used to be written here whenever a session id existed, which is a
    # conclusion the platform is not entitled to: a recorded cookie jar says the request
    # will carry a session, not that the origin accepted anyone.  Measured on r25
    # (2026-09-20): the experiment that read the target's own login form back reported
    # ``session_state: authenticated``, the verdict model repeated that as fact ("the page
    # is the target's answer and not a login page"), and the observations no longer showed
    # whether the unit had been reached at all.  The reading now states what the platform
    # holds -- a session for this origin, and how it came to exist -- and leaves "was this
    # the target answering" to the reader.
    binding["session_state"] = (
        "session_present" if binding.get("session_id") else "no_session"
    )
    return binding


_MAX_VERDICT_ATTEMPTS_PER_OBLIGATION = 3


OBLIGATION_VERDICT_REPEATED_EVENT = "agent_runtime.obligation_verdict_repeated"


def _obligation_event_type(event: Any) -> str:
    value = getattr(event, "event_type", None)
    if value is None and isinstance(event, Mapping):
        value = event.get("event_type")
    return str(value or "")


def _obligation_event_payload(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None)
    if payload is None and isinstance(event, Mapping):
        payload = event.get("payload")
    return payload if isinstance(payload, Mapping) else {}


def _obligation_event_created_at(event: Any) -> str:
    value = getattr(event, "created_at", None)
    if value is None and isinstance(event, Mapping):
        value = event.get("created_at")
    return str(value or "")


def _experiments_for_obligation(
    events: Sequence[Any], obligation_id: str
) -> list[dict[str, Any]]:
    """The observations already recorded for one obligation, oldest first.

    The judge decides from what the run actually saw, so the readings travel to the
    model the way they were recorded -- plan, answer, evidence reference -- instead of
    being summarised into a claim the model never made.
    """

    found: list[dict[str, Any]] = []
    if not obligation_id:
        return found
    for event in events:
        if _obligation_event_type(event) != "agent_runtime.obligation_experiment":
            continue
        payload = _obligation_event_payload(event)
        if str(payload.get("obligation_id") or "") != obligation_id:
            continue
        refs = [
            str(entry)
            for entry in (payload.get("evidence_refs") or ())
            if str(entry).strip()
        ]
        plan = payload.get("plan")
        observation = payload.get("observation")
        found.append(
            {
                "evidence_ref": refs[0] if refs else "",
                "recorded_at": _obligation_event_created_at(event),
                "plan": dict(plan) if isinstance(plan, Mapping) else {},
                "observation": dict(observation)
                if isinstance(observation, Mapping)
                else {},
            }
        )
    return found


def _obligation_id_from_claim_id(claim_id: str) -> str:
    """The obligation a verdict's claim id names, however many times it is prefixed.

    The claim id is the obligation id (already ``obligation:...``); an earlier version
    prefixed it again, and a counter that only stripped one prefix would stop matching
    the very obligations it is meant to bound -- the retry bound would silently become
    unbounded for every verdict written before the fix.
    """

    text = str(claim_id or "")
    while text.startswith("obligation:"):
        text = text[len("obligation:") :]
    return f"obligation:{text}" if text else ""


def _verdict_attempts_by_obligation(events: Sequence[Any]) -> dict[str, int]:
    """How many verdict attempts each obligation has spent, by obligation id.

    A pass that reached the answer the obligation already had counts.  It is the same
    question answered again, and *that* is what the attempt budget measures -- leaving it
    uncounted made the budget unreachable for an obligation whose observations stopped
    changing, so the graph cycled ``decide -> prove -> verify`` against the same answer
    until the node budget cut it off: measured on r25 (2026-09-20), 10 of the run's 13
    graph advances ended at ``decide`` with ``node_runs=8`` and nothing decided, seven of
    them re-running from a checkpoint an earlier advance had already reached.
    """

    counts: dict[str, int] = {}
    for event in events:
        event_type = _obligation_event_type(event)
        if event_type == OBLIGATION_VERDICT_REPEATED_EVENT:
            payload = _obligation_event_payload(event)
            obligation_id = _obligation_id_from_claim_id(
                str(payload.get("obligation_id") or payload.get("claim_id") or "")
            )
            if obligation_id:
                counts[obligation_id] = counts.get(obligation_id, 0) + 1
            continue
        if event_type != "agent_runtime.evidence_judgement_recorded":
            continue
        payload = _obligation_event_payload(event)
        rows = payload.get("evidence_judgements")
        if not isinstance(rows, (list, tuple)):
            continue
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            obligation_id = _obligation_id_from_claim_id(str(row.get("claim_id") or ""))
            if obligation_id:
                counts[obligation_id] = counts.get(obligation_id, 0) + 1
    return counts


def _verdict_answer(verdict: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    """What a verdict decided, for "did this pass decide anything new".

    Status plus the named gaps.  The references are deliberately *not* part of it: the
    platform fills one in from the obligation's latest experiment when the model cites
    none, so comparing them would make every pass look like a new answer.
    """

    return (
        str(verdict.get("status") or "").strip().lower(),
        tuple(
            sorted(
                str(item)
                for item in (verdict.get("missing") or ())
                if str(item).strip()
            )
        ),
    )


def _previous_verdict_for_obligation(
    events: Sequence[Any], obligation_id: str
) -> dict[str, Any]:
    """The last verdict this obligation already received ({} when there is none).

    A retry that asks the same question gets the same answer.  Measured on the s17
    controlled run: 20 of 51 verdicts were the platform closing an obligation that had
    spent all three attempts, because each attempt was asked blind -- the model was never
    shown its own previous verdict or why it had not settled anything.  This is what the
    next attempt is handed instead.
    """

    latest: dict[str, Any] = {}
    for event in events:
        if _obligation_event_type(event) != "agent_runtime.evidence_judgement_recorded":
            continue
        rows = _obligation_event_payload(event).get("evidence_judgements")
        if not isinstance(rows, (list, tuple)):
            continue
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            if (
                _obligation_id_from_claim_id(str(row.get("claim_id") or ""))
                != obligation_id
            ):
                continue
            latest = {
                "status": str(row.get("status") or ""),
                "reason": str(row.get("reason") or ""),
                "missing": _string_list(row.get("missing")),
                "evidence_refs": _string_list(row.get("evidence_refs")),
            }
    return latest


def _string_list(value: Any) -> list[str]:
    """A list of non-empty strings from a list/tuple, a single value, or nothing."""

    if isinstance(value, (list, tuple)):
        return [str(entry).strip() for entry in value if str(entry).strip()]
    if value is None:
        return []
    text = str(value).strip()
    return [text] if text else []


def _verdict_from_model(
    hook: Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Any] | None,
    record: Any,
    experiments: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """One model answer, normalised; an absent or unusable answer is a *named* gap.

    The platform never fills the status in for the model.  When the answer is missing
    or its status is not one of the four, the reading says so and the caller records
    the gap as the reason -- a run that could not decide is still a run that closes,
    with "nobody decided this" written down instead of silence.
    """

    if hook is None:
        return {
            "decided_by": "platform",
            "status": "",
            "reason": "no_verdict_model_configured",
        }
    # An obligation record or its payload -- the caller may have added the previous
    # verdict to the mapping, so both shapes are accepted rather than one being normalised
    # away at the call site.
    payload = record.to_payload() if hasattr(record, "to_payload") else dict(record)
    try:
        answer = hook(payload, experiments)
    except Exception as exc:  # noqa: BLE001 - a failed call is a named reason, not a verdict
        return {
            "decided_by": "platform",
            "status": "",
            "reason": f"verdict_call_failed:{type(exc).__name__}",
        }
    if not isinstance(answer, Mapping):
        return {
            "decided_by": "platform",
            "status": "",
            "reason": "verdict_answer_not_an_object",
        }
    status = str(answer.get("status") or "").strip().lower()
    if status not in _VERDICT_STATUSES:
        return {
            "decided_by": "platform",
            "status": "",
            "reason": f"verdict_status_unusable:{status or 'missing'}",
            "answer": dict(answer),
        }
    refs = _string_list(answer.get("evidence_refs"))
    for entry in _string_list(answer.get("evidence_ref")):
        refs.insert(0, entry)
    return {
        "decided_by": "model",
        "status": status,
        "reason": str(answer.get("reason") or "").strip(),
        "evidence_shape": str(answer.get("evidence_shape") or "").strip(),
        "missing": _string_list(answer.get("missing")),
        "evidence_refs": list(dict.fromkeys(refs)),
        "counterexample": answer.get("counterexample"),
        "answer": dict(answer),
    }


def _record_obligation_verdict(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    record: Any,
    experiments: Sequence[Mapping[str, Any]],
    verdict: Mapping[str, Any],
    actor: str,
) -> dict[str, Any]:
    """Write one obligation's verdict through the judgement ledger's own door.

    The obligation ledger *adopts* verdicts; it never keeps a second copy.  So the
    verdict is appended as the same ``evidence_judgement_recorded`` event the judge
    writes, keyed by the obligation's identity (unit + class), and it carries the
    reference the model cited.  An acceptance without a target-bound reference is
    downgraded by the ledger itself, not by this function.
    """

    from .obligation_prove import obligation_class, obligation_unit

    payload_of_record = record.to_payload()
    unit = obligation_unit(payload_of_record)
    claim_class = obligation_class(payload_of_record)
    obligation_id = str(getattr(record, "obligation_id", "") or "")
    status = str(verdict.get("status") or "").strip().lower()
    reason = str(verdict.get("reason") or "").strip()
    refs = [
        str(entry)
        for entry in (verdict.get("evidence_refs") or ())
        if str(entry).strip()
    ]
    missing = [
        str(entry) for entry in (verdict.get("missing") or ()) if str(entry).strip()
    ]
    # ``obligation_id`` already carries the ``obligation:`` scheme, so the claim id is
    # that id prefixed once -- "obligation:obligation:..." is one identity spelled two
    # ways, and the counter that bounds the retries reads the same prefix.
    claim_id = (
        obligation_id
        if obligation_id.startswith("obligation:")
        else f"obligation:{obligation_id}"
    )
    if not status:
        # No usable model answer: the platform records the *gap*, not a verdict.
        status = "inconclusive" if experiments else "not_attempted"
        reason = reason or (
            "the run recorded observations for this obligation but no verdict was returned"
            if experiments
            else "no observation speaks to this obligation and no verdict was returned"
        )
        if "verdict_absent" not in missing:
            missing.append("verdict_absent")
    if not refs:
        latest = experiments[-1] if experiments else {}
        fallback = str(latest.get("evidence_ref") or "")
        if fallback:
            refs.append(fallback)
    emit_control_plane_event(
        store,
        engagement_id,
        event_type="agent_runtime.evidence_judgement_recorded",
        actor=actor,
        payload={
            "schema_version": "netsec.agent_tool_loop_turn/1",
            "task_id": f"obligation_verdict.{obligation_id}",
            "evidence_judgements": [
                {
                    "claim_id": claim_id,
                    "claim_kind": "finding",
                    "target": unit,
                    "class": claim_class,
                    "status": status,
                    "evidence_refs": refs,
                    "missing": missing,
                    "reason": reason,
                    "evidence_shape": str(verdict.get("evidence_shape") or ""),
                    # A refutation is only a refutation with its counterexample: the
                    # disposition ledger downgrades one that arrives without it.
                    "counterexample": verdict.get("counterexample"),
                    "decided_by": str(verdict.get("decided_by") or "model"),
                }
            ],
        },
    )
    return {
        "obligation_id": obligation_id,
        "status": status,
        "reason": reason,
        "evidence_refs": refs,
        "observations": len(experiments),
        "decided_by": str(verdict.get("decided_by") or "model"),
        # The caller tells "a verdict was written" from "there was nothing to judge yet"
        # by this flag: the guard above returns the same shape with 0.
        "recorded": 1,
    }


def _verify_batch_obligations(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    ledger: Any,
    global_state: NetSecAgentGlobalState,
    verdict_hook: Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Any]
    | None,
    actor: str,
) -> dict[str, Any]:
    """Verify every obligation of the batch ``decide`` selected.

    ``verify`` used to conclude exactly one obligation per graph pass, whatever the batch
    size, so the number of passes was the number of obligations: measured on the fifth
    acceptance run, ``enumerate`` executed 89 times and the run took 74 graph passes
    (70 of them ending blocked at ``decide``) for a single-target engagement.  The batch
    is decide's unit, so verify concludes the batch; the per-obligation guards are
    unchanged and each obligation still reports its own outcome.
    """

    metadata = getattr(global_state, "metadata", None) or {}
    current_id = str(metadata.get("current_obligation_id") or "")
    batch = metadata.get("obligation_batch")
    batch = batch if isinstance(batch, Mapping) else {}
    selected = [str(entry) for entry in (batch.get("selected") or ()) if str(entry)]
    candidates: list[str] = []
    for obligation_id in (current_id, *selected):
        if obligation_id and obligation_id not in candidates:
            candidates.append(obligation_id)
    if not candidates:
        # No batch was recorded; the single-obligation form picks for itself, and that
        # keeps the role working for a state that arrived without one.
        return _bridge_hook("_verify_one_obligation", _verify_one_obligation)(
            store=store,
            engagement_id=engagement_id,
            ledger=ledger,
            global_state=global_state,
            verdict_hook=verdict_hook,
            actor=actor,
        )

    recorded = 0
    readings: list[dict[str, Any]] = []
    for obligation_id in candidates:
        record = ledger.records.get(obligation_id)
        if record is None:
            continue
        if record.terminal:
            # Already settled in this pass (or earlier): verify it once, not twice.
            continue
        reading = _bridge_hook("_verify_one_obligation", _verify_one_obligation)(
            store=store,
            engagement_id=engagement_id,
            ledger=ledger,
            global_state=global_state,
            verdict_hook=verdict_hook,
            actor=actor,
            obligation_id=obligation_id,
        )
        readings.append(reading)
        if int(reading.get("recorded") or 0):
            recorded += int(reading["recorded"])
    reason = (
        "batch_verified"
        if recorded
        else (
            str(readings[0].get("reason") or "")
            if readings
            else "batch_already_terminal"
        )
    )
    return {
        "obligation_id": str(readings[0].get("obligation_id") or "")
        if readings
        else "",
        "recorded": recorded,
        "reason": reason,
        "batch": readings,
        "note": (
            f"Verified {recorded} obligation(s) of the batch decide selected; each one's "
            "own reading is under `batch`."
        ),
    }


def _verify_one_obligation(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    ledger: Any,
    global_state: NetSecAgentGlobalState,
    verdict_hook: Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Any]
    | None,
    actor: str,
    obligation_id: str = "",
) -> dict[str, Any]:
    """Turn one obligation's recorded observations into its terminal state.

    ``prove`` records what the run saw; this role decides what it means.  Without it
    the obligation stayed open and the graph re-proved it: measured on the 2026-09-18
    controlled run, one obligation collected 40 experiments while the run's 35
    hypotheses all stayed ``never_tested`` and the judge was never asked about a class.
    """

    from .obligations import MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED

    metadata = getattr(global_state, "metadata", None) or {}
    current_id = str(metadata.get("current_obligation_id") or "")
    if not current_id:
        batch = metadata.get("obligation_batch")
        batch = batch if isinstance(batch, Mapping) else {}
        selected = [str(entry) for entry in (batch.get("selected") or ()) if str(entry)]
        current_id = selected[0] if selected else ""
    events = store.list_events(engagement_id)
    attempts = _verdict_attempts_by_obligation(events)
    record = None
    exhausted = False
    requested = str(obligation_id or "").strip()
    if requested and requested in ledger.records:
        # An explicit request is how the batch form asks about one named obligation.  The
        # single-obligation form below still picks for itself when nobody named one.
        record = ledger.records[requested]
        exhausted = attempts.get(requested, 0) >= _MAX_VERDICT_ATTEMPTS_PER_OBLIGATION
    else:
        order: list[str] = []
        for candidate in (
            current_id,
            *(str(item.obligation_id) for item in ledger.open_records()),
        ):
            if candidate and candidate not in order and candidate in ledger.records:
                order.append(candidate)
        if not order:
            return {
                "obligation_id": "",
                "recorded": 0,
                "reason": "every_obligation_is_terminal",
                "note": "Every obligation already has a terminal state; nothing to verify.",
            }
        for candidate in order:
            if attempts.get(candidate, 0) < _MAX_VERDICT_ATTEMPTS_PER_OBLIGATION:
                record = ledger.records[candidate]
                break
        if record is None:
            # Every open obligation has spent its attempts.  The gap is now the terminal
            # state: the run stops asking the same question and writes down that it could
            # not settle this unit x class, instead of spinning on it.
            record = ledger.records[order[0]]
            exhausted = True
    # C66: the disposal lane *is* the proof for an obligation it was entered for.  The
    # graph's prove -> verify edge is unconditional, so without this a verdict would be
    # recorded for an obligation whose lane is still running -- and with no experiment
    # recorded yet the honest-looking answer is "not_attempted", which closes work that is
    # in flight.  (The old compiler had the same protection as a node that did not advance
    # while its service handler was pending; the obligation graph says it itself.)
    lane = (getattr(global_state, "metadata", None) or {}).get("obligation_lane")
    if (
        not exhausted
        and isinstance(lane, Mapping)
        and str(lane.get("obligation_id") or "") == str(record.obligation_id)
        and tuple(lane.get("host_run_ids") or ())
    ):
        return {
            "obligation_id": str(record.obligation_id),
            "recorded": 0,
            "reason": "proof_in_flight",
            "note": (
                "This obligation is being proved in the disposal lane "
                f"({', '.join(str(item) for item in lane.get('host_run_ids') or ())}); "
                "no verdict is recorded until the lane reports."
            ),
        }
    experiments = _experiments_for_obligation(events, str(record.obligation_id))
    # Nothing observed, nothing to judge.  ``prove -> verify`` is unconditional, so a
    # verify pass can arrive before any experiment for this obligation has run -- and the
    # platform used to write the named gap as a *terminal* ``not_attempted`` in that case.
    # That both ended the obligation and spent one of its three attempts, because the
    # attempt counter counts recorded verdicts: measured on
    # eng_accept_20260919_dvwa_full_r23, three such writes eleven seconds apart closed a
    # SQL-injection obligation for good, and the probe that returned the decisive MariaDB
    # error arrived six minutes later.  An unobserved obligation goes back to ``prove``;
    # only a conclusion -- or a budget spent on attempts that ran something -- ends it.
    if not exhausted and not experiments:
        return {
            "obligation_id": str(record.obligation_id),
            "recorded": 0,
            "reason": "no_observation_yet",
            "note": (
                "No experiment has run for this obligation yet, so there is nothing to "
                "judge; the loop goes back to prove it."
            ),
        }
    # A retry that asks the same question gets the same answer: the model is handed its
    # own previous verdict and why the obligation is still open, so attempt 2 and 3 are a
    # second look instead of a resubmission (s17: 20 of 51 verdicts were the platform
    # closing obligations that had spent all three attempts).
    previous = _previous_verdict_for_obligation(events, str(record.obligation_id))
    ask = record.to_payload()
    if previous:
        ask = {
            **ask,
            "previous_answer": previous,
            "validation_error": (
                f"the previous verdict was {previous.get('status') or 'blank'} and the "
                f"obligation is still open"
                + (
                    f" because {', '.join(previous.get('missing') or ())}"
                    if previous.get("missing")
                    else ""
                )
            ),
        }
    if exhausted:
        # The last attempt is asked as a close-out: the model is told there is no
        # further attempt, so "here is what the run could not settle, and this is what
        # it is missing" is a legal answer instead of a way to keep the question open.
        ask = {
            **ask,
            "close_out": True,
            "close_out_reason": (
                f"this obligation has used its {_MAX_VERDICT_ATTEMPTS_PER_OBLIGATION} "
                "verdict attempts without settling; there will be no further attempt"
            ),
        }
    verdict = _verdict_from_model(verdict_hook, ask, experiments)
    if exhausted and not verdict.get("status"):
        # A usable close-out answer *is* the verdict.  Only an unusable one (no answer,
        # or a status outside the four) falls back to the platform's named gap.  Measured
        # while auditing the role (2026-09-18): the close-out answer was computed and then
        # overwritten unconditionally, so obligations read "the platform decided" for work
        # the model had just decided -- and the model call was paid for and dropped.
        verdict = {
            "decided_by": "platform",
            "status": "inconclusive",
            "reason": (
                f"this obligation used its {_MAX_VERDICT_ATTEMPTS_PER_OBLIGATION} verdict "
                "attempts without settling, and the close-out answer carried no usable "
                f"status ({verdict.get('reason') or 'no answer'})"
            ),
            "missing": ["verdict_retry_budget_exhausted"],
            "evidence_refs": list(verdict.get("evidence_refs") or ()),
            "evidence_shape": "",
        }
    if exhausted:
        # Spending the budget is the fact that makes an unsettled answer final: the
        # obligation ledger keeps an unsettled verdict open so the next attempt is a
        # second look, so the write that spends the budget has to say so.  Without
        # this the usable-but-unsettled close-out answer left the obligation open and
        # the loop asked the same question forever.
        _final_status = str(verdict.get("status") or "").strip().lower()
        if _final_status not in {"accepted", "refuted"}:
            _missing = [
                str(item)
                for item in (verdict.get("missing") or ())
                if str(item).strip()
            ]
            if MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED not in _missing:
                verdict = {
                    **verdict,
                    "missing": [*_missing, MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED],
                }
    # An answer that is the same answer is not a second look.  With a verdict that settles
    # the obligation this never fires (the ledger closes it and the loop stops selecting
    # it); it fires while the obligation is still open and the loop keeps coming back with
    # the same conclusion -- measured on eng_accept_20260919_dvwa_full_r23: one obligation
    # collected **47** verdicts in eleven minutes, accepted and inconclusive alternating.
    # Writing the same verdict again changes nothing a reader can see.
    #
    # It is still an attempt.  Not spending one made the budget unreachable exactly where
    # it is the only way out -- an obligation whose observations stopped changing -- and
    # the graph then cycled ``decide -> prove -> verify`` on the same answer until its node
    # budget cut it off (r25: nine advances, each ending at ``decide`` with nothing
    # decided).  The repeat is recorded as its own event so the reader still sees one
    # verdict row per decision, and the third attempt is followed by the close-out pass
    # that writes the terminal state with its named gap.
    if previous and _verdict_answer(previous) == _verdict_answer(verdict):
        emit_control_plane_event(
            store,
            engagement_id,
            event_type=OBLIGATION_VERDICT_REPEATED_EVENT,
            actor=actor,
            payload={
                "schema_version": "netsec.obligation_verdict_repeat/1",
                "obligation_id": str(record.obligation_id),
                "status": str(verdict.get("status") or ""),
                "missing": list(_verdict_answer(verdict)[1]),
                "attempt": attempts.get(str(record.obligation_id), 0) + 1,
                "reason": "verdict_unchanged",
            },
        )
        return {
            "obligation_id": str(record.obligation_id),
            "recorded": 0,
            "reason": "verdict_unchanged",
            "note": (
                "This verify pass reached the same answer as the previous one; nothing new "
                "was decided, so no verdict is written -- but the attempt is spent, which "
                "is what lets the loop reach its close-out and end with a named gap."
            ),
        }
    written = _record_obligation_verdict(
        store=store,
        engagement_id=engagement_id,
        record=record,
        experiments=experiments,
        verdict=verdict,
        actor=actor,
    )
    if not written.get("recorded"):
        # The guard above declined to judge (nothing observed yet).  Say so instead of
        # claiming a verdict was recorded: the caller routes back to ``prove``.
        return written
    written["note"] = (
        f"Recorded {written['status']} for {written['obligation_id']} "
        f"(decided_by={written['decided_by']}, {written['observations']} observation(s))."
    )
    return written


def _propose_hypotheses_once(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    model_hook: Callable[[Mapping[str, Any]], Any] | None,
    actor: str,
) -> dict[str, Any]:
    """Raise the model's leads over the observed surface -- once per engagement.

    Bounded on purpose: the proposals are recorded as ``agent_hypotheses`` and the
    hypothesis ledger keys them by target+class, so asking again would either repeat
    the same facts or invent new ones on every tick.  A reading is returned in all
    cases, including the ticks that did nothing and why.
    """

    from .hypothesis_ledger import ledger_from_events as hypothesis_ledger_from_events
    from .obligation_hypotheses import propose_hypotheses

    events = tuple(store.list_events(engagement_id))
    if hypothesis_ledger_from_events(events).records:
        return {"recorded": 0, "reason": "hypotheses_already_proposed"}
    return propose_hypotheses(
        store=store,
        engagement_id=engagement_id,
        model_hook=model_hook,
        actor=actor,
        events=events,
    )


def _with_obligation_roles(
    caller: Callable[[Any, NetSecAgentGlobalState], Any],
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    model_hook: Callable[[Sequence[Any]], Any] | None = None,
    hypothesis_hook: Callable[[Mapping[str, Any]], Any] | None = None,
    experiment_hook: Callable[[Mapping[str, Any]], Any] | None = None,
    verdict_hook: Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Any]
    | None = None,
    session_store: Any = None,
    skill_registry: Any = None,
    knowledge_registry: Any = None,
    handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]] | None = None,
    actor: str = "agent_worker",
    reason: str = "",
) -> Callable[[Any, NetSecAgentGlobalState], Any]:
    """Serve the obligation graph's supervisor and proof roles from the ledger.

    Under the obligation graph the supervisor's job is to read the ledger and record
    which obligations to work next -- it is not the legacy Stage-2 handoff, and
    serving it from there is what made every web obligation fail with a handoff
    contract violation on every tick.  The proof role is dispatched to the lane that
    owns the obligation's domain; a domain without a lane becomes a named gap rather
    than another lane's work.
    """

    from .obligation_runtime import (  # noqa: PLC0415
        decide_patch,
        obligation_ledger_from_events,
        prove_lane_for,
    )

    def guarded(call: Any, global_state: NetSecAgentGlobalState) -> Any:
        if canonical_graph_spec().graph_id != "netsec-v2-obligation-graph":
            return caller(call, global_state)
        role = str(getattr(call, "graph_node_id", "") or "")
        if role not in {"enumerate", "decide", "prove", "verify"}:
            return caller(call, global_state)

        ledger = obligation_ledger_from_events(store.list_events(engagement_id))
        if role == "enumerate":
            # Observations first (the surface lane), then the model's leads over what it
            # just saw: a ledger of mapping facts alone closes without examining a single
            # vulnerability class.
            result = caller(call, global_state)
            if result.status != "completed":
                state_patch = dict(getattr(result, "state_patch", None) or {})
                state_patch["metadata"] = {
                    **(state_patch.get("metadata") or {}),
                    "obligation_hypotheses": {
                        "recorded": 0,
                        "reason": "enumeration_not_completed",
                    },
                }
                return result.model_copy(update={"state_patch": state_patch})
            risk_mode = (
                str((global_state.metadata or {}).get("risk_mode") or "")
                .strip()
                .lower()
            )
            if risk_mode == "open_mode":
                try:
                    before_assets = tuple(store.list_assets(engagement_id))
                    before_candidate_ids = {
                        asset.asset_id
                        for asset in before_assets
                        if asset.status is AssetStatus.CANDIDATE
                    }
                    _auto_resolve_candidate_assets(
                        store,
                        engagement_id,
                        actor=actor,
                    )
                    fresh_assets = tuple(store.list_assets(engagement_id))
                    approved_ids = tuple(
                        asset.asset_id
                        for asset in fresh_assets
                        if asset.status is AssetStatus.APPROVED
                    )
                    candidate_ids = tuple(
                        asset.asset_id
                        for asset in fresh_assets
                        if asset.status is AssetStatus.CANDIDATE
                    )
                    assessment = store.get_web_assessment(engagement_id)
                    assessed_ids = set(
                        assessment.asset_ids if assessment is not None else ()
                    )
                    unmeasured_web_ids = tuple(
                        asset.asset_id
                        for asset in fresh_assets
                        if asset.asset_id in approved_ids
                        and asset.asset_type
                        in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
                        and asset.asset_id not in assessed_ids
                    )
                    auto_resolved_ids = tuple(
                        sorted(before_candidate_ids - set(candidate_ids))
                    )
                    state_patch = dict(result.state_patch or {})
                    state_patch["approved_asset_ids"] = list(approved_ids)
                    state_patch["candidate_asset_ids"] = list(candidate_ids)
                    state_patch["metadata"] = {
                        **(state_patch.get("metadata") or {}),
                        "candidate_auto_resolution": {
                            "resolved_ids": list(auto_resolved_ids),
                            "unmeasured_web_ids": list(unmeasured_web_ids),
                        },
                        **(
                            {"web_coverage_missing_asset_ids": list(unmeasured_web_ids)}
                            if unmeasured_web_ids
                            else {}
                        ),
                    }
                    state_patch["metrics"] = {
                        **dict(result.metrics or {}),
                        "auto_resolved_candidate_asset_count": len(auto_resolved_ids),
                        "post_auto_approval_unmeasured_web_asset_count": len(
                            unmeasured_web_ids
                        ),
                    }
                    result = result.model_copy(
                        update={
                            "state_patch": state_patch,
                            "status": "deferred"
                            if unmeasured_web_ids
                            else result.status,
                        }
                    )
                    if unmeasured_web_ids:
                        return result
                except Exception as exc:  # noqa: BLE001 - discovery may continue visibly
                    state_patch = dict(result.state_patch or {})
                    state_patch["metadata"] = {
                        **(state_patch.get("metadata") or {}),
                        "candidate_auto_resolution": {
                            "error": type(exc).__name__,
                        },
                    }
                    result = result.model_copy(update={"state_patch": state_patch})
            reading = _propose_hypotheses_once(
                store=store,
                engagement_id=engagement_id,
                model_hook=hypothesis_hook,
                actor=actor,
            )
            state_patch = dict(getattr(result, "state_patch", None) or {})
            state_patch["metadata"] = {
                **(state_patch.get("metadata") or {}),
                "obligation_hypotheses": reading,
            }
            return result.model_copy(update={"state_patch": state_patch})
        if role == "decide":
            risk_mode = (
                str((global_state.metadata or {}).get("risk_mode") or "")
                .strip()
                .lower()
            )
            list_host_runs = getattr(store, "list_host_runs", None)
            host_runs = (
                tuple(list_host_runs(engagement_id)) if callable(list_host_runs) else ()
            )
            eligible_ids, selection_source = _bridge_hook(
                "_stage2_eligible_selection",
                _stage2_eligible_selection,
            )(
                store,
                engagement_id,
                global_state,
            )
            stage1_status, stage1_detail = _bridge_hook(
                "_stage1_completion",
                _stage1_completion,
            )(global_state)
            stage1_next_action = _stage1_next_action_code(stage1_status)
            # ``decide`` is the one-way boundary between the two product
            # sessions.  Every call to this node is a Stage-1 session exit:
            # continue to a handoff when open mode has an eligible model choice,
            # otherwise park for the operator or report the named blocker.  It
            # must never fall through to the global graph's ``prove`` node.
            at_stage1_boundary = True
            if at_stage1_boundary:
                # The global graph is the Stage-1 session. Its decide role selects
                # and hands off targets; it does not prove vulnerability
                # obligations. Host owns all proof/verify work in a separate
                # persistent session. This also keeps manual_review from silently
                # falling through to prove while the operator has not selected a
                # target.
                _bridge_hook(
                    "_append_stage1_summary_event",
                    _append_stage1_summary_event,
                )(
                    store,
                    engagement_id,
                    global_state=global_state,
                    status=stage1_status,
                    next_action=stage1_next_action,
                    actor=actor,
                )
                boundary_metadata = {
                    "stage1_handoff": {
                        "status": stage1_status,
                        "next_action": stage1_next_action,
                        "requires_user_selection": (
                            stage1_status == "handoff_ready"
                            and risk_mode != "open_mode"
                        ),
                        "eligible_asset_ids": list(eligible_ids),
                        "selection_source": selection_source,
                    },
                    # A blocked or operator-parked Stage-1 session has reached
                    # its graph boundary even though reconnaissance may not be
                    # complete.  The graph uses this marker to END instead of
                    # routing into Host proof work.
                    "stage1_session_boundary_reached": True,
                    "stage1_recon_complete": stage1_status
                    in {"handoff_ready", "completed_without_handoff"},
                }
                boundary_metrics = {
                    "stage1_completion_status": stage1_status,
                    "stage1_handoff_ready": stage1_status == "handoff_ready",
                    "stage1_eligible_target_count": len(eligible_ids),
                }
                if host_runs:
                    # A replayed Stage-1 projection must not reopen target
                    # selection or fall through to the global proof node after
                    # the isolated Host session already exists.
                    return AgentGraphServiceResult(
                        node_id=str(getattr(call, "node_id", "") or "decide"),
                        status="completed",
                        state_patch={
                            "metadata": boundary_metadata,
                            "metrics": boundary_metrics,
                            "next_action": stage1_next_action,
                        },
                        notes=("Stage 1 remains closed; Host owns the existing run.",),
                    )
                explicit_target_selection = bool(global_state.selected_target_ids)
                if stage1_status == "handoff_ready" and (
                    explicit_target_selection
                    or (risk_mode == "open_mode" and bool(eligible_ids))
                ):
                    # In open mode the model's obligation batch is the target
                    # preference. Ask once at the boundary, then hand off; never
                    # prove Stage-1 obligations in the global graph.  An
                    # operator-recorded selection is already the decision; the
                    # graph only materializes its Host lane and does not ask a
                    # second selector to override it.
                    if explicit_target_selection:
                        existing_batch = (global_state.metadata or {}).get(
                            "obligation_batch"
                        )
                        batch_metadata: dict[str, Any] = (
                            {"obligation_batch": existing_batch}
                            if isinstance(existing_batch, Mapping)
                            else {}
                        )
                        handoff_state = global_state
                    else:
                        previous_batch = (global_state.metadata or {}).get(
                            "obligation_batch"
                        )
                        patch = decide_patch(
                            ledger,
                            model_hook=model_hook,
                            previous_batch=(
                                previous_batch
                                if isinstance(previous_batch, Mapping)
                                else None
                            ),
                        )
                        batch_metadata = (
                            patch.get("metadata")
                            if isinstance(patch.get("metadata"), dict)
                            else {}
                        )
                        handoff_state = global_state.model_copy(
                            update={
                                "metadata": {
                                    **(global_state.metadata or {}),
                                    **batch_metadata,
                                }
                            }
                        )
                    handoff_result = caller(call, handoff_state)
                    handoff_patch = dict(
                        getattr(handoff_result, "state_patch", None) or {}
                    )
                    handoff_patch["metadata"] = {
                        **(handoff_patch.get("metadata") or {}),
                        **batch_metadata,
                        **boundary_metadata,
                    }
                    if handoff_patch.get("host_run_ids"):
                        handoff_patch["metadata"]["stage2_handoff"] = {
                            "started": True,
                            "selected_target_ids": list(
                                handoff_patch.get("selected_target_ids") or ()
                            ),
                            "host_run_ids": list(
                                handoff_patch.get("host_run_ids") or ()
                            ),
                        }
                    else:
                        handoff_patch["metadata"]["stage1_recon_complete"] = False
                        handoff_patch["metadata"]["stage1_handoff"] = {
                            **dict(
                                handoff_patch["metadata"].get("stage1_handoff") or {}
                            ),
                            "status": "model_target_selection_unresolved",
                            "requires_user_selection": True,
                        }
                        handoff_patch["metrics"] = {
                            **dict(getattr(handoff_result, "metrics", None) or {}),
                            **boundary_metrics,
                            "stage1_model_target_selection_unresolved": True,
                        }
                        return AgentGraphServiceResult(
                            node_id=str(getattr(call, "node_id", "") or "decide"),
                            status="deferred",
                            blockers=("stage1_model_target_selection_unresolved",),
                            state_patch=handoff_patch,
                            repair_actions=("review_stage1_coverage",),
                            notes=(
                                "The model batch named no eligible Stage-2 target; "
                                "the operator may select from the eligible asset set.",
                            ),
                        )
                    handoff_patch["metrics"] = {
                        **dict(getattr(handoff_result, "metrics", None) or {}),
                        **boundary_metrics,
                    }
                    return handoff_result.model_copy(
                        update={"state_patch": handoff_patch}
                    )
                if stage1_status == "completed_without_handoff":
                    return AgentGraphServiceResult(
                        node_id=str(getattr(call, "node_id", "") or "decide"),
                        status="completed",
                        state_patch={
                            "metadata": boundary_metadata,
                            "metrics": boundary_metrics,
                            "next_action": stage1_next_action,
                        },
                        notes=("Stage 1 completed without a Stage-2 handoff target.",),
                    )
                if stage1_status == "handoff_ready":
                    return AgentGraphServiceResult(
                        node_id=str(getattr(call, "node_id", "") or "decide"),
                        status="deferred",
                        blockers=("stage1_target_selection_required",),
                        state_patch={
                            "metadata": boundary_metadata,
                            "metrics": boundary_metrics,
                            "next_action": stage1_next_action,
                        },
                        repair_actions=("review_stage1_coverage",),
                        notes=(
                            "Stage 1 is ready for handoff; manual_review mode waits for "
                            "an explicit operator target selection.",
                        ),
                    )
                return AgentGraphServiceResult(
                    node_id=str(getattr(call, "node_id", "") or "decide"),
                    status="deferred" if stage1_status == "waiting_user" else "blocked",
                    blockers=(f"stage1_{stage1_status}",),
                    state_patch={
                        "metadata": boundary_metadata,
                        "metrics": boundary_metrics,
                        "next_action": stage1_next_action,
                    },
                    notes=(stage1_detail,),
                )
            # The batch this run already recorded, so an unchanged open set does not buy
            # another model call: the model owns the order, and the same question asked
            # again is not a second opinion.  Measured on the sixth acceptance run: after
            # the handoff the lane asked the selector 95 more times while the same nine
            # obligations sat open in the running disposal lane.
            previous_batch = (global_state.metadata or {}).get("obligation_batch")
            patch = decide_patch(
                ledger,
                model_hook=model_hook,
                previous_batch=previous_batch
                if isinstance(previous_batch, Mapping)
                else None,
            )
            batch_metadata = (
                patch.get("metadata") if isinstance(patch.get("metadata"), dict) else {}
            )
            handoff_state = global_state.model_copy(
                update={
                    "metadata": {
                        **(global_state.metadata or {}),
                        **batch_metadata,
                    }
                }
            )
            if (
                risk_mode == "open_mode"
                and not host_runs
                and _bridge_hook(
                    "_stage2_eligible_selection",
                    _stage2_eligible_selection,
                )(store, engagement_id, handoff_state)[0]
            ):
                # Stage 1's decide is the two-stage boundary.  Letting the
                # obligation selector consume this node first sent referenced
                # mapping facts through prove/verify, so a complete Stage 1
                # surface never reached target selection or Host handoff.  The
                # batch still owns the selection: the production caller reads it
                # when mapping obligations to eligible assets.
                handoff_result = caller(call, handoff_state)
                handoff_patch = dict(getattr(handoff_result, "state_patch", None) or {})
                if handoff_patch.get("host_run_ids"):
                    handoff_patch["metadata"] = {
                        **(handoff_patch.get("metadata") or {}),
                        **batch_metadata,
                        "stage2_handoff": {
                            "started": True,
                            "selected_target_ids": list(
                                handoff_patch.get("selected_target_ids") or ()
                            ),
                            "host_run_ids": list(
                                handoff_patch.get("host_run_ids") or ()
                            ),
                        },
                    }
                    return handoff_result.model_copy(
                        update={"state_patch": handoff_patch}
                    )
            return AgentGraphServiceResult(
                node_id=str(getattr(call, "node_id", "") or "target_selection"),
                status="completed",
                state_patch=patch,
                notes=(
                    "The supervisor recorded its batch from the obligation ledger "
                    f"(decided_by={patch['metadata']['obligation_batch']['decided_by']}).",
                ),
            )
        if role == "verify":
            # The proof recorded what the run saw; this role decides what it means and
            # writes the obligation's terminal state.  Serving it from the legacy
            # evidence-level judge kept judging *evidence rows*, so no obligation ever
            # closed and the graph re-proved the same one on every cycle.
            reading = _verify_batch_obligations(
                store=store,
                engagement_id=engagement_id,
                ledger=ledger,
                global_state=global_state,
                verdict_hook=verdict_hook,
                actor=actor,
            )
            return AgentGraphServiceResult(
                node_id=str(getattr(call, "node_id", "") or ""),
                status="completed",
                notes=(str(reading.get("note") or ""),),
                state_patch={"metadata": {"obligation_verdict": reading}},
            )

        metadata = getattr(global_state, "metadata", None) or {}
        current_id = str(metadata.get("current_obligation_id") or "")
        if not current_id:
            batch = metadata.get("obligation_batch") or {}
            selected = list(batch.get("selected") or ())
            current_id = str(selected[0]) if selected else ""
        record = ledger.records.get(current_id)
        if record is None:
            return AgentGraphServiceResult(
                node_id=str(getattr(call, "node_id", "") or "host_pentest"),
                status="deferred",
                blockers=("obligation_missing_for_prove",),
                notes=(
                    "No obligation is selected to prove; the supervisor has to record a "
                    "batch from the ledger first.",
                ),
                state_patch={
                    "metadata": {
                        "obligation_lane": {
                            "obligation_id": current_id,
                            "lane": "",
                            "gap": "obligation_missing_for_prove",
                        }
                    }
                },
            )
        plan = prove_lane_for(record.key.domain)
        lane_patch = {
            "metadata": {
                "obligation_lane": {
                    "obligation_id": current_id,
                    "domain": record.key.domain,
                    "lane": plan["lane"],
                    "gap": plan["gap"],
                    "node_id": plan["node_id"],
                }
            }
        }
        if not plan["node_id"]:
            return AgentGraphServiceResult(
                node_id=str(getattr(call, "node_id", "") or ""),
                status="deferred",
                blockers=(plan["gap"],),
                notes=(plan["reason"],),
                state_patch=lane_patch,
            )
        if plan["node_id"] == "prove":
            # A *class* obligation belongs to the lane that owns its evidence, and for web
            # classes that lane is the Host run -- stage 2.  The recon-context experiment is
            # the cheap first look for a *surface fact* ("does this endpoint answer"), not the
            # instrument for a class: it used to return as soon as its one bounded request
            # ran, so ``_ensure_host_lane_run`` was never reached and no Host run ever
            # started.  Measured 2026-09-21: ``host_run_count=0`` while class obligations were
            # being "decided" by single requests from the recon context, and the recon close
            # gate (every obligation terminal) therefore waited on the whole validation --
            # hours of recon that should have handed off in minutes.
            from .obligations import is_surface_fact_class  # noqa: PLC0415

            class_obligation = not is_surface_fact_class(record.key.claim_class)
            # A disposal lane that is already running is the proof for this class
            # obligation.  Re-running the experiment or the lane-entry logic on every
            # graph pass is the "phase 1 keeps being driven after the handoff" gap:
            # the model gets asked the same question it already handed to the lane.
            # This is the prove-side twin of verify's ``proof_in_flight`` guard.
            if class_obligation:
                active_runs = tuple(
                    str(run.run_id)
                    for run in store.list_host_runs(engagement_id)
                    if str(
                        getattr(getattr(run, "status", None), "value", None)
                        or getattr(run, "status", "")
                        or ""
                    )
                    not in {"succeeded", "budget_exhausted", "failed", "cancelled"}
                )
                if active_runs:
                    return AgentGraphServiceResult(
                        node_id=str(getattr(call, "node_id", "") or ""),
                        status="deferred",
                        blockers=(),
                        notes=(
                            f"The disposal lane is already running for this target "
                            f"({', '.join(active_runs[:3])}); the obligation "
                            f"{record.obligation_id} closes when the judge records a verdict.",
                        ),
                        state_patch={
                            "metadata": {
                                "obligation_lane": {
                                    "obligation_id": current_id,
                                    "domain": record.key.domain,
                                    "lane": plan["lane"],
                                    "gap": "",
                                    "node_id": "prove",
                                    "host_run_ids": list(active_runs[:5]),
                                    "in_flight": True,
                                }
                            }
                        },
                    )
            if not class_obligation:
                # The model's own experiment comes first for a surface fact: it is the cheap,
                # direct path to evidence ("try this request on this unit"), and the lane
                # stays the backstop when the plan cannot be run.
                experiment = _prove_obligation_by_experiment(
                    store=store,
                    engagement_id=engagement_id,
                    obligation=record.to_payload(),
                    model_hook=experiment_hook,
                    session_store=session_store,
                    skill_registry=skill_registry,
                    knowledge_registry=knowledge_registry,
                    actor=actor,
                )
                lane_patch["metadata"]["obligation_experiment"] = experiment
                if experiment.get("executed"):
                    return AgentGraphServiceResult(
                        node_id=str(getattr(call, "node_id", "") or ""),
                        status="deferred",
                        blockers=(),
                        notes=(
                            f"Ran the model's experiment for {record.obligation_id} "
                            f"({experiment.get('method')} {experiment.get('url')} -> "
                            f"{experiment.get('status')}); the evidence is recorded and the "
                            "judge decides the verdict.",
                        ),
                        state_patch=lane_patch,
                    )
            # Entering a disposal lane means "the run for this target exists, once".
            # The proof itself is the run's channel validation; the obligation closes
            # when the judge records a verdict that names the same unit and class.
            run_ids, lane_failure = _ensure_host_lane_run(
                store=store,
                engagement_id=engagement_id,
                state=global_state,
                actor=actor,
                reason=reason or f"obligation lane entry for {current_id}",
                handoff_fn=handoff_fn,
            )
            lane_patch["metadata"]["obligation_lane"]["host_run_ids"] = list(run_ids)
            if lane_failure or not run_ids:
                return AgentGraphServiceResult(
                    node_id=str(getattr(call, "node_id", "") or ""),
                    status="deferred",
                    blockers=(lane_failure or "host_lane_run_not_prepared",),
                    notes=(
                        "The lane could not be entered; the obligation stays open with the "
                        "reason named instead of being retried unchanged.",
                    ),
                    state_patch=lane_patch,
                )
            return AgentGraphServiceResult(
                node_id=str(getattr(call, "node_id", "") or ""),
                status="deferred",
                blockers=(),
                notes=(
                    f"The {plan['lane']} lane is running in host run(s) {', '.join(run_ids)}; "
                    "the obligation closes when the judge records a verdict for it.",
                ),
                state_patch=lane_patch,
            )
        lane_call = call.model_copy(update={"node_id": plan["node_id"]})
        result = caller(lane_call, global_state)
        return result.model_copy(
            update={
                "state_patch": {
                    **(getattr(result, "state_patch", None) or {}),
                    **lane_patch,
                }
            }
        )

    return guarded


_HOST_ONLY_ASSET_ID_PREFIXES = (
    "asset_cidr_",
    "asset_ip_",
    "asset_service_",
    "asset_asn_",
)


def _is_host_only_asset_id(asset_id: str) -> bool:
    """True for assets the web-surface lane can never cover.

    Stage-1 coverage is a *web* coverage question.  A CIDR / single IP / service
    asset is a Stage-2 host target; counting it as missing web coverage makes
    Stage 1 un-completable for any URL-target run that also carries a host root.
    """

    return str(asset_id or "").strip().lower().startswith(_HOST_ONLY_ASSET_ID_PREFIXES)


def _stage1_completion(global_state: NetSecAgentGlobalState) -> tuple[str, str]:
    metadata = global_state.metadata if isinstance(global_state.metadata, dict) else {}
    stage2_ready = tuple(_strings(metadata.get("stage2_ready_asset_ids")))
    # Only web-capable assets can be "missing web coverage".  A bare IP / CIDR
    # approved for direct host testing can never be covered by the web-surface
    # lane, so requiring it made Stage 1 permanently "blocked": measured live
    # (`eng_v2d_accept_20260914_dvwa_full_r3`) the approved set was
    # [asset_cidr_..., asset_url_...] and `web_coverage_missing_asset_ids` held
    # the CIDR, so `_stage1_completion` returned blocked on every pass and the
    # graph ping-ponged `stage1_summary` <-> `report_recovery` (17 executions
    # each) without ever creating a gate or a handoff -- while the URL-target
    # path is exactly the one that goes through this node (direct-host intake
    # calls prepare_host_runs itself and never asks).
    unmeasured_web = tuple(
        asset_id
        for asset_id in _strings(metadata.get("web_coverage_missing_asset_ids"))
        if not _is_host_only_asset_id(asset_id)
    )
    if global_state.candidate_asset_ids:
        return (
            "waiting_user",
            "Review and resolve every discovered candidate asset before Web/API assessment.",
        )
    if global_state.blockers:
        return (
            "blocked",
            "Review the Stage 1 failure summary, then retry, narrow scope, change tools, or pause the Mission.",
        )
    if global_state.approved_asset_ids and unmeasured_web:
        return (
            "blocked",
            "Web/API 攻击面评估未完成："
            + ", ".join(unmeasured_web[:8])
            + " 尚未完成覆盖；先完成 web_surface 评估再进入交接。",
        )
    if stage2_ready or global_state.selected_target_ids or global_state.host_run_ids:
        return (
            "handoff_ready",
            "Review the Stage 1 summary and choose which eligible targets should enter isolated Host Missions.",
        )
    if global_state.approved_asset_ids and not global_state.web_assessment_id:
        return (
            "blocked",
            "Web/API 攻击面评估未完成；检查失败归因并重试 web_surface 节点后再进入交接。",
        )
    if global_state.web_assessment_id or global_state.approved_asset_ids:
        return (
            "completed_without_handoff",
            "Stage 1 is complete; no current target satisfies the Host handoff criteria.",
        )
    return (
        "blocked",
        "No usable Stage 1 observation was produced; inspect Worker failures and retry discovery.",
    )


def _stage1_next_action_code(status: str) -> str:
    """Translate a Stage-1 completion state into the console's next-action code."""

    if status == "waiting_user":
        return "review_candidate_assets"
    return "review_stage1_coverage"


def _append_stage1_summary_event(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    global_state: NetSecAgentGlobalState,
    status: str,
    next_action: str,
    actor: str,
) -> AgentEvent | None:
    metadata = global_state.metadata if isinstance(global_state.metadata, dict) else {}
    stage2_ready = tuple(_strings(metadata.get("stage2_ready_asset_ids")))
    assessment = store.get_web_assessment(engagement_id)
    surface = assessment.web_surface if assessment is not None else None
    assessed_asset_ids = tuple(assessment.asset_ids) if assessment is not None else ()
    attempted_asset_ids = (
        tuple(assessment.attempted_asset_ids) if assessment is not None else ()
    )
    evaluated_asset_ids = _dedupe_tuple((*assessed_asset_ids, *attempted_asset_ids))
    # Stage-1 coverage is a *web* coverage question.  An approved IP/CIDR/service
    # asset enters Stage 2 directly (``is_direct_host_stage2_asset``) and the web
    # lane can never cover it, so counting it as "unassessed" made a fully covered
    # run read as "1/2 assets assessed / coverage reduced" (r8 and r9 both did:
    # the approved set was a URL plus a /32).  Host-stage assets are reported
    # separately and excluded from the web coverage verdict.
    approved_asset_ids = tuple(str(item) for item in global_state.approved_asset_ids)
    host_stage_asset_ids = tuple(
        asset_id for asset_id in approved_asset_ids if _is_host_only_asset_id(asset_id)
    )
    host_stage_set = set(host_stage_asset_ids)
    web_approved_asset_ids = tuple(
        asset_id for asset_id in approved_asset_ids if asset_id not in host_stage_set
    )
    unassessed_asset_ids = tuple(
        asset_id
        for asset_id in web_approved_asset_ids
        if asset_id not in set(evaluated_asset_ids)
    )
    stage1_events = store.list_events(engagement_id)
    tool_failures: list[dict[str, Any]] = []
    worker_failures: list[dict[str, Any]] = []
    for event in stage1_events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.tool_call_failed" and not event.run_id:
            tool_failures.append(
                {
                    "tool_id": str(payload.get("tool_id") or "unknown_tool"),
                    "summary": str(
                        payload.get("summary") or payload.get("error_message") or ""
                    )[:500],
                    "error_type": str(payload.get("error_type") or ""),
                    "turn_index": int(payload.get("turn_index") or 0),
                }
            )
        if event.event_type == "agent_runtime.worker_reported" and not event.run_id:
            worker_status = str(payload.get("status") or "").lower()
            worker_kind = str(payload.get("worker_kind") or "")
            if worker_status in {"failed", "blocked", "deferred"} and worker_kind in {
                "passive_recon",
                "dns_ownership",
                "web_surface",
                "technology_waf",
                "safe_validation",
            }:
                worker_failures.append(
                    {
                        "worker_kind": worker_kind,
                        "status": worker_status,
                        "summary": str(payload.get("summary") or "")[:500],
                        "next_action": str(payload.get("next_action") or "")[:500],
                    }
                )
    coverage = {
        "approved_asset_count": len(global_state.approved_asset_ids),
        # Web coverage denominator: everything except direct Host-stage assets.
        "web_approved_asset_count": len(web_approved_asset_ids),
        "web_approved_asset_ids": list(web_approved_asset_ids),
        "host_stage_asset_count": len(host_stage_asset_ids),
        "host_stage_asset_ids": list(host_stage_asset_ids),
        "assessed_asset_count": len(evaluated_asset_ids),
        "assessed_asset_ids": list(assessed_asset_ids),
        "attempted_asset_ids": list(attempted_asset_ids),
        "unassessed_asset_ids": list(unassessed_asset_ids),
        "coverage_status": (
            "empty"
            if not evaluated_asset_ids
            else ("partial" if unassessed_asset_ids else "complete")
        ),
        "url_count": len(surface.urls) if surface is not None else 0,
        "observed_path_count": len(surface.observed_paths)
        if surface is not None
        else 0,
        "api_endpoint_count": len(surface.api_endpoints) if surface is not None else 0,
        "admin_interface_count": len(surface.admin_interfaces)
        if surface is not None
        else 0,
        "login_interface_count": len(surface.login_interfaces)
        if surface is not None
        else 0,
        "service_count": len(surface.services) if surface is not None else 0,
        "service_observation_count": len(surface.service_observations)
        if surface is not None
        else 0,
        "candidate_finding_count": len(assessment.candidate_findings)
        if assessment is not None
        else 0,
    }
    summary = (
        f"Stage 1 {status.replace('_', ' ')}: assessed {coverage['assessed_asset_count']}/"
        f"{coverage['approved_asset_count']} approved assets; observed {coverage['url_count']} URL(s), "
        f"{coverage['api_endpoint_count']} API endpoint(s), {coverage['service_observation_count']} service observation(s), "
        f"and {coverage['candidate_finding_count']} candidate finding(s)."
    )
    if tool_failures or worker_failures or unassessed_asset_ids:
        summary += (
            f" Coverage is reduced by {len(unassessed_asset_ids)} unassessed asset(s), "
            f"{len(tool_failures)} failed tool call(s), and {len(worker_failures)} incomplete worker result(s)."
        )
    if host_stage_asset_ids:
        summary += (
            f" {len(host_stage_asset_ids)} approved host-stage asset(s) (IP/service) are "
            "handled by the Host stage and are not part of Web coverage."
        )
    fingerprint = _sha256(
        {
            "status": status,
            "candidate_asset_ids": list(global_state.candidate_asset_ids),
            "approved_asset_ids": list(global_state.approved_asset_ids),
            "web_assessment_id": global_state.web_assessment_id,
            "stage2_ready_asset_ids": list(stage2_ready),
            "evidence_refs": list(global_state.evidence_refs),
            "knowledge_refs": list(global_state.knowledge_refs),
            "skill_refs": list(global_state.skill_refs),
            "blockers": list(global_state.blockers),
            "coverage": coverage,
            "tool_failures": tool_failures[-12:],
            "worker_failures": worker_failures[-12:],
        }
    )
    if any(
        event.event_type == "stage1.summary"
        and str(event.payload.get("source_fingerprint") or "") == fingerprint
        for event in store.list_events(engagement_id)
    ):
        return None
    return emit_control_plane_event(
        store,
        engagement_id,
        event_type="stage1.summary",
        actor=actor,
        mission_id=global_state.mission_id or None,
        conversation_id=global_state.conversation_id or None,
        graph_run_id=global_state.graph_run_id or None,
        payload={
            "schema_version": "netsec.stage1_summary/1",
            "status": status,
            "summary": summary,
            "candidate_asset_ids": list(global_state.candidate_asset_ids),
            "approved_asset_ids": list(global_state.approved_asset_ids),
            "web_assessment_id": global_state.web_assessment_id,
            "stage2_ready_asset_ids": list(stage2_ready),
            "evidence_refs": list(global_state.evidence_refs),
            "knowledge_refs": list(global_state.knowledge_refs),
            "skill_refs": list(global_state.skill_refs),
            "blockers": list(global_state.blockers),
            "coverage": coverage,
            "web_surface": (
                {
                    "urls": list(surface.urls[:80]),
                    "observed_paths": list(surface.observed_paths[:80]),
                    "api_endpoints": list(surface.api_endpoints[:80]),
                    "admin_interfaces": list(surface.admin_interfaces[:40]),
                    "login_interfaces": list(surface.login_interfaces[:40]),
                    "exposure_signals": list(surface.exposure_signals[:40]),
                    "technologies": list(surface.technologies[:40]),
                    "waf": surface.waf,
                    "cdn": surface.cdn,
                    "services": list(surface.services[:80]),
                    "service_observations": [
                        item.model_dump(mode="json")
                        for item in surface.service_observations[:80]
                    ],
                }
                if surface is not None
                else {}
            ),
            "candidate_findings": (
                [
                    item.model_dump(mode="json")
                    for item in assessment.candidate_findings[:40]
                ]
                if assessment is not None
                else []
            ),
            "tool_failures": tool_failures[-12:],
            "worker_failures": worker_failures[-12:],
            "next_action": next_action,
            "source_fingerprint": fingerprint,
        },
    )


_COMPAT_DEFAULTS.setdefault("_stage2_eligible_selection", _stage2_eligible_selection)
_COMPAT_DEFAULTS.setdefault("_verify_one_obligation", _verify_one_obligation)
_COMPAT_DEFAULTS.setdefault("_stage1_completion", _stage1_completion)
_COMPAT_DEFAULTS.setdefault(
    "_append_stage1_summary_event", _append_stage1_summary_event
)


__all__ = [
    "HOST_LANE_ENTRY_GAP_EVENT",
    "MISSION_HANDOFF_EVENT",
    "OBLIGATION_VERDICT_REPEATED_EVENT",
    "_HOST_ONLY_ASSET_ID_PREFIXES",
    "_MAX_VERDICT_ATTEMPTS_PER_OBLIGATION",
    "_VERDICT_STATUSES",
    "_append_stage1_summary_event",
    "_close_handed_off_obligations",
    "_ensure_host_lane_run",
    "_experiments_for_obligation",
    "_handed_off_hosts",
    "_is_host_only_asset_id",
    "_obligation_close_gate",
    "_obligation_event_created_at",
    "_obligation_event_payload",
    "_obligation_event_type",
    "_obligation_id_from_claim_id",
    "_obligation_progress_refresher",
    "_previous_verdict_for_obligation",
    "_propose_hypotheses_once",
    "_prove_obligation_by_experiment",
    "_record_host_lane_gap",
    "_record_obligation_verdict",
    "_session_for_obligation_unit",
    "_stage1_completion",
    "_stage1_next_action_code",
    "_stage1_prioritized_selection",
    "_stage2_declared_selection",
    "_stage2_eligible_asset_ids",
    "_stage2_eligible_selection",
    "_state_mission_id",
    "_string_list",
    "_verdict_answer",
    "_verdict_attempts_by_obligation",
    "_verdict_from_model",
    "_verify_batch_obligations",
    "_verify_one_obligation",
    "_with_obligation_close_gate",
    "_with_obligation_roles",
    "_within_deep_test_quota",
]
