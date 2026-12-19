from __future__ import annotations

from __future__ import annotations


from dataclasses import replace


from typing import Any


from .external_policy import load_model_hints


from netsec_agent_framework import (
    AgentGraphServiceCall,
    NetSecAgentGlobalState,
)


from .evidence_diff import evidence_judgement_ref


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


from .store import ControlPlaneStore


_NODE_MODEL_HINTS = dict(load_model_hints()["node_model_hints"])


class _RuntimeTaskSpec:
    agent_role: str
    worker_kind: str
    title: str
    objective: str
    target_asset_ids: tuple[str, ...] = ()
    host_run_id: str | None = None
    status: str = "ready"
    priority: int = 50
    next_action: str = ""
    blockers: tuple[str, ...] = ()
    metadata: dict[str, Any] | None = None


def _task_specs_for_graph_node(
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    *,
    store: ControlPlaneStore,
    source_metrics: dict[str, int | float | str | bool],
) -> tuple[_RuntimeTaskSpec, ...]:
    if call.node_id == "web_asset_discovery":
        # V2-D ASM: asset discovery is deterministic; web_surface_assessment
        # materializes exactly one adaptive LLM Stage1 agent.
        #
        # `stage1_summary` used to be listed here too, which made the branch
        # further down that materializes the Attack Correlator -- and with it the
        # whole Stage 1 -> Stage 2 handoff -- unreachable dead code.  Measured
        # live (`eng_v2d_accept_20260914_dvwa_full_r3`): a URL-target run parked
        # at `stage1_summary` forever with `stage1_completion_status=None`,
        # `selected_target_ids=[]`, `host_run_ids=[]`, no gate and no action
        # request, while `web_assessment_id` and `stage2_ready_asset_ids` were
        # already present.  The direct-host intake path never hits this node
        # (it calls prepare_host_runs itself), which is why only URL targets
        # dead-ended.
        return ()
    eval_retry = _eval_retry_spec_for_node(call, global_state, store=store)
    if eval_retry is not None:
        return (eval_retry,)
    approved_asset_ids = tuple(global_state.approved_asset_ids)
    candidate_or_approved_ids = _dedupe_tuple(
        (*global_state.candidate_asset_ids, *global_state.approved_asset_ids)
    )
    web_target_ids = _web_surface_target_asset_ids(global_state)
    selected_target_ids = tuple(
        global_state.selected_target_ids
    ) or _latest_selected_target_ids(
        (),
        store.list_events(global_state.engagement_id),
    )
    specs: list[_RuntimeTaskSpec] = []
    if call.node_id == "web_asset_discovery":
        if global_state.scope_snapshot_id:
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="web_asset_intelligence",
                    worker_kind="passive_recon",
                    title="Web Asset passive discovery",
                    objective=(
                        "Use the approved engagement scope and current operator intent to discover external "
                        "domain/CIDR/ASN assets, then return normalized candidate assets with source citations."
                    ),
                    status="ready",
                    priority=82,
                    next_action="run_passive_discovery_or_ingest_candidates",
                    metadata={"scope_snapshot_id": global_state.scope_snapshot_id},
                )
            )
        if candidate_or_approved_ids:
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="web_asset_intelligence",
                    worker_kind="dns_ownership",
                    title="DNS and ownership boundary analysis",
                    objective=(
                        "Resolve candidate/approved assets, correlate CNAME/CDN/WAF/cloud/SaaS ownership signals, "
                        "and return boundary confidence without promoting unapproved assets to active targets."
                    ),
                    target_asset_ids=candidate_or_approved_ids,
                    status="ready",
                    priority=78,
                    next_action="review_ownership_before_active_probes",
                    metadata={
                        "candidate_asset_count": len(global_state.candidate_asset_ids)
                    },
                )
            )
    elif call.node_id == "enumerate":
        if web_target_ids:
            # The deterministic probe covers every approved asset; the LLM
            # workers get a prioritized subset so large scopes stay cheap and
            # focused on the highest-attention targets.  What the subset left
            # out is named to the model below: a batch that does not say it is a
            # subset is read as "these are the approved Web targets".
            llm_web_target_ids, omitted_web_target_ids = _web_target_batch(
                web_target_ids,
                store,
                global_state.engagement_id,
            )
            omitted_note = _stage1_target_batch_note(
                offered=llm_web_target_ids,
                omitted=omitted_web_target_ids,
                approved=web_target_ids,
            )
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="web_asset_intelligence",
                    worker_kind="web_surface",
                    title="Stage1 adaptive Web surface agent",
                    objective=(
                        "Read the deterministic Web surface seed, then adaptively probe/verify approved Web assets: "
                        "diagnose tool failures, choose safe per-target parameters, discover candidate endpoints/channels, "
                        "and emit asset confidence plus template-out findings grounded in evidence refs. "
                        "Then record your own priority for what you found with stage1_prioritisation: for each unit "
                        "worth testing, say high/medium/low, why, which evidence ids support that, and how you would "
                        "validate it. The console publishes your priority as the model decision; if you do not record "
                        "one, it can only publish the platform's rule ordering and will label it as such. "
                        "Use exactly this top-level shape: "
                        '{"reason":"why this prioritisation turn is useful","items":['
                        '{"unit":"asset id, finding id or URL","priority":"high|medium|low",'
                        '"reason":"operator-readable reason","evidence_refs":["evidence_id"],'
                        '"validation":{"tools":["tool_id"],"gate":"safe_validation","rationale":"how to validate"}}'
                        "]}. Do not use units/why/evidence_ids/how_to_validate as field names."
                        f"{omitted_note}"
                    ),
                    target_asset_ids=llm_web_target_ids,
                    status="ready",
                    priority=86,
                    next_action="probe_unmeasured_assets",
                )
            )

    elif call.node_id == "decide":
        # Host handoff is deterministic coordination materialized by the
        # production caller via host_handoff_fn, not a leased LLM worker.
        pass
    elif call.node_id == "stage1_summary":
        if global_state.web_assessment_id and global_state.approved_asset_ids:
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="web_asset_intelligence",
                    worker_kind="attack_correlator",
                    title="Attack path correlation and validation planning",
                    objective=(
                        "Synthesize the approved assets, Web/API surface, technologies, WAF/CDN, candidate "
                        "findings and deterministic clusters into concrete attack-chain hypotheses. Each path "
                        "must include the chain, rationale, priority, confidence and an exact validation "
                        "sequence (tool + gate + command). Emit the complete attack_paths output contract."
                    ),
                    target_asset_ids=global_state.approved_asset_ids,
                    status="ready",
                    priority=90,
                    next_action="correlate_attack_paths",
                    metadata={"web_assessment_id": global_state.web_assessment_id},
                )
            )
    elif call.node_id == "prove":
        for host_run_id in global_state.host_run_ids:
            requires_start = _host_run_requires_explicit_runtime_start(
                store=store,
                engagement_id=global_state.engagement_id,
                host_run_id=host_run_id,
            )
            if not requires_start:
                specs.extend(
                    (
                        _RuntimeTaskSpec(
                            agent_role="knowledge",
                            worker_kind="knowledge_retriever",
                            title="Retrieve Host Pentest Knowledge context",
                            objective=(
                                "Retrieve cited Knowledge for the Host run handoff, services, hypotheses, tool envelopes, "
                                "failure repair patterns and evidence-level requirements."
                            ),
                            target_asset_ids=selected_target_ids,
                            host_run_id=host_run_id,
                            status="ready",
                            priority=76,
                            next_action="retrieve_cited_knowledge",
                        ),
                        _RuntimeTaskSpec(
                            agent_role="host_pentest",
                            worker_kind="skill_loader",
                            title="Load Host Pentest Skills",
                            objective=(
                                "Recommend approved Skills matching the Host handoff, service fingerprints, candidate CVEs/TTPs, "
                                "PoC repair patterns and desired proof level."
                            ),
                            target_asset_ids=selected_target_ids,
                            host_run_id=host_run_id,
                            status="ready",
                            priority=74,
                            next_action="load_host_skills",
                        ),
                    )
                )
    elif call.node_id == "verify":
        eligible_evidence_refs = _evidence_judge_input_refs(
            store=store, global_state=global_state
        )
        if eligible_evidence_refs:
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="evidence_judge",
                    worker_kind="evidence_judge",
                    title="Judge unified evidence levels",
                    objective=(
                        "Evaluate Stage 1 and Stage 2 evidence with strict target binding and level separation: "
                        "banner/attempted/callback/readback/session/success must not be conflated."
                    ),
                    target_asset_ids=selected_target_ids or approved_asset_ids,
                    host_run_id=_single_host_run_id(global_state.host_run_ids),
                    status="ready",
                    priority=82,
                    next_action="judge_evidence_levels",
                    metadata={
                        "evidence_ref_count": len(eligible_evidence_refs),
                        "input_evidence_refs": list(eligible_evidence_refs),
                        "information_source": "observation",
                    },
                )
            )
    elif call.node_id == "skill_distiller":
        accepted_evidence_refs = _skill_distillation_input_refs(
            store=store, global_state=global_state
        )
        if accepted_evidence_refs:
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="skill_distiller",
                    worker_kind="skill_distiller",
                    title="Distill evidence-backed Skill draft",
                    objective=(
                        "Generate a reusable Skill draft only from evidence-accepted paths, including reasoning pattern, "
                        "tool sequence, failure repairs, evidence standard, scope constraints and secret scrubbing notes."
                    ),
                    target_asset_ids=selected_target_ids or approved_asset_ids,
                    host_run_id=_single_host_run_id(global_state.host_run_ids),
                    status="ready",
                    priority=70,
                    next_action="draft_skill_for_review",
                    metadata={
                        "input_evidence_refs": list(accepted_evidence_refs[:24]),
                        "information_source": "observation",
                        "requires_human_publication_review": True,
                    },
                )
            )
    node_hint = _NODE_MODEL_HINTS.get(str(call.node_id or ""), "")
    if node_hint:
        specs = [
            replace(
                spec,
                metadata={
                    **dict(spec.metadata or {}),
                    "model_hint": node_hint,
                },
            )
            for spec in specs
        ]
    # Benchmark mode deliberately does NOT change which workers materialize.
    #
    # It used to drop the ``knowledge_retriever``/``skill_loader`` Host
    # enrichment specs to "concentrate tokens in the main agent".  Those two
    # workers are the mechanism that refreshes cited Knowledge for the handoff
    # and attaches approved Skills before the proof loop advances - exactly the
    # capability whose absence showed up as "Host probed without using Skills or
    # the knowledge base".  Dropping them made a benchmark run a *different*
    # system from the product, so its numbers could not describe product
    # behaviour, and the saving is small next to the proof-loop cost.  Cost is
    # bounded where it belongs: the per-run budgets (including the per-subagent
    # token/TTL budget) and the deterministic batching contract.  A benchmark
    # engagement therefore differs from a normal engagement only by the closure
    # protocol it declares (proof-channel submission plus machine verdict),
    # which is what an oracle benchmark actually needs.
    return tuple(specs)


_EVAL_MAX_ROUNDS = 2


_EVAL_ROUTING_NODES = frozenset(
    {
        "enumerate",
        "stage1_summary",
        "verify",
        "skill_distiller",
    }
)


def _latest_eval_report(
    store: ControlPlaneStore, engagement_id: str, node_id: str
) -> dict[str, Any] | None:
    try:
        events = store.list_recent_events(engagement_id, limit=5000)
    except Exception:  # noqa: BLE001 - eval routing is best-effort.
        return None
    for event in reversed(events):
        if event.event_type != "agent_runtime.eval_report_recorded":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("node_id") or "") == node_id:
            return payload
    return None


def _eval_retry_spec_for_node(
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    *,
    store: ControlPlaneStore,
) -> _RuntimeTaskSpec | None:
    """Return a retry spec when the node's latest EvalReport needs another round."""

    if call.node_id not in _EVAL_ROUTING_NODES:
        return None
    latest = _latest_eval_report(store, global_state.engagement_id, call.node_id)
    if latest is None:
        return None
    if str(latest.get("verdict") or "").strip().lower() == "accepted":
        return None
    rounds_used = max(0, int(latest.get("round") or 0))
    if rounds_used >= _EVAL_MAX_ROUNDS:
        return None
    worker_kind = {
        "enumerate": "safe_validation",
        "stage1_summary": "attack_correlator",
        "verify": "evidence_judge",
        "skill_distiller": "skill_distiller",
    }[call.node_id]
    target_asset_ids = tuple(global_state.approved_asset_ids) or tuple(
        global_state.candidate_asset_ids
    )
    objective = {
        "enumerate": (
            "Re-run non-destructive safe validation after the previous eval_report was not accepted."
        ),
        "stage1_summary": (
            "Re-correlate attack paths after the previous eval_report was not accepted."
        ),
        "verify": (
            "Re-judge the evidence set after the previous eval_report was not accepted."
        ),
        "skill_distiller": (
            "Re-draft the skill proposal after the previous eval_report was not accepted."
        ),
    }[call.node_id]
    return _RuntimeTaskSpec(
        agent_role={
            "enumerate": "web_asset_intelligence",
            "stage1_summary": "web_asset_intelligence",
            "verify": "evidence_judge",
            "skill_distiller": "skill_distiller",
        }[call.node_id],
        worker_kind=worker_kind,
        title=f"Eval retry: {worker_kind}",
        objective=objective,
        target_asset_ids=target_asset_ids,
        host_run_id=_single_host_run_id(global_state.host_run_ids),
        status="ready",
        priority=86,
        next_action=("eval_report_not_accepted"),
        metadata={
            "eval_retry": True,
            "eval_rounds_used": rounds_used + 1,
            "eval_max_rounds": _EVAL_MAX_ROUNDS,
            "previous_eval_report_id": str(latest.get("turn_id") or ""),
            **(
                {"model_hint": _NODE_MODEL_HINTS.get(str(call.node_id or ""), "")}
                if _NODE_MODEL_HINTS.get(str(call.node_id or ""), "")
                else {}
            ),
        },
    )


def _evidence_judge_input_refs(
    *,
    store: ControlPlaneStore,
    global_state: NetSecAgentGlobalState,
) -> tuple[str, ...]:
    """Return evidence that is actually eligible for the current Judge lane.

    Stage 1 may be judged from its target-bound assessment evidence. Once a
    Host run exists, however, Stage 1 citations and the mere existence of the
    prepared run must never release the Stage 2 Judge. The Host lane is
    released only by observation evidence emitted by that Host run's tool
    loop.
    """

    if not global_state.host_run_ids:
        return tuple(global_state.evidence_refs)
    observation_refs, _, _ = _host_run_evidence_lifecycle(
        store=store,
        engagement_id=global_state.engagement_id,
        host_run_ids=global_state.host_run_ids,
    )
    return observation_refs


def _skill_distillation_input_refs(
    *,
    store: ControlPlaneStore,
    global_state: NetSecAgentGlobalState,
) -> tuple[str, ...]:
    """Return accepted Host observations from a completed report/recovery path."""

    if not global_state.host_run_ids:
        return ()
    observation_refs, accepted_refs, report_ready_run_ids = (
        _host_run_evidence_lifecycle(
            store=store,
            engagement_id=global_state.engagement_id,
            host_run_ids=global_state.host_run_ids,
        )
    )
    if not report_ready_run_ids:
        return ()
    # Evidence Judge "accepted" judgements no longer carry per-judgement
    # evidence_id/information_source (contract drift); fall back to the
    # target-bound observation evidence already recorded on the turn envelope.
    return accepted_refs or observation_refs


def _host_run_evidence_lifecycle(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    host_run_ids: tuple[str, ...],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    run_ids = frozenset(host_run_ids)
    observation_refs: list[str] = []
    accepted_refs_by_run: dict[str, list[str]] = {run_id: [] for run_id in run_ids}
    report_ready_run_ids: list[str] = []
    for event in store.list_events(engagement_id):
        run_id = str(event.run_id or event.payload.get("host_run_id") or "").strip()
        if run_id not in run_ids:
            continue
        payload = _dict(event.payload)
        metadata = _dict(payload.get("metadata"))
        if event.event_type == "agent_runtime.tool_loop_turn_recorded":
            observation_refs.extend(
                _strings(payload.get("observation_evidence_ref_ids"))
            )
            observation_refs.extend(
                _strings(metadata.get("observation_evidence_ref_ids"))
            )
            for judgement in (
                *_dicts(payload.get("evidence_judgements")),
                *_dicts(metadata.get("evidence_judgements")),
            ):
                if str(judgement.get("status") or "").strip().lower() != "accepted":
                    continue
                if (
                    str(judgement.get("information_source") or "observation")
                    .strip()
                    .lower()
                    != "observation"
                ):
                    continue
                evidence_id = evidence_judgement_ref(judgement)
                if evidence_id:
                    accepted_refs_by_run[run_id].append(evidence_id)
        if event.event_type == "host_run.completed":
            status = str(payload.get("status") or "").strip().lower()
            if status in {"succeeded", "completed"}:
                report_ready_run_ids.append(run_id)
        elif event.event_type == "agent_framework.service_handler_executed":
            node_id = str(
                payload.get("node_id") or payload.get("target_phase") or ""
            ).strip()
            status = str(payload.get("status") or "completed").strip().lower()
            if node_id == "host_report_recovery" and status == "completed":
                report_ready_run_ids.append(run_id)
    accepted_refs = [
        evidence_id
        for run_id in _dedupe_tuple(report_ready_run_ids)
        for evidence_id in accepted_refs_by_run.get(run_id, ())
    ]
    return (
        _dedupe_tuple(observation_refs),
        _dedupe_tuple(accepted_refs),
        _dedupe_tuple(report_ready_run_ids),
    )


def _host_run_requires_explicit_runtime_start(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    host_run_id: str,
) -> bool:
    if not host_run_id:
        return False
    try:
        record = store.get_host_run(engagement_id, host_run_id)
    except Exception:
        return False
    return record.status.value == "prepared" and not record.execution_requested


def _web_surface_target_asset_ids(
    global_state: NetSecAgentGlobalState,
) -> tuple[str, ...]:
    metadata = global_state.metadata if isinstance(global_state.metadata, dict) else {}
    missing = metadata.get("web_coverage_missing_asset_ids")
    missing_ids = tuple(_strings(missing))
    if missing_ids:
        return missing_ids
    return tuple(global_state.approved_asset_ids)


def _web_target_batch(
    web_target_ids: tuple[str, ...],
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    cap: int = 24,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """``(offered, omitted)`` for one Stage-1 Web batch.

    The cap keeps the worker's payload bounded, and the platform's risk-flag ordering is a
    *hint* for which of them to send first -- but a target that is never offered cannot be
    mapped, and "the batch was capped" used to be nowhere: neither the worker nor any reading
    said how many approved targets the batch left out.  The caller now names the remainder to
    the model, so "the run covered what it was shown" and "the run covered every approved Web
    target" stop reading the same.
    """

    if len(web_target_ids) <= cap:
        return web_target_ids, ()
    try:
        assets = {asset.asset_id: asset for asset in store.list_assets(engagement_id)}
    except Exception:  # noqa: BLE001 - fall back to deterministic ordering.
        return web_target_ids[:cap], web_target_ids[cap:]

    def sort_key(asset_id: str) -> tuple[int, str]:
        asset = assets.get(asset_id)
        if asset is None:
            return (0, asset_id)
        flags = set(asset.risk_flags)
        score = sum(
            2 if flag in {"waf", "shared_ip", "third_party_saas"} else 1
            for flag in flags
        )
        return (-score, asset.value)

    ordered = tuple(sorted(web_target_ids, key=sort_key))
    return ordered[:cap], ordered[cap:]


_STAGE1_TARGET_NOTE_IDS = 20


def _stage1_target_batch_note(
    *,
    offered: tuple[str, ...],
    omitted: tuple[str, ...],
    approved: tuple[str, ...],
) -> str:
    """The sentence that stops a capped batch from reading as "these are the approved targets".

    Empty when nothing was left out -- a batch that is the whole set needs no disclaimer, and a
    note on every batch would train the reader to ignore it.
    """

    if not omitted:
        return ""
    shown = ", ".join(omitted[:_STAGE1_TARGET_NOTE_IDS])
    extra = (
        ""
        if len(omitted) <= _STAGE1_TARGET_NOTE_IDS
        else f" (+{len(omitted) - _STAGE1_TARGET_NOTE_IDS} more)"
    )
    return (
        f"\nThis batch carries {len(offered)} of {len(approved)} approved Web targets; the "
        "platform ordered the batch by risk-flag weight, so these are not in front of you: "
        f"{shown}{extra}. If this batch cannot cover the run's scope, say which of them you want "
        "next instead of concluding that coverage is complete."
    )


def _single_host_run_id(host_run_ids: tuple[str, ...]) -> str | None:
    return host_run_ids[0] if len(host_run_ids) == 1 else None
