from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Iterable, Mapping
from typing import Any

from netsec_v2_contracts import (
    AgentEvent,
    Asset,
    AssetType,
    CandidateFinding,
    HostRunRecord,
)

from .agent_framework_bridge import (
    _stage1_discovery_generation_status,
    graph_worker_generation_status,
)
from .app_models import FlowStateResponse, FlowStateStep, SelectedTargetRoute
from .costing import estimate_llm_cost
from .evidence_diff import evidence_judgement_ref
from .host_evidence import collect_evidence_refs
from .model_config import ModelProviderStatus
from .stage2_readiness import (
    is_direct_host_stage2_asset,
    stage2_ready_assets,
    stage2_web_coverage_missing_assets,
)
from .store import ModelUsageRecord, WebAssessmentRecord


def _llm_token_usage_from_events(events: tuple[AgentEvent, ...]) -> tuple[int, int]:
    """Return (total_tokens, uncached_tokens) across model_call_completed events.

    uncached_tokens = prompt_cache_miss + completion: the expensive portion that
    cache hits do not reduce. This is the figure the budget must gate.
    """
    total = 0
    uncached = 0
    for event in events:
        if event.event_type != "agent_runtime.model_call_completed":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}

        def _num(value: Any) -> int:
            try:
                return int(value or 0)
            except (TypeError, ValueError):
                return 0

        prompt = _num(usage.get("prompt_tokens")) or _num(usage.get("prompt"))
        completion = _num(usage.get("completion_tokens")) or _num(usage.get("completion"))
        cache_miss = _num(usage.get("prompt_cache_miss_tokens")) or _num(usage.get("uncached_prompt_tokens"))
        total += prompt + completion
        uncached += cache_miss + completion
    return total, uncached


def _llm_cost_usd_from_events(events: tuple[AgentEvent, ...]) -> float:
    """Sum estimated USD cost across model_call_completed events.

    Uses the same provider/model/usage triple the runner already persists, so
    the engagement-level cost budget can be enforced from the authoritative
    event stream instead of trusting a worker self-report. Pricing is best
    effort: an unknown provider/model or a missing pricing table must never
    break the engagement summary, so each event is guarded independently.
    """
    total_cost = 0.0
    for event in events:
        if event.event_type != "agent_runtime.model_call_completed":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
        provider = str(payload.get("provider") or "").strip()
        model = str(payload.get("model") or "").strip()
        if not provider and not model:
            continue

        def _num(value: Any) -> int:
            try:
                return int(value or 0)
            except (TypeError, ValueError):
                return 0

        prompt = _num(usage.get("prompt_tokens")) or _num(usage.get("prompt"))
        completion = _num(usage.get("completion_tokens")) or _num(usage.get("completion"))
        cached = _num(usage.get("prompt_cache_hit_tokens")) or _num(usage.get("cached_prompt_tokens"))
        try:
            total_cost += estimate_llm_cost(
                provider,
                model,
                prompt,
                completion,
                cached_tokens=cached,
                timestamp=event.created_at,
            )
        except Exception:  # noqa: BLE001 - cost is advisory, never fatal.
            continue
    return round(total_cost, 6)


def _llm_usage_from_ledger(
    usage_ledger: tuple[ModelUsageRecord, ...],
) -> tuple[int, int, float]:
    """Return (total_tokens, uncached_tokens, cost_usd) from the durable ledger.

    The ledger is the authoritative, non-trimmed source for completed model
    calls, so budget gates and dashboard metrics can read it directly instead
    of replaying a possibly-truncated event window (``list_recent_events``
    summaries, the task-center 200-event window, etc.).
    """

    total = 0
    uncached = 0
    cost = 0.0
    for row in usage_ledger:
        total += row.prompt_tokens + row.completion_tokens
        uncached += row.uncached_prompt_tokens + row.completion_tokens
        try:
            cost += estimate_llm_cost(
                row.provider,
                row.model,
                row.prompt_tokens,
                row.completion_tokens,
                cached_tokens=row.cached_prompt_tokens,
                timestamp=row.created_at,
            )
        except Exception:  # noqa: BLE001 - cost is advisory, never fatal.
            continue
    return total, uncached, round(cost, 6)


def _llm_usage_breakdown(
    events: tuple[AgentEvent, ...],
    usage_ledger: tuple[ModelUsageRecord, ...] = (),
) -> dict[str, Any]:
    """One reconciled usage record for dashboards, budgets and reports.

    ``uncached_llm_tokens`` is ``prompt_cache_miss + completion`` -- the part a
    prompt cache cannot discount.  Publishing only that number (without its
    components or its source) invited a false "the metrics disagree with the
    event stream" reading: r8's 638,430 looked inconsistent with a hand-summed
    ``prompt_cache_miss`` of 479,222 even though 479,222 + 159,208 *is* 638,430.
    The breakdown names every component and which store produced it.
    """

    cached_prompt = 0
    uncached_prompt = 0
    completion = 0
    duration_ms = 0
    source = "events"
    calls = 0
    if usage_ledger:
        source = "usage_ledger"
        for row in usage_ledger:
            cached_prompt += row.cached_prompt_tokens
            uncached_prompt += row.uncached_prompt_tokens
            completion += row.completion_tokens
            duration_ms += max(0, int(row.duration_ms))
        calls = len(usage_ledger)
    else:
        for event in events:
            if event.event_type != "agent_runtime.model_call_completed":
                continue
            payload = event.payload if isinstance(event.payload, dict) else {}
            usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}

            def _num(value: Any) -> int:
                try:
                    return max(0, int(value or 0))
                except (TypeError, ValueError):
                    return 0

            cached_prompt += _num(usage.get("cached_prompt_tokens")) or _num(
                usage.get("prompt_cache_hit_tokens")
            )
            uncached_prompt += _num(usage.get("uncached_prompt_tokens")) or _num(
                usage.get("prompt_cache_miss_tokens")
            )
            completion += _num(usage.get("completion_tokens")) or _num(usage.get("completion"))
            duration_ms += _num(payload.get("duration_ms")) or _num(usage.get("duration_ms"))
            calls += 1
    prompt_total = cached_prompt + uncached_prompt
    return {
        "prompt_tokens": prompt_total,
        "cached_prompt_tokens": cached_prompt,
        "uncached_prompt_tokens": uncached_prompt,
        "completion_tokens": completion,
        "total_llm_tokens": prompt_total + completion,
        "uncached_llm_tokens": uncached_prompt + completion,
        "model_call_count": calls,
        "model_duration_ms": duration_ms,
        "model_duration_ms_per_call": round(duration_ms / calls, 1) if calls else 0,
        "prompt_cache_hit_ratio": round(cached_prompt / prompt_total, 4) if prompt_total else 0,
        "usage_source": source,
    }


def _evidence_lifecycle_counts(
    events: tuple[AgentEvent, ...],
    evidence_refs: tuple[Any, ...],
) -> dict[str, int]:
    """Count the evidence stages that are derivable at this level.

    ``observed`` is the raw target-bound reference set the Tool Runtime produced;
    ``judged`` is how many Evidence Judge decisions exist; ``accepted`` is how many
    distinct references passed that gate.  These are stages of one pipeline, not
    competing totals -- publishing only ``observed`` is what made one page's "8"
    look like a contradiction next to another page's "3" instead of two stages of
    the same run.
    """

    judgements: list[dict[str, Any]] = []
    for event in events:
        payload = event.payload if isinstance(getattr(event, "payload", None), dict) else {}
        for judgement in payload.get("evidence_judgements") or ():
            if isinstance(judgement, dict):
                judgements.append(judgement)
    # Reuse the exact acceptance gate rather than a parallel rule: the level set
    # is taken from the judgements themselves so the filter is the same one the
    # Host stage applies.
    levels = tuple(
        sorted(
            {
                str(judgement.get("level") or judgement.get("evidence_level") or "").strip().lower()
                for judgement in judgements
                if str(judgement.get("level") or judgement.get("evidence_level") or "").strip()
            }
        )
    )
    accepted_leveled = tuple(
        _dedupe_preserve_order(
            [
                ref
                for judgement in judgements
                if str(
                    judgement.get("level")
                    or judgement.get("evidence_level")
                    or ""
                ).strip().lower()
                in levels
                and _judgement_is_observation_evidence(judgement)
                and str(
                    judgement.get("status") or judgement.get("decision") or ""
                ).strip().lower()
                in {"accepted", "supported", "valid", "completed", "verified", "proven"}
                for ref in _evidence_judgement_refs(judgement)
                if ref
            ]
        )
    ) if levels else ()
    # An Evidence Judge decision that accepts a real reference *is* an accepted
    # piece of evidence even when the model omitted the Host proof level (r10:
    # 19 accepted judgements, level missing on all of them, so the strict
    # level-bearing gate reported 0 and the whole evidence chain looked empty).
    # The level-bearing subset stays visible as its own figure.
    accepted_statuses = {"accepted", "supported", "valid", "completed", "verified", "proven"}
    accepted_any = _dedupe_preserve_order(
        [
            ref
            for judgement in judgements
            if _judgement_is_observation_evidence(judgement)
            and str(judgement.get("status") or judgement.get("decision") or "").strip().lower()
            in accepted_statuses
            for ref in _evidence_judgement_refs(judgement)
            if ref
        ]
    )
    return {
        "observed": len(tuple(evidence_refs)),
        "judged": len(judgements),
        "accepted": len(accepted_any),
        "accepted_leveled": len(accepted_leveled),
    }


def _evidence_stage_count(refs: Iterable[Any], stage: str) -> int:
    """Count evidence refs belonging to one ``EvidenceStage``.

    Every ``EvidenceReference`` already carries its stage, and Stage 1 (web
    asset) evidence is a different measurement from Stage 2 (host pentest)
    evidence.  Publishing only a single engagement-level total is what made the
    counts look contradictory across pages: an engagement total, a host-run total
    and a workspace-fact count are not the same quantity.
    """

    wanted = str(stage or "").strip().lower()
    if not wanted:
        return 0
    total = 0
    for ref in refs:
        value = getattr(ref, "stage", "")
        value = getattr(value, "value", value)
        if str(value or "").strip().lower() == wanted:
            total += 1
    return total


def _evidence_judgement_ref(judgement: Mapping[str, Any]) -> str:
    """The evidence id cited by a judgement, using the shared contract keys."""

    return evidence_judgement_ref(judgement)


def _evidence_judgement_refs(judgement: Mapping[str, Any]) -> tuple[str, ...]:
    """All target evidence ids cited by one judgement."""

    refs = [
        str(item or "").strip()
        for item in (judgement.get("evidence_refs") or ())
        if str(item or "").strip()
    ]
    singular = _evidence_judgement_ref(judgement)
    if singular:
        refs.append(singular)
    return tuple(_dedupe_preserve_order(refs))


def _judgement_is_observation_evidence(judgement: Mapping[str, Any]) -> bool:
    """True when a judgement adjudicates target-bound evidence.

    ``information_source`` is optional in the model's contract: when it is absent
    the judgement is about the observation stream (knowledge citations mark
    themselves explicitly), so absence must not disqualify it.
    """

    source = str(judgement.get("information_source") or "").strip().lower()
    # `target_evidence` was written by the r52 Host adapter before it was
    # aligned to the canonical vocabulary.  Treat it as an observation alias so
    # historical accepted evidence is not silently erased from metrics.
    return source in {"", "observation", "target_evidence"}


def _dedupe_preserve_order(values: Iterable[object]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for raw in values:
        value = str(raw).strip()
        if not value or value in seen:
            continue
        seen.add(value)
        ordered.append(value)
    return tuple(ordered)


_flow_state_cache: dict[str, tuple[float, str, FlowStateResponse]] = {}


_flow_state_cache_lock = threading.Lock()


_FLOW_STATE_CACHE_MAX_AGE_SECONDS = 60.0


_STATEFUL_EVENT_PREFIXES = (
    "assets.",
    "web_surface.",
    "passive_discovery.",
    "host_run.",
    "web_assessment",
    "engagement.",
    "scope.",
    "operator_intake",
    "stage1",
    "flow_state",
    "report.",
    "conversation.",
    "agent_runtime.task_created",
    "agent_runtime.task_leased",
    "agent_runtime.task_heartbeat",
    "agent_runtime.task_updated",
    "agent_runtime.task_released",
    "agent_runtime.host_stage_",
    "agent_runtime.session_",
    # Worker-pool pause/resume is state-changing: it directly projects the
    # session status (paused engagement => paused session) and is written by
    # the budget gate, the operator pause/resume control and engagement
    # creation.  Without it in the signature, a cached runtime snapshot taken
    # while the pool was still paused is served for the whole cache TTL after
    # the operator resumes, so the task centre and the session disagree.
    "agent_runtime.worker_pool",
    "action_request.",
    "agent_framework.graph_run",
)


_TOOL_CALL_EVENT_TYPES = frozenset(
    {
        "agent_runtime.tool_call_completed",
        "agent_runtime.tool_call_failed",
        "external_mcp.tool_call_completed",
        "external_mcp.tool_call_failed",
    }
)


def _stateful_event_signature(events: tuple[AgentEvent, ...] | list[AgentEvent]) -> str:
    """Hash only state-changing events so model/tool churn does not bust caches.

    Tool-call *events* are deliberately not part of the 80-entry stateful window
    (they are the chattiest events in a run and would evict the scope/asset
    changes the window exists for), but the tool-call **count** is published as a
    metric and is enforced as a budget gate.  Freezing it at the first build made
    ``flow-state`` report ``tool_call_count=0`` after hundreds of calls, so the
    count joins the signature as its own term.
    """

    parts: list[str] = []
    tool_calls = 0
    latest_task_mutation_id = ""
    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        if event_type.startswith(_STATEFUL_EVENT_PREFIXES):
            parts.append(f"{getattr(event, 'event_id', '')}:{event_type}")
            if event_type.startswith("agent_runtime.task_"):
                latest_task_mutation_id = str(getattr(event, "event_id", "") or "")
        if event_type in _TOOL_CALL_EVENT_TYPES:
            tool_calls += 1
    payload = (
        f"tools={tool_calls}|task={latest_task_mutation_id}|"
        + "|".join(parts[-80:])
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def _cached_flow_state(engagement_id: str, signature: str, now: float) -> FlowStateResponse | None:
    with _flow_state_cache_lock:
        cached = _flow_state_cache.get(engagement_id)
        if cached is not None and cached[1] == signature and now - cached[0] <= _FLOW_STATE_CACHE_MAX_AGE_SECONDS:
            return cached[2]
    return None


def _store_flow_state_cache(engagement_id: str, signature: str, result: FlowStateResponse) -> None:
    with _flow_state_cache_lock:
        _flow_state_cache[engagement_id] = (time.monotonic(), signature, result)
        if len(_flow_state_cache) > 64:
            for key in list(_flow_state_cache)[:32]:
                _flow_state_cache.pop(key, None)


def _latest_graph_run_status(events: tuple[AgentEvent, ...]) -> str:
    """The status of the last graph generation this engagement recorded ("" if none).

    The daemon's job is to stop advancing a run that has nothing left to advance, and the
    graph's own terminal role is the one place that knows.  Read from the stream the
    engagement list already loads, so the daemon gets the answer without a second source.
    """

    for event in reversed(tuple(events or ())):
        if getattr(event, "event_type", "") != "agent_framework.graph_run":
            continue
        payload = getattr(event, "payload", None)
        status = str((payload or {}).get("status") or "").strip()
        if status:
            return status
    return ""


def _tool_call_count_from_events(events: tuple[AgentEvent, ...]) -> int:
    """Count each logical tool call once across cumulative Host snapshots."""

    count = sum(
        1
        for event in events
        if str(getattr(event, "event_type", "") or "")
        == "agent_runtime.tool_call_started"
    )
    seen: set[str] = set()
    for event in events:
        if str(getattr(event, "event_type", "") or "") != (
            "host.tool_batch.completed"
        ):
            continue
        payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        for index, row in enumerate(payload.get("recent_results") or ()):
            if not isinstance(row, Mapping):
                continue
            identity = (
                str(row.get("call_id") or "").strip()
                or str(row.get("envelope_id") or "").strip()
                or f"{getattr(event, 'event_id', '')}:{index}"
            )
            if identity in seen:
                continue
            seen.add(identity)
            count += 1
    return count


def _build_flow_state(
    engagement_id: str,
    *,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    model_provider: ModelProviderStatus | None,
    events: tuple[AgentEvent, ...] = (),
    evidence_events: tuple[AgentEvent, ...] = (),
    usage_ledger: tuple[ModelUsageRecord, ...] = (),
) -> FlowStateResponse:
    # The model provider is an input to the flow metrics: background/probe
    # paths build flow with ``None`` (showing "invalid"), while report and
    # readiness paths resolve the real provider.  Include it in the cache key
    # so one path can never serve another path's model identity.
    provider = getattr(model_provider, "provider", "") or ""
    model = getattr(model_provider, "model", "") or ""
    model_signature = f"{provider}/{model}" if provider or model else "none"
    signature = (
        f"{_stateful_event_signature(events)}:"
        f"{_stateful_event_signature(evidence_events)}:{model_signature}"
    )
    cached = _cached_flow_state(engagement_id, signature, time.monotonic())
    if cached is not None:
        return cached
    candidate_assets = tuple(asset for asset in assets if asset.status.value == "candidate")
    approved_assets = tuple(asset for asset in assets if asset.status.value == "approved")
    rejected_assets = tuple(asset for asset in assets if asset.status.value == "rejected")
    assessed_ids = set(assessment.asset_ids) if assessment else set()
    attempted_ids = set(assessment.attempted_asset_ids) if assessment else set()
    approved_assessed = stage2_ready_assets(approved_assets, assessment)
    approved_unassessed = stage2_web_coverage_missing_assets(approved_assets, assessment)
    approved_unmeasured = tuple(
        asset
        for asset in approved_assets
        if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
        and asset.asset_id not in assessed_ids
        and asset.asset_id not in attempted_ids
    )
    prepared_runs = tuple(run for run in host_runs if run.status.value == "prepared")
    running_runs = tuple(run for run in host_runs if run.status.value == "running")
    paused_runs = tuple(run for run in host_runs if run.status.value == "paused")
    succeeded_runs = tuple(run for run in host_runs if run.status.value == "succeeded")
    budget_exhausted_runs = tuple(
        run for run in host_runs if run.status.value == "budget_exhausted"
    )
    failed_runs = tuple(run for run in host_runs if run.status.value == "failed")
    cancelled_runs = tuple(run for run in host_runs if run.status.value == "cancelled")
    candidate_findings = assessment.candidate_findings if assessment else ()
    # Stage 1 and Stage 2 evidence are separate measurements, but they are both
    # *this engagement's* evidence and both have to be counted here.  Taking only
    # ``assessment.evidence_refs`` made ``evidence_host_pentest_count`` and the
    # judged/accepted lifecycle structurally blind to every Host reference:
    # measured on the 2026-09-16 r12 run, the host run had synced 14
    # ``stage=host_pentest`` references (and judged 40) while this projection
    # reported ``evidence_host_pentest_count=0`` and ``evidence_accepted_count=0``.
    evidence_refs = collect_evidence_refs(
        assessment_refs=assessment.evidence_refs if assessment else (),
        host_events=events,
    )
    model_configured = bool(model_provider.configured) if model_provider else False
    tool_call_count = _tool_call_count_from_events(events)

    blockers: list[str] = []
    if approved_unmeasured and not approved_assessed:
        # A code, not a sentence: the console owns the words, and the count it needs is already
        # in this projection (``approved_unassessed_asset_count``).  An English sentence here
        # travelled all the way to a Chinese screen.
        blockers.append("web_surface_assessment_pending")
    latest_host_run_status = _latest_host_run_status(host_runs)
    if latest_host_run_status == "failed":
        blockers.append("host_runtime_failed")
    elif latest_host_run_status == "cancelled":
        blockers.append("host_runtime_cancelled")
    elif latest_host_run_status == "budget_exhausted":
        blockers.append("host_runtime_budget_exhausted")
    current_phase = _current_flow_phase(
        assets=assets,
        candidate_assets=candidate_assets,
        approved_assets=approved_assets,
        approved_assessed=approved_assessed,
        approved_unmeasured=approved_unmeasured,
        assessment=assessment,
        host_runs=host_runs,
        prepared_runs=prepared_runs,
        running_runs=running_runs,
        events=events,
    )
    recommended_actions = _flow_recommendations(
        assets=assets,
        candidate_assets=candidate_assets,
        approved_assets=approved_assets,
        approved_assessed=approved_assessed,
        approved_unmeasured=approved_unmeasured,
        assessment=assessment,
        host_runs=host_runs,
        prepared_runs=prepared_runs,
        running_runs=running_runs,
        model_configured=model_configured,
        current_phase=current_phase,
    )
    handoff_released = current_phase in {
        "stage2_handoff",
        "host_run_start",
        "host_pentest_running",
        "host_run_review",
    }
    direct_ready_assets = tuple(
        asset for asset in approved_assets if is_direct_host_stage2_asset(asset)
    )
    handoff_ready_asset_ids = tuple(
        dict.fromkeys(
            (
                *(asset.asset_id for asset in approved_assessed if handoff_released),
                *(asset.asset_id for asset in direct_ready_assets),
            )
        )
    )
    web_assets = tuple(
        asset
        for asset in approved_assets
        if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
    )
    coverage_counts = {
        "live": 0,
        "waf_blocked": 0,
        "no_response": 0,
        "uncovered": 0,
        "assessed": 0,
        "probing": 0,
    }
    for asset in web_assets:
        status = asset.web_coverage or ("assessed" if asset.asset_id in assessed_ids else "uncovered")
        if status not in coverage_counts:
            status = "uncovered"
        coverage_counts[status] += 1
    discovery_warnings: list[str] = []
    for event in reversed(tuple(events)[-200:]):
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "passive_discovery.bootstrap_completed":
            raw_warnings = payload.get("warnings")
            if isinstance(raw_warnings, list):
                discovery_warnings.extend(str(item) for item in raw_warnings[:5])
            break
        if event.event_type in {
            "passive_discovery.bootstrap_failed",
            "web_surface.bootstrap_failed",
            "web_surface.bootstrap_chunk_failed",
        }:
            error = str(payload.get("error") or "")
            if error:
                discovery_warnings.append(f"{event.event_type}: {error}")
            break
    if usage_ledger:
        total_llm_tokens, uncached_llm_tokens, estimated_cost_usd = _llm_usage_from_ledger(usage_ledger)
    else:
        total_llm_tokens, uncached_llm_tokens = _llm_token_usage_from_events(events)
        estimated_cost_usd = _llm_cost_usd_from_events(events)
    _usage_breakdown = _llm_usage_breakdown(events, usage_ledger)
    lifecycle_event_index = {
        event.event_id: event for event in (*events, *evidence_events)
    }
    _evidence_lifecycle = _evidence_lifecycle_counts(
        tuple(lifecycle_event_index.values()),
        evidence_refs,
    )
    result = FlowStateResponse(
        engagement_id=engagement_id,
        current_phase=current_phase,
        ready_for_handoff=bool(handoff_ready_asset_ids) and not host_runs,
        handoff_ready_asset_ids=handoff_ready_asset_ids,
        selected_target_routes=tuple(
            SelectedTargetRoute(**row)
            for row in _latest_selected_target_routes(
                events, labels={asset.asset_id: asset.value for asset in assets}
            )
        ),
        web_coverage_missing_asset_ids=tuple(asset.asset_id for asset in approved_unassessed),
        blockers=tuple(blockers),
        recommended_actions=tuple(recommended_actions),
        metrics={
            "asset_count": len(assets),
            "candidate_asset_count": len(candidate_assets),
            "approved_asset_count": len(approved_assets),
            "rejected_asset_count": len(rejected_assets),
            "assessed_asset_count": len(assessed_ids),
            "handoff_ready_asset_count": len(handoff_ready_asset_ids),
            "approved_unassessed_asset_count": len(approved_unassessed),
            "candidate_finding_count": len(candidate_findings),
            "evidence_ref_count": len(evidence_refs),
            # Stage 1 and Stage 2 evidence are separate measurements; a single
            # engagement-level total reads as a contradiction next to the host-run
            # and workspace-fact counts, so publish the split explicitly.
            "evidence_web_asset_count": _evidence_stage_count(evidence_refs, "web_asset"),
            "evidence_host_pentest_count": _evidence_stage_count(evidence_refs, "host_pentest"),
            # Lifecycle, not a second opinion on the same number: observed is what
            # the tool runtime produced, judged is how many examiner decisions
            # exist, accepted is how many references cleared that gate.
            "evidence_observed_count": _evidence_lifecycle["observed"],
            "evidence_judged_count": _evidence_lifecycle["judged"],
            "evidence_accepted_count": _evidence_lifecycle["accepted"],
            # Strict subset: accepted references that also carried a Host proof
            # level (l3/l4/l5/command).  Kept separate so neither number can be
            # mistaken for the other.
            "evidence_accepted_leveled_count": _evidence_lifecycle.get("accepted_leveled", 0),
            "host_run_count": len(host_runs),
            # The graph's own last word, straight from the event stream: a run can be
            # terminal without ever entering the disposal lane, and the daemon reads this
            # to stop advancing a run that has nothing left to advance (C68).
            "latest_graph_run_status": _latest_graph_run_status(events),
            "prepared_host_run_count": len(prepared_runs),
            "running_host_run_count": len(running_runs),
            "paused_host_run_count": len(paused_runs),
            "completed_host_run_count": len(succeeded_runs),
            "budget_exhausted_host_run_count": len(budget_exhausted_runs),
            "failed_host_run_count": len(failed_runs),
            "cancelled_host_run_count": len(cancelled_runs),
            "terminal_host_run_count": (
                len(succeeded_runs)
                + len(budget_exhausted_runs)
                + len(failed_runs)
                + len(cancelled_runs)
            ),
            "total_llm_tokens": total_llm_tokens,
            "uncached_llm_tokens": uncached_llm_tokens,
            # Components + source for the two figures above, so a reader can
            # reconcile them without re-deriving the arithmetic (see
            # _llm_usage_breakdown).
            "prompt_tokens": _usage_breakdown["prompt_tokens"],
            "cached_prompt_tokens": _usage_breakdown["cached_prompt_tokens"],
            "uncached_prompt_tokens": _usage_breakdown["uncached_prompt_tokens"],
            "completion_tokens": _usage_breakdown["completion_tokens"],
            "usage_source": _usage_breakdown["usage_source"],
            "estimated_cost_usd": estimated_cost_usd,
            # A hit *ratio* is a diagnostic, not the objective.  It can improve
            # while a run gets more expensive (a slimmer prompt raises the ratio
            # and can still cost more per finding), so publish the absolute
            # per-call figures next to it instead of leaving the ratio to be read
            # as "cost went down".
            # Completion count from the same reconciliation as the token
            # figures: with no ledger the event stream is the source, and a
            # hard-coded ``len(usage_ledger)`` reported 0 completed calls for a
            # run that had already made 80 of them.
            "model_call_count": _usage_breakdown["model_call_count"],
            "model_duration_ms": _usage_breakdown["model_duration_ms"],
            "model_duration_ms_per_call": _usage_breakdown["model_duration_ms_per_call"],
            "prompt_cache_hit_ratio": _usage_breakdown["prompt_cache_hit_ratio"],
            # Tool calls are counted per engagement: Stage 1's tools are invoked
            # by the derived worker tasks, so a per-run-agent counter never sees
            # them.  The engagement-level tool budget reads this number.
            "tool_call_count": tool_call_count,
            "uncached_llm_tokens_per_call": (
                round(uncached_llm_tokens / _usage_breakdown["model_call_count"], 1)
                if _usage_breakdown["model_call_count"]
                else 0
            ),
            "cost_usd_per_model_call": (
                round(estimated_cost_usd / _usage_breakdown["model_call_count"], 6)
                if _usage_breakdown["model_call_count"]
                else 0
            ),
            "model_provider_configured": model_configured,
            "model_provider": model_provider.provider if model_provider else "invalid",
            "model": model_provider.model if model_provider else "invalid",
        },
        web_coverage=coverage_counts,
        web_coverage_summary=(
            f"live {coverage_counts['live']} / no_response {coverage_counts['no_response']} / "
            f"waf_blocked {coverage_counts['waf_blocked']} / uncovered {coverage_counts['uncovered']} / "
            f"probing {coverage_counts['probing']}"
        ),
        discovery_warnings=tuple(discovery_warnings),
        steps=tuple(
            _flow_steps(
                assets=assets,
                candidate_assets=candidate_assets,
                approved_assets=approved_assets,
                approved_assessed=approved_assessed,
                approved_unassessed=approved_unassessed,
                approved_unmeasured=approved_unmeasured,
                assessment=assessment,
                candidate_findings=candidate_findings,
                host_runs=host_runs,
                prepared_runs=prepared_runs,
                running_runs=running_runs,
                succeeded_runs=succeeded_runs,
                budget_exhausted_runs=budget_exhausted_runs,
                failed_runs=failed_runs,
                cancelled_runs=cancelled_runs,
                current_phase=current_phase,
            )
        ),
    )
    _store_flow_state_cache(engagement_id, signature, result)
    return result


def _current_flow_phase(
    *,
    assets: tuple[Asset, ...],
    candidate_assets: tuple[Asset, ...],
    approved_assets: tuple[Asset, ...],
    approved_assessed: tuple[Asset, ...],
    approved_unmeasured: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    prepared_runs: tuple[HostRunRecord, ...],
    running_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...] = (),
) -> str:
    latest_host_run_status = _latest_host_run_status(host_runs)
    if latest_host_run_status == "running" or (not host_runs and running_runs):
        return "host_pentest_running"
    if latest_host_run_status in {"prepared", "queued"} or (
        not host_runs and prepared_runs
    ):
        return "host_run_start"
    if host_runs:
        return "host_run_review"
    if candidate_assets:
        if events:
            ownership_status = graph_worker_generation_status(
                events,
                worker_kind="dns_ownership",
                target_asset_ids=tuple(
                    dict.fromkeys(asset.asset_id for asset in (*candidate_assets, *approved_assets))
                ),
            )
            if ownership_status in {"active", "failed"} and not _flow_has_gate(events, "asset_approval"):
                return "asset_discovery"
        return "asset_review"
    if _flow_survey_is_open(
        approved_assessed=approved_assessed,
        approved_unmeasured=approved_unmeasured,
    ):
        return "web_surface_assessment"
    stage1_worker_status = graph_worker_generation_status(
        events,
        worker_kind="web_surface",
        target_asset_ids=tuple(
            str(getattr(asset, "asset_id", "") or "")
            for asset in approved_assets
        ),
    )
    if approved_assets and stage1_worker_status == "active":
        # An assessment row can be written mid-turn, before its owning Stage 1
        # task reaches a terminal lease state.  Domain facts alone therefore are
        # not evidence that the first session has finished; the generation's
        # task ledger is.
        return "web_surface_assessment"
    if approved_assessed:
        return "stage2_handoff"
    if approved_assets and assessment is None:
        # Only stay on discovery while a discovery generation is actually
        # materialized and still running.  A manual/API approval (or a fresh
        # seed before the scheduler tick) has no discovery tasks at all
        # ("missing"), and must advance to Web surface probing instead of
        # stalling at asset_discovery forever.
        if _stage1_discovery_generation_status(events) == "active":
            return "asset_discovery"
        return "web_surface_assessment"
    if approved_assets and assessment is not None:
        return "web_surface_coverage"
    if assets:
        return "asset_review"
    return "asset_discovery"


def _latest_host_run_status(host_runs: tuple[HostRunRecord, ...]) -> str:
    """Read workflow phase from the newest Host run, not stale history.

    Retries and diagnostic forks leave older rows in the engagement.  Taking
    any historical ``running`` row made a later terminal run project as still
    active forever (r55 had a terminal budget-exhausted fork plus an earlier
    abandoned running row).
    """

    if not host_runs:
        return ""
    latest = max(
        host_runs,
        key=lambda run: (
            str(getattr(run, "created_at", "") or ""),
            str(getattr(run, "updated_at", "") or ""),
            str(getattr(run, "run_id", "") or ""),
        ),
    )
    status = getattr(latest, "status", "")
    return str(getattr(status, "value", status) or "")


def _flow_has_gate(events: tuple[AgentEvent, ...], gate_type: str) -> bool:
    for event in events:
        if event.event_type != "action_request.created":
            continue
        action_request = event.payload.get("action_request")
        if isinstance(action_request, dict) and str(action_request.get("gate_type") or "") == gate_type:
            return True
    return False


def _flow_survey_is_open(
    *,
    approved_assessed: tuple[Asset, ...],
    approved_unmeasured: tuple[Asset, ...],
) -> bool:
    """Whether the survey still owes the operator its first measured asset.

    One definition of "the survey is finished", and it is the same fact
    ``ready_for_handoff`` and the ``web_surface_assessment_pending`` blocker are
    built from: at least one approved asset has a measurement.  It replaces the
    ``stage1.summary`` event as the anchor.  That event belonged to the two-stage
    methodology graph, whose builder no longer exists in the product, so on a
    live run the anchor could only ever read "not finished" -- which is what made
    the phase after it, ``stage2_handoff``, unreachable for every Web-led
    engagement (measured 2026-09-21: 27 engagements, 0 of them read it, and 3 sat
    on ``web_surface_assessment`` with nothing left to survey).

    Partial coverage is not "open": the operator can hand off the assets that are
    measured while the coverage readings name the rest, which is exactly what
    ``ready_for_handoff`` already allows.
    """

    return bool(approved_unmeasured) and not approved_assessed


def _latest_selected_target_routes(
    events: tuple[AgentEvent, ...],
    *,
    labels: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], ...]:
    """The last target-selection decision's batch: each target, its lane, and its reason.

    Read from the recorded decision (the record has carried ``routes`` since C42), never
    re-derived: "which target, into which lane, because of which reading" is what the operator
    needs to see before a hand-off, and it is also what makes the decision auditable
    afterwards.  A selection recorded before ``routes`` existed still names its targets, with
    an empty lane and reason -- a named gap rather than silence.
    """

    for event in reversed(events):
        if str(getattr(event, "event_type", "")) != "targets.selected":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        rows: list[dict[str, str]] = []
        for route in payload.get("routes") or ():
            if not isinstance(route, dict):
                continue
            asset_id = str(route.get("asset_id") or "").strip()
            if not asset_id:
                continue
            rows.append(
                {
                    "asset_id": asset_id,
                    "label": str((labels or {}).get(asset_id) or ""),
                    "lane": str(route.get("lane") or "").strip(),
                    "reason": str(route.get("reason") or "").strip(),
                }
            )
        if rows:
            return tuple(rows)
        return tuple(
            {
                "asset_id": str(asset_id),
                "label": str((labels or {}).get(str(asset_id)) or ""),
                "lane": "",
                "reason": str(payload.get("reason") or "").strip(),
            }
            for asset_id in (payload.get("asset_ids") or ())
            if str(asset_id).strip()
        )
    return ()


def _flow_recommendations(
    *,
    assets: tuple[Asset, ...],
    candidate_assets: tuple[Asset, ...],
    approved_assets: tuple[Asset, ...],
    approved_assessed: tuple[Asset, ...],
    approved_unmeasured: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    prepared_runs: tuple[HostRunRecord, ...],
    running_runs: tuple[HostRunRecord, ...],
    model_configured: bool,
    current_phase: str = "",
) -> list[str]:
    recommendations: list[str] = []
    if not assets:
        recommendations.append("run_passive_discovery_or_ingest_candidates")
    if candidate_assets and current_phase == "asset_discovery":
        recommendations.append("wait_for_passive_discovery")
    elif candidate_assets:
        recommendations.append("review_candidate_assets")
    if approved_unmeasured:
        recommendations.append("probe_unmeasured_assets")
    if assessment and assessment.candidate_findings:
        recommendations.append("review_web_candidates_and_choose_skills")
    if approved_assessed and not host_runs and current_phase == "stage2_handoff":
        recommendations.append("preview_handoff_and_prepare_host_runs")
    if any(is_direct_host_stage2_asset(asset) for asset in approved_assets) and not host_runs:
        recommendations.append("prepare_direct_host_run")
    if prepared_runs:
        recommendations.append("keep_prepared_host_missions")
    if running_runs:
        recommendations.append("monitor_host_runs")
    if any(
        str(getattr(run.status, "value", run.status) or "") == "failed"
        for run in host_runs
    ):
        recommendations.append("inspect_failed_host_run")
    if approved_assets and not model_configured:
        recommendations.append("configure_model_provider")
    return recommendations


def _flow_steps(
    *,
    assets: tuple[Asset, ...],
    candidate_assets: tuple[Asset, ...],
    approved_assets: tuple[Asset, ...],
    approved_assessed: tuple[Asset, ...],
    approved_unassessed: tuple[Asset, ...],
    approved_unmeasured: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    candidate_findings: tuple[CandidateFinding, ...],
    host_runs: tuple[HostRunRecord, ...],
    prepared_runs: tuple[HostRunRecord, ...],
    running_runs: tuple[HostRunRecord, ...],
    succeeded_runs: tuple[HostRunRecord, ...],
    budget_exhausted_runs: tuple[HostRunRecord, ...],
    failed_runs: tuple[HostRunRecord, ...],
    cancelled_runs: tuple[HostRunRecord, ...],
    current_phase: str = "",
) -> list[FlowStateStep]:
    past_stage1 = current_phase in {
        "stage2_handoff",
        "host_run_start",
        "host_pentest_running",
        "host_run_review",
    }
    approved_web_assets = tuple(
        asset for asset in approved_assets if not is_direct_host_stage2_asset(asset)
    )
    direct_ready_assets = tuple(
        asset for asset in approved_assets if is_direct_host_stage2_asset(asset)
    )
    return [
        FlowStateStep(
            step_id="engagement_scope",
            title="Engagement scope",
            status="done",
            detail="Immutable ScopePolicySnapshot exists for this engagement.",
        ),
        FlowStateStep(
            step_id="asset_discovery",
            title="Asset discovery",
            status="active" if current_phase == "asset_discovery" else ("done" if assets else "active"),
            detail=f"{len(assets)} normalized asset(s) are currently known.",
            action_label=None if assets else "Run passive discovery",
        ),
        FlowStateStep(
            step_id="asset_review",
            title="Discovered asset review",
            status=(
                "active"
                if current_phase == "asset_review"
                else (
                    "done"
                    if (approved_assets and not candidate_assets) or (approved_assets and past_stage1)
                    else "pending"
                )
            ),
            detail=f"{len(approved_assets)} approved, {len(candidate_assets)} candidate, {len(approved_unassessed)} approved Web/domain asset(s) awaiting Web coverage.",
            action_label="Approve/reject selected assets" if candidate_assets and not past_stage1 else None,
        ),
        FlowStateStep(
            step_id="web_surface",
            title="Web surface assessment",
            status=(
                "done"
                if not approved_web_assets
                else "done"
                if assessment and not approved_unmeasured
                else ("active" if approved_web_assets else "pending")
            ),
            detail=(
                "No Web/domain assets; direct IP/service assets enter Host directly."
                if not approved_web_assets
                else (
                    f"{len(assessment.asset_ids) if assessment else 0} asset(s) covered by latest Web assessment; "
                    f"{len(approved_unmeasured)} approved Web/domain asset(s) not measured yet; "
                    f"{max(0, len(approved_unassessed) - len(approved_unmeasured))} measured without live response "
                    "(not handoff-ready). Direct IP/service assets may continue via Host review."
                )
            ),
            action_label=(
                "Run web surface probe"
                if approved_web_assets and (approved_unmeasured or (approved_web_assets and assessment is None))
                else None
            ),
        ),
        FlowStateStep(
            step_id="web_candidates",
            title="Web security candidates",
            status="done" if candidate_findings or past_stage1 else ("ready" if assessment else "pending"),
            detail=f"{len(candidate_findings)} non-destructive candidate finding(s) are available for review.",
            action_label="Review Web Security Candidates" if assessment else None,
        ),
        FlowStateStep(
            step_id="stage1_summary",
            title="Stage 1 coverage and evidence summary",
            status=(
                "done"
                if current_phase in {"stage2_handoff", "host_run_start", "host_pentest_running", "host_run_review"}
                else ("active" if current_phase == "stage1_summary" else ("ready" if assessment else "pending"))
            ),
            detail=(
                f"{len(candidate_findings)} candidate finding(s), "
                f"{len(approved_assessed)} handoff-ready target(s), and "
                f"{len(approved_unmeasured)} unmeasured Web asset(s); "
                f"{max(0, len(approved_unassessed) - len(approved_unmeasured))} measured without live response."
            ),
            action_label="Review Stage 1 summary" if assessment else None,
        ),
        FlowStateStep(
            step_id="stage2_handoff",
            title="Stage 2 handoff",
            status=(
                "done"
                if host_runs
                else (
                    "ready"
                    if current_phase == "stage2_handoff" or direct_ready_assets
                    else ("blocked" if approved_assets else "pending")
                )
            ),
            detail=(
                f"{len(approved_assessed)} Stage2-ready approved asset(s) "
                f"({len(direct_ready_assets)} direct IP/service) can enter Host Pentest handoff."
            ),
            action_label="Preview handoff / Prepare Host run" if approved_assessed and not host_runs else None,
        ),
        FlowStateStep(
            step_id="host_runs",
            title="Host Agent runs",
            status=(
                "active"
                if running_runs
                else "blocked"
                if failed_runs or budget_exhausted_runs
                else "ready"
                if prepared_runs
                else "done"
                if host_runs
                and not running_runs
                and not prepared_runs
                and len(succeeded_runs) + len(cancelled_runs) == len(host_runs)
                else "pending"
            ),
            detail=(
                f"{len(host_runs)} Host run(s): {len(prepared_runs)} prepared, "
                f"{len(running_runs)} running, {len(succeeded_runs)} succeeded, "
                f"{len(budget_exhausted_runs)} budget exhausted, "
                f"{len(failed_runs)} failed, {len(cancelled_runs)} cancelled."
            ),
            action_label=(
                "Inspect failed Host run"
                if failed_runs
                else "Inspect incomplete Host run"
                if budget_exhausted_runs
                else "Host runtime is scheduling"
                if prepared_runs
                else None
            ),
        ),
    ]


__all__ = [
    "_FLOW_STATE_CACHE_MAX_AGE_SECONDS",
    "_STATEFUL_EVENT_PREFIXES",
    "_TOOL_CALL_EVENT_TYPES",
    "_build_flow_state",
    "_cached_flow_state",
    "_current_flow_phase",
    "_dedupe_preserve_order",
    "_evidence_judgement_ref",
    "_evidence_judgement_refs",
    "_evidence_lifecycle_counts",
    "_evidence_stage_count",
    "_flow_has_gate",
    "_flow_recommendations",
    "_flow_state_cache",
    "_flow_state_cache_lock",
    "_flow_steps",
    "_flow_survey_is_open",
    "_judgement_is_observation_evidence",
    "_latest_graph_run_status",
    "_latest_host_run_status",
    "_latest_selected_target_routes",
    "_llm_cost_usd_from_events",
    "_llm_token_usage_from_events",
    "_llm_usage_breakdown",
    "_llm_usage_from_ledger",
    "_stateful_event_signature",
    "_store_flow_state_cache",
    "_tool_call_count_from_events",
]
