"""Bounded target-session projection for the Host cockpit."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_control_plane.judgement_ledger import (
    JudgementLedger,
    JudgementRecord,
    ledger_for_events_cached,
)
from netsec_control_plane.host_phase import project_host_event_phase
from .host_target_session import latest_host_target_state
from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger
from netsec_legacy_v2_runtime.host_target_loop import (
    HostTargetLoopState,
    _synchronize_coverage_guidance,
    settlement_reading,
)


def host_target_channel_entries_for_engagement(
    store: Any,
    engagement_id: str,
    *,
    mission_id: str = "",
) -> tuple[Any, ...]:
    """Read-only channel rows derived from persistent Host target states."""

    from netsec_control_plane.channel_journal import host_target_channel_entries

    entries: list[Any] = []
    for run in store.list_host_runs(engagement_id):
        run_mission_id = str(getattr(run, "mission_id", "") or "")
        if mission_id and run_mission_id != mission_id:
            continue
        run_id = str(getattr(run, "run_id", "") or "")
        if not run_id:
            continue
        raw_state = store.get_host_target_state(engagement_id, run_id)
        state: HostTargetLoopState | None = None
        if isinstance(raw_state, Mapping):
            try:
                state = HostTargetLoopState.model_validate(dict(raw_state))
            except Exception:  # noqa: BLE001 - projection is best effort
                state = None
        if state is None:
            state = latest_host_target_state(
                store.list_recent_events(
                    engagement_id,
                    limit=256,
                    event_type_prefix="host.",
                ),
                engagement_id=engagement_id,
                run_id=run_id,
            )
        if state is None:
            continue
        run_status = getattr(run, "status", "")
        run_status = str(getattr(run_status, "value", run_status) or "")
        entries.extend(
            host_target_channel_entries(
                state,
                host_run_id=run_id,
                run_status=run_status,
            )
        )
    return tuple(entries)


class HostTargetHypothesisProjection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hypothesis_id: str
    claim_class: str = ""
    statement: str = ""
    status: str = "proposed"
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class HostTargetObligationProjection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str
    claim_class: str = ""
    claim_kind: str = ""
    target: str = ""
    status: str = ""
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    missing: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = ""
    report_fields: dict[str, Any] = Field(default_factory=dict)


class HostTargetEvidenceProjection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    event_id: str = ""
    event_type: str = ""
    observed_at: str = ""
    tool_id: str = ""
    artifact_uri: str = ""


class HostTargetExperimentProjection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    task_id: str = ""
    status: str = ""
    summary: str = ""
    tool_call_count: int = 0
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    created_at: str = ""


class HostTargetSubagentProjection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str
    task_id: str = ""
    parent_task_id: str = ""
    name: str = ""
    status: str = ""
    objective: str = ""
    obligation_id: str = ""


class HostTargetLoadedSkillProjection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    path: str = ""
    summary: str = ""
    loaded_at_turn: int = 0


class HostTargetBudgetProjection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_calls: int = 0
    tool_calls: int = 0
    prompt_tokens: int = 0
    cached_prompt_tokens: int = 0
    uncached_prompt_tokens: int = 0
    completion_tokens: int = 0
    cache_hit_rate: float = 0.0
    cost_usd: float = 0.0


class HostTargetSessionProjection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.host_target_session_projection/1"] = (
        "netsec.host_target_session_projection/1"
    )
    engagement_id: str
    host_run_id: str
    target: str = ""
    status: str = ""
    phase: str = ""
    risk_mode: str = ""
    scope_snapshot_id: str = ""
    registered_obligation_count: int = 0
    accepted_finding_count: int = 0
    open_obligation_count: int = 0
    input_point_count: int = 0
    unreviewed_input_unit_count: int = 0
    discovered_endpoint_count: int = 0
    visited_endpoint_count: int = 0
    unvisited_endpoint_count: int = 0
    unresolved_coverage_requirement_count: int = 0
    evidence_triage_count: int = 0
    unresolved_surface_review_count: int = 0
    uncovered_candidate_input_count: int = 0
    unresolved_durable_mutation_count: int = 0
    settlement_complete: bool = False
    settlement_debt_count: int = 0
    evidence_count: int = 0
    loaded_skill_count: int = 0
    hypotheses: tuple[HostTargetHypothesisProjection, ...] = Field(default_factory=tuple)
    obligations: tuple[HostTargetObligationProjection, ...] = Field(default_factory=tuple)
    evidence: tuple[HostTargetEvidenceProjection, ...] = Field(default_factory=tuple)
    experiments: tuple[HostTargetExperimentProjection, ...] = Field(default_factory=tuple)
    subagents: tuple[HostTargetSubagentProjection, ...] = Field(default_factory=tuple)
    loaded_skills: tuple[HostTargetLoadedSkillProjection, ...] = Field(default_factory=tuple)
    budget: HostTargetBudgetProjection = Field(default_factory=HostTargetBudgetProjection)
    gaps: tuple[str, ...] = Field(default_factory=tuple)


def build_host_target_session_projection(
    engagement_id: str,
    host_run: Any,
    events: Sequence[Any],
    *,
    ledger: JudgementLedger | None = None,
    target_loop_state: Any | None = None,
) -> HostTargetSessionProjection:
    """Project one Host run from its event ledger without loading raw transcript."""

    run_id = str(getattr(host_run, "run_id", "") or "")
    target = _host_target(host_run)
    scope = getattr(getattr(host_run, "handoff", None), "scope_snapshot", None)
    scope_snapshot_id = str(getattr(scope, "snapshot_id", "") or "")
    risk_mode = str(
        getattr(getattr(host_run, "handoff", None), "risk_mode", "")
        or getattr(scope, "risk_mode", "")
        or ""
    )
    if hasattr(risk_mode, "value"):
        risk_mode = str(risk_mode.value)
    event_rows = tuple(events)
    loop_state = (
        HostTargetLoopState.model_validate(dict(target_loop_state))
        if isinstance(target_loop_state, Mapping)
        else target_loop_state
        if isinstance(target_loop_state, HostTargetLoopState)
        else latest_host_target_state(
            event_rows,
            engagement_id=engagement_id,
            run_id=run_id,
        )
    )
    # A persisted target session is the canonical workboard.  The legacy
    # judgement ledger is only a bootstrap fallback for historical runs that
    # predate a recoverable target state.
    effective_ledger = (
        None
        if loop_state is not None
        else ledger or ledger_for_events_cached(engagement_id, event_rows)
    )
    obligations = _merge_target_state_obligations(
        (
            _host_obligations(effective_ledger, run_id=run_id)
            if effective_ledger is not None
            else ()
        ),
        loop_state,
    )
    accepted = [
        item
        for item in obligations
        if item.status == "accepted"
        and item.target
        and item.evidence_refs
        and item.claim_kind != "coverage"
        and item.claim_class != "target_review"
    ]
    open_obligations = [
        item
        for item in obligations
        if item.status
        not in {"accepted", "refuted", "inconclusive", "not_attempted"}
        or "needs_evidence" == item.status
    ]
    evidence = _merge_evidence(
        _evidence_timeline(event_rows, run_id=run_id),
        loop_state,
    )
    loaded_skills = _loaded_skills(loop_state)
    experiments = _experiments(event_rows, run_id=run_id)
    subagents = _subagents(event_rows, run_id=run_id)
    budget = _budget(
        event_rows,
        run_id=run_id,
        experiments=experiments,
        state=loop_state,
    )
    phase = (
        str(getattr(loop_state, "phase_label", "") or "").strip()
        if loop_state is not None
        else ""
    ) or project_host_event_phase(event_rows, run_id=run_id)
    gaps = tuple(
        dict.fromkeys(
            gap
            for item in obligations
            for gap in item.missing
            if gap
        )
    )[:24]
    coverage: Mapping[str, Any] = {}
    effective_loop_state = loop_state
    if loop_state is not None and isinstance(loop_state.coverage_gaps, Mapping):
        # Recompute the read-only frontier from typed input/applicability state.
        # Older checkpoints persisted raw context controls as "unreviewed" and
        # retained tool-output paths as endpoints; the cockpit must not display
        # those stale debts after the canonical classifier has learned better.
        effective_loop_state = loop_state.model_copy(deep=True)
        _synchronize_coverage_guidance(effective_loop_state)
        coverage = effective_loop_state.coverage_gaps
    input_point_count = int(
        coverage.get("input_point_count")
        or len(getattr(loop_state, "input_points", ()) or ())
    )
    discovered_endpoint_count = int(
        coverage.get("discovered_endpoint_count")
        or len(getattr(loop_state, "discovered_endpoints", ()) or ())
    )
    visited_endpoint_count = int(
        coverage.get("visited_endpoint_count")
        or len(set(getattr(loop_state, "visited_endpoints", ()) or ()))
    )
    settlement = (
        settlement_reading(effective_loop_state)
        if effective_loop_state is not None
        else {"complete": False, "debt_count": 0, "counts": {}}
    )
    canonical_ledger = (
        build_canonical_domain_ledger(effective_loop_state)
        if effective_loop_state is not None
        else None
    )
    canonical = (
        settlement.get("canonical_coverage")
        if isinstance(settlement.get("canonical_coverage"), Mapping)
        else {}
    )
    if canonical:
        input_point_count = int(canonical.get("input_point_count") or 0)
        discovered_endpoint_count = int(
            canonical.get("endpoint_discovered_count") or 0
        )
        visited_endpoint_count = int(
            canonical.get("endpoint_visited_count") or 0
        )
    return HostTargetSessionProjection(
        engagement_id=engagement_id,
        host_run_id=run_id,
        target=target,
        status=str(getattr(getattr(host_run, "status", ""), "value", getattr(host_run, "status", "")) or ""),
        phase=phase,
        risk_mode=risk_mode,
        scope_snapshot_id=scope_snapshot_id,
        registered_obligation_count=len(obligations),
        accepted_finding_count=(
            len(canonical_ledger.findings)
            if canonical_ledger is not None
            else len(accepted)
        ),
        open_obligation_count=(
            len(settlement.get("open_obligation_ids") or ())
            if canonical_ledger is not None
            else len(open_obligations)
        ),
        input_point_count=input_point_count,
        unreviewed_input_unit_count=(
            int(canonical.get("input_review_debt_count") or 0)
            if canonical
            else int(coverage.get("unreviewed_unit_count") or 0)
        ),
        discovered_endpoint_count=discovered_endpoint_count,
        visited_endpoint_count=visited_endpoint_count,
        unvisited_endpoint_count=(
            int(canonical.get("endpoint_unvisited_count") or 0)
            if canonical
            else int(
                coverage.get("unvisited_endpoint_count")
                or max(0, discovered_endpoint_count - visited_endpoint_count)
            )
        ),
        unresolved_coverage_requirement_count=(
            int(canonical.get("mechanism_debt_count") or 0)
            if canonical
            else int(settlement["counts"].get("mechanism") or 0)
        ),
        evidence_triage_count=(
            int(canonical.get("evidence_triage_debt_count") or 0)
            if canonical
            else int(settlement["counts"].get("evidence_triage") or 0)
        ),
        unresolved_surface_review_count=(
            int(canonical.get("surface_review_debt_count") or 0)
            if canonical
            else int(settlement["counts"].get("surface_review") or 0)
        ),
        uncovered_candidate_input_count=len(
            settlement.get("uncovered_candidate_inputs") or ()
        ),
        unresolved_durable_mutation_count=(
            int(canonical.get("mutation_debt_count") or 0)
            if canonical
            else int(settlement["counts"].get("mutation") or 0)
        ),
        settlement_complete=bool(settlement["complete"]),
        settlement_debt_count=int(settlement["debt_count"]),
        evidence_count=(
            len(canonical_ledger.evidence)
            if canonical_ledger is not None
            else len(evidence)
        ),
        loaded_skill_count=len(loaded_skills),
        hypotheses=_merge_hypotheses(
            _hypotheses(event_rows, run_id=run_id),
            loop_state,
        ),
        obligations=tuple(obligations),
        evidence=evidence,
        experiments=experiments,
        subagents=subagents,
        loaded_skills=loaded_skills,
        budget=budget,
        gaps=gaps,
    )


def _loaded_skills(state: Any) -> tuple[HostTargetLoadedSkillProjection, ...]:
    if state is None:
        return ()
    rows: list[HostTargetLoadedSkillProjection] = []
    for raw in list(state.loaded_skills.values())[:8]:
        if not isinstance(raw, Mapping):
            continue
        name = str(raw.get("name") or "").strip()
        if not name:
            continue
        rows.append(
            HostTargetLoadedSkillProjection(
                name=name,
                path=str(raw.get("path") or "")[:500],
                summary=str(raw.get("summary") or "")[:800],
                loaded_at_turn=max(0, int(raw.get("loaded_at_turn") or 0)),
            )
        )
    return tuple(rows)


def _host_target(host_run: Any) -> str:
    target = getattr(getattr(host_run, "handoff", None), "target", None)
    return str(
        getattr(target, "url", "")
        or getattr(target, "host", "")
        or getattr(target, "ip", "")
        or ""
    )


def _run_related(event: Any, *, run_id: str) -> bool:
    if not run_id:
        return False
    body = _body(event)
    explicit = str(
        getattr(event, "run_id", "")
        or _get(event, "run_id")
        or body.get("host_run_id")
        or body.get("run_id")
        or ""
    )
    if explicit == run_id:
        return True
    task_id = str(body.get("task_id") or "")
    return run_id in task_id


def _host_obligations(
    ledger: JudgementLedger,
    *,
    run_id: str,
) -> list[HostTargetObligationProjection]:
    rows: list[HostTargetObligationProjection] = []
    seen: set[str] = set()
    for record in ledger.records.values():
        if record.record_type != "judgement":
            continue
        # A Host target session is isolated by run identity.  Target-string
        # matching leaked a prior run's findings into a fresh session when the
        # operator retested the same application.
        if not run_id or run_id not in record.task_id:
            continue
        identity = _obligation_identity(record)
        if identity in seen:
            continue
        seen.add(identity)
        rows.append(
            HostTargetObligationProjection(
                claim_id=record.claim_id,
                claim_class=record.claim_class,
                claim_kind=record.claim_kind,
                target=record.target,
                status=record.status,
                evidence_refs=tuple(record.evidence_refs[:24]),
                missing=tuple(record.missing[:16]),
                reason=record.reason[:600],
            )
        )
    rows.sort(
        key=lambda row: (
            row.status == "accepted",
            row.status not in {"needs_evidence", "pending"},
            row.claim_class,
            row.claim_id,
        )
    )
    return rows[:128]


def _merge_target_state_obligations(
    rows: Sequence[HostTargetObligationProjection],
    state: Any,
) -> list[HostTargetObligationProjection]:
    if state is None:
        return list(rows)
    # The ledger can carry a registration row whose claim id is the hypothesis
    # id (`H-X`) while the target state carries the canonical obligation id
    # (`obligation:hypothesis:H-X`). Treating those as separate rows produced a
    # phantom "not attempted" duplicate next to every accepted finding.
    state_aliases: dict[str, str] = {}
    for obligation_id, raw in state.obligations.items():
        canonical_id = str(raw.get("id") or obligation_id).strip()
        source_id = str(raw.get("source_hypothesis_id") or "").strip()
        if canonical_id and source_id:
            state_aliases[source_id] = canonical_id
    merged: dict[str, HostTargetObligationProjection] = {}
    for row in rows:
        merged[state_aliases.get(row.claim_id, row.claim_id)] = row
    for obligation_id, raw in state.obligations.items():
        claim_id = str(raw.get("id") or obligation_id).strip()
        if not claim_id:
            continue
        merged[claim_id] = HostTargetObligationProjection(
            claim_id=claim_id,
            claim_class=str(
                raw.get("claim_class")
                or raw.get("class")
                or raw.get("category")
                or ""
            ),
            claim_kind=str(
                raw.get("claim_kind")
                or raw.get("kind")
                or ""
            ),
            target=str(raw.get("target") or state.target),
            status=str(raw.get("status") or "pending"),
            evidence_refs=tuple(_strings(raw.get("evidence_refs"))[:24]),
            missing=tuple(_strings(raw.get("missing"))[:16]),
            reason=str(raw.get("reason") or "")[:600],
            report_fields=(
                dict(raw.get("report_fields"))
                if isinstance(raw.get("report_fields"), Mapping)
                else {}
            ),
        )
    result = list(merged.values())
    result.sort(
        key=lambda row: (
            row.status == "accepted",
            row.status not in {"needs_evidence", "pending", "in_progress"},
            row.claim_class,
            row.claim_id,
        )
    )
    return result[:128]


def _merge_hypotheses(
    rows: Sequence[HostTargetHypothesisProjection],
    state: Any,
) -> tuple[HostTargetHypothesisProjection, ...]:
    if state is None:
        return tuple(rows)
    merged = {row.hypothesis_id: row for row in rows}
    for raw in state.hypotheses[-64:]:
        hypothesis_id = str(raw.get("id") or raw.get("hypothesis_id") or "").strip()
        if not hypothesis_id:
            continue
        merged[hypothesis_id] = HostTargetHypothesisProjection(
            hypothesis_id=hypothesis_id,
            claim_class=str(raw.get("claim_class") or raw.get("class") or ""),
            statement=str(raw.get("claim") or raw.get("statement") or "")[:700],
            status=str(raw.get("status") or "proposed"),
            evidence_refs=tuple(_strings(raw.get("evidence_refs"))[:16]),
        )
    obligation_status_by_hypothesis = {
        str(raw.get("source_hypothesis_id") or "").strip(): str(
            raw.get("status") or ""
        ).strip()
        for raw in state.obligations.values()
        if str(raw.get("source_hypothesis_id") or "").strip()
    }
    for hypothesis_id, status in obligation_status_by_hypothesis.items():
        row = merged.get(hypothesis_id)
        if row is not None and status:
            merged[hypothesis_id] = row.model_copy(update={"status": status})
    for raw in (
        state.target_state.get("candidate_surfaces")
        if isinstance(state.target_state, Mapping)
        else ()
    ) or ():
        if not isinstance(raw, Mapping):
            continue
        surface_id = str(
            raw.get("surface_id")
            or raw.get("id")
            or ""
        ).strip()
        if not surface_id:
            continue
        merged.setdefault(
            surface_id,
            HostTargetHypothesisProjection(
                hypothesis_id=surface_id,
                claim_class=str(
                    raw.get("claim_class")
                    or raw.get("class")
                    or ""
                ),
                statement=str(
                    raw.get("claim") or raw.get("title") or ""
                )[:700],
                status="context_only",
                evidence_refs=tuple(
                    _strings(raw.get("evidence_refs"))[:16]
                ),
            ),
        )
    return tuple(list(merged.values())[:64])


def _merge_evidence(
    rows: Sequence[HostTargetEvidenceProjection],
    state: Any,
) -> tuple[HostTargetEvidenceProjection, ...]:
    if state is None:
        return tuple(rows)
    merged = {row.evidence_id: row for row in rows}
    for evidence_id, raw in list(state.evidence_index.items())[:96]:
        value = str(evidence_id or raw.get("evidence_id") or "").strip()
        if not value:
            continue
        merged[value] = HostTargetEvidenceProjection(
            evidence_id=value,
            observed_at=str(raw.get("observed_at") or ""),
            tool_id=str(raw.get("tool_id") or ""),
            artifact_uri=str(raw.get("artifact_uri") or ""),
        )
    return tuple(list(merged.values())[:96])


def _obligation_identity(record: JudgementRecord) -> str:
    if record.claim_kind == "finding" and record.claim_class and record.target:
        return f"{record.claim_class}|{record.target}"
    return record.claim_id


def _hypotheses(events: Sequence[Any], *, run_id: str) -> tuple[HostTargetHypothesisProjection, ...]:
    rows: dict[str, HostTargetHypothesisProjection] = {}
    for event in events:
        if not _run_related(event, run_id=run_id):
            continue
        body = _body(event)
        metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
        for holder in (body, metadata):
            for raw in holder.get("hypotheses") or holder.get("hypothesis_updates") or ():
                if not isinstance(raw, Mapping):
                    continue
                hypothesis_id = str(
                    raw.get("hypothesis_id") or raw.get("id") or ""
                ).strip()
                if not hypothesis_id:
                    continue
                rows[hypothesis_id] = HostTargetHypothesisProjection(
                    hypothesis_id=hypothesis_id,
                    claim_class=str(raw.get("category") or raw.get("class") or ""),
                    statement=str(raw.get("hypothesis") or raw.get("claim") or raw.get("statement") or "")[:700],
                    status=str(raw.get("status") or "proposed"),
                    evidence_refs=tuple(_strings(raw.get("evidence_refs") or raw.get("evidence_ref"))[:16]),
                )
    return tuple(rows.values())[:64]


def _evidence_timeline(events: Sequence[Any], *, run_id: str) -> tuple[HostTargetEvidenceProjection, ...]:
    rows: dict[str, HostTargetEvidenceProjection] = {}
    for event in reversed(events):
        if not _run_related(event, run_id=run_id):
            continue
        body = _body(event)
        for envelope in body.get("tool_result_envelopes") or ():
            if not isinstance(envelope, Mapping):
                continue
            for ref in envelope.get("evidence_refs") or ():
                if not isinstance(ref, Mapping):
                    continue
                evidence_id = str(ref.get("evidence_id") or "").strip()
                if not evidence_id or evidence_id in rows:
                    continue
                rows[evidence_id] = HostTargetEvidenceProjection(
                    evidence_id=evidence_id,
                    event_id=_event_id(event),
                    event_type=_event_type(event),
                    observed_at=str(ref.get("observed_at") or ""),
                    tool_id=str(envelope.get("tool_id") or ""),
                    artifact_uri=str(ref.get("artifact_uri") or ""),
                )
        if len(rows) >= 96:
            break
    return tuple(rows.values())


def _experiments(events: Sequence[Any], *, run_id: str) -> tuple[HostTargetExperimentProjection, ...]:
    rows: list[HostTargetExperimentProjection] = []
    seen_results: set[str] = set()
    for event in reversed(events):
        event_type = _event_type(event)
        if event_type == "host.tool_batch.completed":
            if not _run_related(event, run_id=run_id):
                continue
            body = _body(event)
            current_turn = str(body.get("turn_index") or "")
            for index, result in enumerate(reversed(body.get("recent_results") or ())):
                if not isinstance(result, Mapping):
                    continue
                result_turn = str(result.get("turn_index") or "")
                if current_turn and result_turn and result_turn != current_turn:
                    continue
                identity = ":".join(
                    (
                        result_turn,
                        str(
                            result.get("call_id")
                            or result.get("envelope_id")
                            or f"{index}"
                        ),
                    )
                )
                if identity in seen_results:
                    continue
                seen_results.add(identity)
                rows.append(
                    HostTargetExperimentProjection(
                        event_id=f"{_event_id(event)}:{index}",
                        task_id=str(result.get("call_id") or ""),
                        status=str(result.get("status") or ""),
                        summary=(
                            f"{result.get('tool_id') or 'tool'}: "
                            f"{result.get('error') or result.get('status') or 'observed'}"
                        )[:900],
                        tool_call_count=1,
                        evidence_refs=tuple(
                            _strings(result.get("evidence_refs"))[:16]
                        ),
                        created_at=str(_get(event, "created_at") or ""),
                    )
                )
                if len(rows) >= 32:
                    break
            if len(rows) >= 32:
                break
            continue
        if event_type not in {
            "agent_runtime.worker_reported",
            "agent_runtime.tool_loop_turn_recorded",
        }:
            continue
        if not _run_related(event, run_id=run_id):
            continue
        body = _body(event)
        rows.append(
            HostTargetExperimentProjection(
                event_id=_event_id(event),
                task_id=str(body.get("task_id") or ""),
                status=str(body.get("status") or ""),
                summary=str(body.get("summary") or body.get("chosen_action") or "")[:900],
                tool_call_count=len(body.get("tool_calls") or ()),
                evidence_refs=tuple(_strings(body.get("evidence_ref_ids") or body.get("evidence_refs"))[:16]),
                created_at=str(_get(event, "created_at") or body.get("reported_at") or ""),
            )
        )
        if len(rows) >= 32:
            break
    return tuple(rows)


def _subagents(events: Sequence[Any], *, run_id: str) -> tuple[HostTargetSubagentProjection, ...]:
    rows: dict[str, HostTargetSubagentProjection] = {}
    for event in events:
        if _event_type(event) != "agent_runtime.task_created":
            continue
        body = _body(event)
        task = body.get("task") if isinstance(body.get("task"), Mapping) else body
        metadata = task.get("metadata") if isinstance(task.get("metadata"), Mapping) else {}
        parent = str(task.get("parent_task_id") or "")
        if run_id not in parent and run_id not in str(metadata.get("agent_graph_parent") or ""):
            continue
        agent_id = str(metadata.get("agent_graph_agent_id") or task.get("task_id") or "")
        if not agent_id:
            continue
        rows[agent_id] = HostTargetSubagentProjection(
            agent_id=agent_id,
            task_id=str(task.get("task_id") or ""),
            parent_task_id=parent,
            name=str(task.get("title") or agent_id),
            status=str(task.get("status") or ""),
            objective=str(task.get("objective") or "")[:700],
            obligation_id=str(metadata.get("obligation_id") or ""),
        )
    return tuple(rows.values())[:32]


def _budget(
    events: Sequence[Any],
    *,
    run_id: str,
    experiments: Sequence[HostTargetExperimentProjection],
    state: Any = None,
) -> HostTargetBudgetProjection:
    calls = prompt = cached = uncached = completion = 0
    cost = 0.0
    for event in events:
        if _event_type(event) != "agent_runtime.model_call_completed":
            continue
        if not _run_related(event, run_id=run_id):
            continue
        calls += 1
        usage = _body(event).get("usage") if isinstance(_body(event).get("usage"), Mapping) else {}
        event_prompt = _int(usage.get("prompt_tokens") or usage.get("input_tokens"))
        event_cached = _int(
            usage.get("cached_prompt_tokens")
            or usage.get("cached_input_tokens")
            or usage.get("prompt_cache_hit_tokens")
        )
        prompt += event_prompt
        cached += event_cached
        uncached += _int(
            usage.get("uncached_prompt_tokens")
            or usage.get("uncached_input_tokens")
            or usage.get("prompt_cache_miss_tokens")
        )
        completion += _int(usage.get("completion_tokens") or usage.get("output_tokens"))
        try:
            explicit_cost = float(usage.get("cost_usd") or 0.0)
        except (TypeError, ValueError):
            explicit_cost = 0.0
        metadata = (
            _body(event).get("metadata")
            if isinstance(_body(event).get("metadata"), Mapping)
            else {}
        )
        provider = str(
            _body(event).get("provider")
            or metadata.get("provider")
            or ""
        )
        model = str(
            _body(event).get("model")
            or metadata.get("model")
            or ""
        )
        if explicit_cost > 0:
            cost += explicit_cost
        elif provider and model:
            try:
                from netsec_control_plane.costing import estimate_llm_cost

                cost += estimate_llm_cost(
                    provider,
                    model,
                    prompt_tokens=event_prompt,
                    completion_tokens=_int(
                        usage.get("completion_tokens")
                        or usage.get("output_tokens")
                    ),
                    cached_tokens=event_cached,
                    timestamp=getattr(event, "created_at", None),
                )
            except Exception:  # noqa: BLE001 - telemetry must not break projection
                pass
    if state is not None and isinstance(state.model_usage, Mapping):
        usage = state.model_usage
        state_calls = _int(usage.get("calls"))
        if state_calls:
            prompt = _int(usage.get("prompt_tokens"))
            cached = _int(usage.get("cached_prompt_tokens"))
            uncached = _int(usage.get("uncached_prompt_tokens"))
            state_cost = float(usage.get("cost_usd") or 0.0)
            return HostTargetBudgetProjection(
                model_calls=state_calls,
                tool_calls=(
                    _int(state.budget.get("tool_calls_used"))
                    or sum(row.tool_call_count for row in experiments)
                ),
                prompt_tokens=prompt,
                cached_prompt_tokens=cached,
                uncached_prompt_tokens=uncached or max(0, prompt - cached),
                completion_tokens=_int(usage.get("completion_tokens")),
                cache_hit_rate=round(cached / prompt, 4) if prompt else 0.0,
                # The target state records provider token usage.  The shared
                # model-call event ledger owns the priced amount, because the
                # provider response does not always include a cost.  Prefer the
                # state when it has one, but never turn a real ledger cost into
                # zero merely because the checkpoint lacks that optional field.
                cost_usd=round(max(state_cost, cost), 6),
            )
    return HostTargetBudgetProjection(
        model_calls=calls,
        tool_calls=sum(row.tool_call_count for row in experiments),
        prompt_tokens=prompt,
        cached_prompt_tokens=cached,
        uncached_prompt_tokens=uncached or max(0, prompt - cached),
        completion_tokens=completion,
        cache_hit_rate=round(cached / prompt, 4) if prompt else 0.0,
        cost_usd=round(cost, 6),
    )


def _body(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None) if not isinstance(event, Mapping) else event.get("payload")
    if not isinstance(payload, Mapping):
        return {}
    nested = payload.get("payload")
    return nested if isinstance(nested, Mapping) else payload


def _event_type(event: Any) -> str:
    return str(getattr(event, "event_type", "") or _get(event, "event_type") or "")


def _event_id(event: Any) -> str:
    return str(getattr(event, "event_id", "") or _get(event, "event_id") or "")


def _get(value: Any, key: str) -> Any:
    return value.get(key) if isinstance(value, Mapping) else getattr(value, key, None)


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        values = (value,)
    elif isinstance(value, (list, tuple, set, frozenset)):
        values = tuple(value)
    else:
        values = ()
    return [str(item).strip() for item in values if str(item).strip()]


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0
