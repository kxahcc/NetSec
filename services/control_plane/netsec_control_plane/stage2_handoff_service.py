"""Stage2 target selection, handoff construction and checkpoint lifecycle."""

from __future__ import annotations

from typing import Any
from sqlalchemy import bindparam, create_engine, text
from netsec_v2_contracts import (
    AgentEvent,
    Asset,
    AttackPath,
    ContractViolation,
    LayeredQuotas,
    TargetBinding,
    WebSurface,
    require_asset_approved,
    require_quota_available,
)
from netsec_web_intel_agent import build_asset_assessment_package
from .store import ControlPlaneStore
from .stage1_web_services import (
    _with_validation_plans,
)
from .handoff import build_pentest_handoff
from .model_config import (
    LocalModelConfigStore,
)
from .mission_identity import (
    graph_thread_id_for,
    host_mission_id,
    runtime_conversation_id,
)
from .server import ServerSettings
from .stage2_readiness import (
    stage2_web_coverage_missing_assets,
)
from .store import (
    TargetSelectionResult,
)
from .app_models import (
    HandoffPreviewRequest,
    HostExecutionPlan,
    Stage2HandoffBuild,
    TargetSelectionResponse,
)


def _attack_chain_assignments(
    selected_assets: tuple[Asset, ...],
    attack_paths: tuple[AttackPath, ...],
) -> dict[str, dict[str, Any]]:
    """Assign multi-target attack paths to handoffs as ordered chain steps."""

    by_id = {asset.asset_id: asset for asset in selected_assets}
    assignments: dict[str, dict[str, Any]] = {}
    for path in attack_paths:
        involved = tuple(asset_id for asset_id in path.asset_ids if asset_id in by_id)
        if len(involved) < 2:
            continue
        ordered: list[str] = []
        for step in path.chain:
            if step.asset_id in involved and step.asset_id not in ordered:
                ordered.append(step.asset_id)
        ordered.extend(asset_id for asset_id in involved if asset_id not in ordered)
        for index, asset_id in enumerate(ordered, start=1):
            assignments[asset_id] = {
                "chain_id": path.path_id,
                "chain_step": index,
                "chain_total": len(ordered),
                "chain_evidence_refs": path.evidence_refs,
            }
    return assignments


def _latest_durable_target_selection(
    store: ControlPlaneStore,
    engagement_id: str,
) -> tuple[str, ...]:
    """Asset ids of the newest recorded ``targets.selected`` decision."""

    for event in reversed(tuple(store.list_events(engagement_id))):
        if str(getattr(event, "event_type", "")) != "targets.selected":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        return tuple(
            str(item) for item in (payload.get("asset_ids") or ()) if str(item).strip()
        )
    return ()


def _reused_target_selection(
    store: ControlPlaneStore,
    engagement_id: str,
    selected_assets: tuple[Asset, ...],
) -> TargetSelectionResult:
    """Describe an existing target selection without writing a new decision.

    Used by the stage-2 hand-off builder so that a run which has already decided
    its targets (open-mode autonomous gate or operator approval) does not record
    a second decision for the same assets.
    """

    event = next(
        (
            item
            for item in reversed(tuple(store.list_events(engagement_id)))
            if str(getattr(item, "event_type", "")) == "targets.selected"
        ),
        None,
    )
    payload = getattr(event, "payload", {}) if event is not None else {}
    decision_id = (
        str(payload.get("decision_id") or "") if isinstance(payload, dict) else ""
    )
    decision = next(
        (
            item
            for item in reversed(tuple(store.list_approvals(engagement_id)))
            if str(getattr(item, "decision_id", "")) == decision_id
        ),
        None,
    )
    if decision is None:
        # No decision object to reuse: fall back to recording one, which keeps
        # the response shape valid for callers.
        return store.select_targets(
            engagement_id,
            tuple(asset.asset_id for asset in selected_assets),
            actor_id="runtime_dispatcher",
            reason="stage-2 hand-off reuses the recorded target selection",
        )
    return TargetSelectionResult(
        engagement_id=engagement_id,
        decision=decision,
        selected_assets=selected_assets,
        event=event,
    )


def _build_stage2_handoffs(
    store: ControlPlaneStore,
    engagement_id: str,
    request: HandoffPreviewRequest,
    *,
    model_config_store: LocalModelConfigStore,
) -> Stage2HandoffBuild:
    if not request.asset_ids:
        raise ContractViolation("target selection requires at least one asset")
    active_quotas = _active_quotas_for_engagement(store, engagement_id)
    require_quota_available(
        active_quotas, "deep_test_targets", requested=len(request.asset_ids)
    )
    selected_assets = tuple(
        store.get_asset(engagement_id, asset_id) for asset_id in request.asset_ids
    )
    for asset in selected_assets:
        require_asset_approved(asset)
    _assessment_for_stage2_handoff(store, engagement_id, selected_assets)
    requested_findings = {
        str(item).strip() for item in request.finding_ids if str(item).strip()
    }
    if requested_findings:
        assessment = store.get_web_assessment(engagement_id)
        selected_asset_ids = set(request.asset_ids)
        available_findings = {
            finding.finding_id
            for finding in (
                assessment.candidate_findings if assessment is not None else ()
            )
            if not finding.evidence_refs
            or any(
                ref.target_binding.asset_id in {None} | selected_asset_ids
                for ref in finding.evidence_refs
            )
        }
        missing = requested_findings - available_findings
        if missing:
            raise ContractViolation(
                "focused deep-test findings must belong to the selected assets; not found: "
                + ", ".join(sorted(missing)[:8])
            )

    # One run decides the target selection once.  The node that
    # prepares the hand-off used to call ``select_targets`` unconditionally, so
    # a run where the selection had just been made (open-mode autonomous gate or
    # an operator approval) recorded a *second* decision for the same assets.
    # Reuse the durable decision when it already covers these assets.
    existing_selection = _latest_durable_target_selection(store, engagement_id)
    if existing_selection and set(existing_selection) == set(request.asset_ids):
        selected_assets = tuple(
            store.get_asset(engagement_id, asset_id) for asset_id in existing_selection
        )
        selection = _reused_target_selection(store, engagement_id, selected_assets)
        decision_id = selection.decision.decision_id
    else:
        from .stage2_selection import selection_routes  # noqa: PLC0415 - one shared builder

        selection = store.select_targets(
            engagement_id,
            request.asset_ids,
            actor_id=request.actor_id,
            quotas=active_quotas,
            reason=request.reason,
            # The same rule and the same row shape the graph's gate uses: a selection has
            # to say which lane each target goes to and which reading chose it, whether an
            # operator approved it or the graph selected it.
            routes=selection_routes(
                store,
                engagement_id,
                tuple(request.asset_ids),
                source="operator_approved_handoff",
            ),
        )
        selected_assets = selection.selected_assets
        decision_id = selection.decision.decision_id
    assessment = _assessment_for_stage2_handoff(store, engagement_id, selected_assets)
    record = store.get_engagement(engagement_id)
    enriched_findings = _with_validation_plans(
        assessment.candidate_findings if assessment else (),
        surface=assessment.web_surface if assessment else None,
    )
    package = build_asset_assessment_package(
        package_id=f"pkg_{decision_id}",
        engagement_id=engagement_id,
        scope_snapshot=record.scope_snapshot,
        approved_assets=selection.selected_assets,
        relations=assessment.relations if assessment else (),
        web_surface=assessment.web_surface if assessment else WebSurface(),
        candidate_findings=enriched_findings,
        evidence_refs=assessment.evidence_refs if assessment else (),
    )
    chain_assignments = _attack_chain_assignments(
        selection.selected_assets,
        assessment.attack_paths if assessment else (),
    )
    handoffs = tuple(
        build_pentest_handoff(
            package=package,
            scope_snapshot=record.scope_snapshot,
            target_asset_id=asset.asset_id,
            risk_mode=request.risk_mode,
            extra_skill_refs=request.skill_refs,
            attack_paths=assessment.attack_paths if assessment else (),
            chain_id=chain_assignments.get(asset.asset_id, {}).get("chain_id"),
            chain_step=chain_assignments.get(asset.asset_id, {}).get("chain_step"),
            chain_total=chain_assignments.get(asset.asset_id, {}).get("chain_total"),
            chain_evidence_refs=tuple(
                chain_assignments.get(asset.asset_id, {}).get("chain_evidence_refs")
                or ()
            ),
            finding_ids=tuple(request.finding_ids),
            # Stage 1's L4 output: each candidate finding becomes a testable
            # hypothesis with evidence criteria, so the handoff carries work
            # orders instead of only "assets that were assessed".
            asm_hypotheses=tuple(
                _asm_hypotheses_for_handoff(
                    enriched_findings,
                    fallback_binding=next(iter(assessment.web_surface.urls), "")
                    if assessment
                    else "",
                )
            ),
        )
        for asset in selection.selected_assets
    )
    try:
        model_provider = model_config_store.get_role_status(
            "host_pentest", request.model_overrides
        )
    except ValueError as exc:
        raise ContractViolation(str(exc)) from exc
    execution_plans = tuple(
        HostExecutionPlan(
            run_id=handoff.run_isolation.run_namespace,
            mission_id=host_mission_id(
                engagement_id, handoff.run_isolation.run_namespace
            ),
            target=TargetBinding(
                asset_id=handoff.target.asset_id,
                domain=handoff.target.host,
                ip=handoff.target.ip,
                url=handoff.target.url,
                service=handoff.target.service,
                port=handoff.target.port,
                run_id=handoff.run_isolation.run_namespace,
            ),
            risk_mode=handoff.risk_mode,
            model_provider=model_provider.provider,
            model=model_provider.model,
        )
        for handoff in handoffs
    )
    return Stage2HandoffBuild(
        target_selection=TargetSelectionResponse(
            engagement_id=selection.engagement_id,
            decision=selection.decision,
            selected_assets=selection.selected_assets,
            event=selection.event,
        ),
        package=package,
        handoffs=handoffs,
        execution_plans=execution_plans,
        model_provider=model_provider,
    )


def _assessment_for_stage2_handoff(
    store: ControlPlaneStore,
    engagement_id: str,
    assets: tuple[Asset, ...],
):
    assessment = store.get_web_assessment(engagement_id)
    missing = stage2_web_coverage_missing_assets(assets, assessment)
    if missing and assessment is None:
        raise ContractViolation(
            "Stage 2 handoff needs either direct Host targets (IP/service) or Web surface assessment for Web/domain assets; "
            "run web-surface:probe for selected Web assets or select an explicit IP/service target"
        )
    if missing:
        raise ContractViolation(
            "Stage 2 handoff needs Web surface assessment coverage for selected Web/domain assets: "
            + ", ".join(asset.asset_id for asset in missing)
        )
    return assessment


def _langgraph_checkpoint_uri(settings: ServerSettings) -> str:
    """Use PostgreSQL in configured deployments and durable SQLite locally."""

    return (
        settings.langgraph_checkpoint_uri
        or settings.database_url
        or "sqlite:///runtime/state/langgraph-checkpoints.sqlite3"
    )


def _purge_engagement_checkpoints(
    engagement_id: str, checkpoint_uri: str
) -> dict[str, int]:
    """Purge LangGraph checkpoints belonging to a deleted engagement.

    Mission/conversation/graph thread ids are deterministically derived from
    the engagement id.  Deleting only the control-plane rows would let a later
    task that reuses the same id resume the old graph state (e.g. a stale
    stage1_summary/target_selection) instead of starting fresh discovery.
    """

    derived_thread_ids = tuple(
        graph_thread_id_for(runtime_conversation_id(engagement_id, role))
        for role in (
            "supervisor",
            "web_asset_intelligence",
            "host_pentest",
            "knowledge",
        )
    )
    engine = create_engine(checkpoint_uri)
    try:
        with engine.begin() as conn:
            thread_rows = (
                conn.execute(
                    text(
                        "SELECT DISTINCT thread_id FROM checkpoints "
                        "WHERE checkpoint::text LIKE :like OR thread_id IN :ids"
                    ).bindparams(
                        bindparam("like", value=f"%{engagement_id}%"),
                        bindparam(
                            "ids", value=list(derived_thread_ids), expanding=True
                        ),
                    )
                )
                .scalars()
                .all()
            )
            thread_ids = list(
                dict.fromkeys(str(thread_id) for thread_id in thread_rows)
            )
            if not thread_ids:
                return {
                    "purged_threads": 0,
                    "purged_checkpoints": 0,
                    "purged_writes": 0,
                }
            deleted_checkpoints = (
                conn.execute(
                    text("DELETE FROM checkpoints WHERE thread_id IN :ids").bindparams(
                        bindparam("ids", value=thread_ids, expanding=True)
                    )
                ).rowcount
                or 0
            )
            deleted_writes = 0
            for table in ("writes", "checkpoint_writes", "checkpoint_blobs"):
                try:
                    deleted_writes += (
                        conn.execute(
                            text(
                                f"DELETE FROM {table} WHERE thread_id IN :ids"
                            ).bindparams(
                                bindparam("ids", value=thread_ids, expanding=True)
                            )
                        ).rowcount
                        or 0
                    )
                except Exception:  # noqa: BLE001 - table may not exist in this checkpointer version.
                    pass
            return {
                "purged_threads": len(thread_ids),
                "purged_checkpoints": deleted_checkpoints,
                "purged_writes": deleted_writes,
            }
    finally:
        engine.dispose()


def _redacted_checkpoint_location(uri: str) -> str:
    """Expose checkpoint readiness without returning database credentials."""

    if uri.startswith("sqlite:"):
        return uri
    if "://" not in uri:
        return uri
    scheme, remainder = uri.split("://", 1)
    host_and_path = remainder.rsplit("@", 1)[-1]
    return f"{scheme}://{host_and_path}"


def _asm_hypotheses_for_handoff(
    findings: Any, *, fallback_binding: str = ""
) -> tuple[Any, ...]:
    from netsec_v2_contracts import Hypothesis

    from .asm_depth import hypotheses_from_findings

    hypotheses: list[Any] = []
    for payload in hypotheses_from_findings(
        findings, fallback_binding=fallback_binding
    ):
        try:
            hypotheses.append(Hypothesis.model_validate(payload))
        except ValueError:
            continue
    return tuple(hypotheses)


def _active_quotas_for_engagement(
    store: ControlPlaneStore, engagement_id: str
) -> LayeredQuotas:
    record = store.get_engagement(engagement_id)
    return _active_quotas_from_events(
        record.scope_snapshot.quotas, store.list_events(engagement_id)
    )


def _active_quotas_from_events(
    baseline: LayeredQuotas, events: tuple[AgentEvent, ...]
) -> LayeredQuotas:
    active = baseline
    for event in events:
        if event.event_type != "quotas.adjusted":
            continue
        raw = event.payload.get("quotas")
        if not isinstance(raw, dict):
            continue
        try:
            active = LayeredQuotas.model_validate(raw)
        except Exception:
            continue
    return active
