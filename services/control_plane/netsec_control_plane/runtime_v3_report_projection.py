"""Build V4.3 report blocks, proof chains, dossier views and exports."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from agent.verification.viewmodel import RuntimeV3ViewModelProjector

from .runtime_v3_product_models import ProjectDossier, ProjectFinding
from .runtime_v3_product_utils import canonical_sha256
from .runtime_v3_project_delivery_projection import (
    build_run_delivery_outcome,
    delivery_contract_for_run,
)
from .runtime_v3_project_read_model import build_project_read_model
from .runtime_v3_report_models import (
    ConfirmedFindingsReportBlock,
    CoverageReportBlock,
    DeliveryReportBlock,
    LimitationsReportBlock,
    ProjectDossierView,
    ProjectScopeReportBlock,
    ProofArtifactNode,
    ProofChainView,
    ProofClaimNode,
    ProofEvidenceNode,
    ProofObservationNode,
    ProofReportBlock,
    ProofVerdictNode,
    ReportBlock,
    ReportExportView,
    ReportLimitationItem,
    RunReportDetailView,
    RunSummaryReportBlock,
)


def _text(value: Any) -> str:
    raw = getattr(value, "value", value)
    return str(raw or "")


def _optional_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _view_hash(model: Any) -> str:
    payload = model.model_dump(mode="json", exclude={"generated_at", "projection_sha256"})
    return canonical_sha256(payload)


def _confirmed_findings(view: Any) -> tuple[Any, ...]:
    accepted_ids = {
        verdict.verdict_id
        for verdict in view.verdicts
        if verdict.status == "accepted"
    }
    accepted_finding_ids = {
        verdict.canonical_finding_id
        for verdict in view.verdicts
        if verdict.status == "accepted" and verdict.canonical_finding_id
    }
    return tuple(
        finding
        for finding in view.findings
        if (accepted_ids & set(finding.verdict_ids))
        or finding.finding_id in accepted_finding_ids
    )


def build_proof_chains(run_id: str, view: Any) -> tuple[ProofChainView, ...]:
    """Project confirmed findings into fixed, read-only evidence chains."""

    claims_by_id = {item.claim_id: item for item in view.claims}
    evidence_by_id = {item.evidence_id: item for item in view.evidence}
    observations_by_id = {
        item.observation_id: item for item in view.observations
    }
    artifacts_by_id = {item.artifact_id: item for item in view.artifacts}
    verdict_by_id = {item.verdict_id: item for item in view.verdicts}

    chains: list[ProofChainView] = []
    for finding in _confirmed_findings(view):
        missing: set[str] = set()
        matched_verdicts = []
        for verdict_id in finding.verdict_ids:
            verdict = verdict_by_id.get(verdict_id)
            if verdict is None:
                missing.add(f"verdict:{verdict_id}")
            else:
                matched_verdicts.append(verdict)
        for verdict in view.verdicts:
            if (
                verdict.canonical_finding_id == finding.finding_id
                and verdict.verdict_id not in {item.verdict_id for item in matched_verdicts}
            ):
                matched_verdicts.append(verdict)

        claim_ids: set[str] = set()
        evidence_ids: set[str] = set(finding.evidence_ids)
        for verdict in matched_verdicts:
            evidence_ids.update(verdict.evidence_ids)
            if verdict.claim_id:
                if verdict.claim_id not in claims_by_id:
                    missing.add(f"claim:{verdict.claim_id}")
                else:
                    claim_ids.add(verdict.claim_id)
        for claim_id in claim_ids:
            evidence_ids.update(claims_by_id[claim_id].evidence_ids)

        matched_evidence = []
        observation_ids: set[str] = set()
        artifact_ids: set[str] = set()
        for evidence_id in sorted(evidence_ids):
            evidence = evidence_by_id.get(evidence_id)
            if evidence is None:
                missing.add(f"evidence:{evidence_id}")
                continue
            matched_evidence.append(evidence)
            if evidence.observation_id:
                if evidence.observation_id not in observations_by_id:
                    missing.add(f"observation:{evidence.observation_id}")
                else:
                    observation_ids.add(evidence.observation_id)
            if evidence.artifact_id:
                if evidence.artifact_id not in artifacts_by_id:
                    missing.add(f"artifact:{evidence.artifact_id}")
                else:
                    artifact_ids.add(evidence.artifact_id)

        accepted_count = sum(
            item.status == "accepted" for item in matched_verdicts
        )
        ordered_missing = tuple(sorted(missing))
        chains.append(
            ProofChainView(
                finding_id=finding.finding_id,
                finding_title=finding.title,
                finding_summary=finding.summary,
                run_id=run_id,
                complete=bool(accepted_count > 0 and not ordered_missing),
                accepted_verdict_count=accepted_count,
                missing_nodes=ordered_missing,
                missing_reasons=tuple("not_recorded" for _ in ordered_missing),
                claims=tuple(
                    ProofClaimNode(
                        claim_id=claim_id,
                        step=claims_by_id[claim_id].step,
                        summary=claims_by_id[claim_id].summary,
                        evidence_ids=claims_by_id[claim_id].evidence_ids,
                    )
                    for claim_id in sorted(claim_ids)
                ),
                evidence=tuple(
                    ProofEvidenceNode(
                        evidence_id=item.evidence_id,
                        observation_id=item.observation_id,
                        kind=item.kind,
                        summary=item.summary,
                        target=item.target,
                        artifact_id=item.artifact_id,
                        observed_at=item.observed_at,
                    )
                    for item in sorted(matched_evidence, key=lambda node: node.evidence_id)
                ),
                observations=tuple(
                    ProofObservationNode(
                        observation_id=item.observation_id,
                        sequence=item.sequence,
                        kind=item.kind,
                        status=item.status,
                        summary=item.summary,
                        target=item.target,
                        trust_level=item.trust_level,
                        occurred_at=item.occurred_at,
                    )
                    for item in sorted(
                        (observations_by_id[node_id] for node_id in observation_ids),
                        key=lambda node: (node.sequence, node.observation_id),
                    )
                ),
                artifacts=tuple(
                    ProofArtifactNode(
                        artifact_id=item.artifact_id,
                        media_type=item.media_type,
                        size=item.size,
                        sha256=item.sha256,
                        summary=item.summary,
                        download_uri=item.download_uri,
                    )
                    for item in sorted(
                        (artifacts_by_id[node_id] for node_id in artifact_ids),
                        key=lambda node: node.artifact_id,
                    )
                ),
                verdicts=tuple(
                    ProofVerdictNode(
                        verdict_id=item.verdict_id,
                        claim_id=item.claim_id,
                        canonical_finding_id=item.canonical_finding_id,
                        status=item.status,
                        reason=item.reason,
                        evidence_ids=item.evidence_ids,
                        verifier_id=item.verifier_id,
                        created_at=item.created_at,
                    )
                    for item in sorted(
                        matched_verdicts,
                        key=lambda node: (node.created_at, node.verdict_id),
                    )
                ),
            )
        )
    return tuple(chains)


def _limitations_block(
    *,
    block_id: str,
    order: int,
    items: list[ReportLimitationItem],
) -> LimitationsReportBlock:
    return LimitationsReportBlock(
        block_id=block_id,
        order=order,
        availability="available" if items else "not_applicable",
        reason="" if items else "none",
        title_key="v43.reports.block.limitations",
        title="Limitations and missing evidence",
        summary=(
            f"{len(items)} explicit limitation(s)"
            if items
            else "No additional limitations recorded"
        ),
        items=tuple(items),
    )


def build_run_report_detail(
    project_id: str,
    run_id: str,
    *,
    runtime_store: Any,
    product_store: Any,
    generated_at: datetime | None = None,
) -> RunReportDetailView:
    """Build a canonical Run report view without re-judging findings."""

    now = generated_at or datetime.now(timezone.utc)
    try:
        task = runtime_store.task(run_id)
    except Exception as exc:  # noqa: BLE001 - normalize missing Run to 404
        raise KeyError(f"run {run_id} does not exist") from exc
    if str(task.metadata.get("project_id") or "") != project_id:
        raise KeyError(f"run {run_id} is not part of project {project_id}")
    view = RuntimeV3ViewModelProjector().project(run_id, runtime_store)
    run_row = runtime_store.run_row(run_id)
    summary = view.summary
    chains = build_proof_chains(run_id, view)
    delivery = build_run_delivery_outcome(
        run_id=run_id,
        task=task,
        events=runtime_store.events(run_id),
        product_store=product_store,
    )
    contract = delivery_contract_for_run(task, product_store)

    limitations: list[ReportLimitationItem] = []
    if view.report.status != "final":
        limitations.append(ReportLimitationItem(
            code="report_not_final",
            severity="warning",
            run_id=run_id,
            detail=view.report.status,
        ))
    if not chains:
        limitations.append(ReportLimitationItem(
            code="no_confirmed_findings",
            severity="info",
            run_id=run_id,
        ))
    if any(not chain.complete for chain in chains):
        limitations.append(ReportLimitationItem(
            code="proof_chain_incomplete",
            severity="error",
            run_id=run_id,
        ))
    if delivery is not None and delivery.status in {"pending", "unknown", "unverified"}:
        limitations.append(ReportLimitationItem(
            code=f"delivery_{delivery.status}",
            severity="warning" if delivery.status in {"pending", "unknown"} else "info",
            run_id=run_id,
            detail=delivery.adapter_id,
        ))

    finding_ids = tuple(sorted({item.finding_id for item in view.findings}))
    claim_ids = tuple(sorted({item.claim_id for item in view.claims}))
    evidence_ids = tuple(sorted({item.evidence_id for item in view.evidence}))
    verdict_ids = tuple(sorted({item.verdict_id for item in view.verdicts}))
    artifact_ids = tuple(sorted({item.artifact_id for item in view.artifacts}))
    provenance = dict(
        source_run_ids=(run_id,),
        finding_ids=finding_ids,
        claim_ids=claim_ids,
        evidence_ids=evidence_ids,
        verdict_ids=verdict_ids,
        artifact_ids=artifact_ids,
    )

    blocks: list[ReportBlock] = [
        RunSummaryReportBlock(
            block_id=f"run-summary:{run_id}",
            order=0,
            availability="available",
            title_key="v43.reports.block.runSummary",
            title="Run summary",
            summary=summary.objective,
            objective=summary.objective,
            status=_text(summary.status),
            terminal_reason=_text(summary.terminal_reason),
            task_type=summary.task_type,
            agent_role=summary.agent_role,
            preset_id=summary.preset_id,
            target_context=_text(summary.target_context),
            continuity_mode=_text(summary.continuity_mode),
            environment_profile=_text(summary.environment_profile),
            delivery_mode=_text(contract.get("verification_mode") or ""),
            adapter_id=summary.adapter_id or _text(contract.get("adapter_id") or ""),
            model_identity=summary.model_identity,
            provider_identity=summary.provider_identity,
            created_at=_optional_datetime(
                run_row.get("created_at") if hasattr(run_row, "get") else None
            ),
            updated_at=_optional_datetime(
                run_row.get("updated_at") if hasattr(run_row, "get") else None
            ),
            **provenance,
        ),
        ProofReportBlock(
            block_id=f"proof:{run_id}",
            order=1,
            availability="available" if chains else "missing",
            reason="" if chains else "no_confirmed_findings",
            title_key="v43.reports.block.proof",
            title="Findings and proof chains",
            summary=(
                f"{len(chains)} confirmed finding(s)"
                if chains
                else "No accepted findings were recorded"
            ),
            proof_chains=chains,
            claim_count=len(view.claims),
            evidence_count=len(view.evidence),
            verdict_count=len(view.verdicts),
            artifact_count=len(view.artifacts),
            **provenance,
        ),
        DeliveryReportBlock(
            block_id=f"delivery:{run_id}",
            order=2,
            availability=(
                "available"
                if delivery is not None or contract or view.evaluator_feedback
                else "not_applicable"
            ),
            reason=(
                ""
                if delivery is not None or contract or view.evaluator_feedback
                else "no_delivery_context"
            ),
            title_key="v43.reports.block.delivery",
            title="Delivery and evaluator",
            summary=(
                delivery.status
                if delivery is not None
                else "No delivery context recorded"
            ),
            contract=contract,
            outcome=delivery,
            evaluator_feedback=view.evaluator_feedback,
            authority=(
                "official_evaluator"
                if bool(contract.get("evaluator_required")) or view.evaluator_feedback
                else "none"
            ),
            **provenance,
        ),
        _limitations_block(
            block_id=f"limitations:{run_id}",
            order=3,
            items=limitations,
        ),
    ]

    detail = RunReportDetailView(
        project_id=project_id,
        run_id=run_id,
        report_id=view.report.report_id,
        status=view.report.status,
        generated_at=now,
        source_revision=view.report.source_revision,
        source_sha256=view.report.source_sha256,
        content_sha256=view.report.content_sha256,
        blocks=tuple(blocks),
        proof_chains=chains,
        evidence=view.evidence,
        claims=view.claims,
        verdicts=view.verdicts,
        findings=view.findings,
        artifacts=view.artifacts,
        observations=view.observations,
        evaluator_feedback=view.evaluator_feedback,
        delivery_outcome=delivery,
        canonical_markdown=view.report.markdown,
    )
    return detail.model_copy(update={"projection_sha256": _view_hash(detail)})


def build_project_dossier_view(
    project_id: str,
    config: Any,
    *,
    runtime_store: Any,
    product_store: Any,
    generated_at: datetime | None = None,
) -> ProjectDossierView:
    """Build a project dossier from canonical accepted findings and reports."""

    now = generated_at or datetime.now(timezone.utc)
    model = build_project_read_model(
        project_id,
        config,
        runtime_store=runtime_store,
        product_store=product_store,
        generated_at=now,
    )
    projector = RuntimeV3ViewModelProjector()
    proof_chains: list[ProofChainView] = []
    findings_by_run: dict[str, list[ProjectFinding]] = {}
    for finding in model.findings:
        findings_by_run.setdefault(finding.run_id, []).append(finding)
    for run_id, findings in sorted(findings_by_run.items()):
        view = projector.project(run_id, runtime_store)
        allowed = {item.finding_id for item in findings}
        proof_chains.extend(
            chain for chain in build_proof_chains(run_id, view)
            if chain.finding_id in allowed
        )

    coverage_counts = {
        state: sum(item.state == state for item in model.coverage)
        for state in ("observed", "observed_negative", "unknown", "blocked", "unavailable")
    }
    scope = config.scope_snapshot
    blocks: list[ReportBlock] = [
        ProjectScopeReportBlock(
            block_id=f"project-scope:{project_id}",
            order=0,
            availability="available",
            title_key="v43.reports.block.projectScope",
            title="Authorized scope and RoE",
            summary=scope.title,
            project_title=scope.title,
            allowed_roots=scope.allowed_roots,
            roe_notes=scope.roe_notes,
            risk_mode=str(scope.risk_mode.value),
            config_snapshot_id=config.config_snapshot_id,
        ),
        CoverageReportBlock(
            block_id=f"coverage:{project_id}",
            order=1,
            availability="available" if model.coverage else "missing",
            reason="" if model.coverage else "coverage_not_recorded",
            title_key="v43.reports.block.coverage",
            title="Coverage",
            summary=(
                f"{len(model.coverage)} canonical coverage record(s)"
                if model.coverage
                else "No canonical coverage records were observed"
            ),
            surfaces=tuple(sorted({item.surface for item in model.coverage})),
            record_count=len(model.coverage),
            observed=coverage_counts["observed"],
            observed_negative=coverage_counts["observed_negative"],
            unknown=coverage_counts["unknown"],
            blocked=coverage_counts["blocked"],
            unavailable=coverage_counts["unavailable"],
            unclassified_observations=model.unclassified_observation_count,
        ),
        ConfirmedFindingsReportBlock(
            block_id=f"confirmed-findings:{project_id}",
            order=2,
            availability="available",
            title_key="v43.reports.block.confirmedFindings",
            title="Confirmed findings",
            summary=(
                f"{len(model.findings)} Judge-confirmed finding(s)"
                if model.findings
                else "No Judge-confirmed findings were recorded"
            ),
            findings=model.findings,
            proof_chains=tuple(proof_chains),
            finding_ids=tuple(sorted(item.finding_id for item in model.findings)),
            evidence_ids=tuple(sorted({
                evidence_id
                for item in model.findings
                for evidence_id in item.evidence_ids
            })),
            verdict_ids=tuple(sorted({
                verdict_id
                for item in model.findings
                for verdict_id in item.verdict_ids
            })),
        ),
    ]

    limitations: list[ReportLimitationItem] = []
    for run_id in model.dossier.missing_report_run_ids:
        limitations.append(ReportLimitationItem(
            code="missing_report",
            severity="warning",
            run_id=run_id,
        ))
    for run_id in model.dossier.pending_delivery_run_ids:
        limitations.append(ReportLimitationItem(
            code="delivery_pending",
            severity="warning",
            run_id=run_id,
        ))
    if not model.coverage:
        limitations.append(ReportLimitationItem(
            code="coverage_not_recorded",
            severity="warning",
        ))
    if not model.findings:
        limitations.append(ReportLimitationItem(
            code="no_confirmed_findings",
            severity="info",
        ))
    if model.dossier.status == "partial":
        limitations.append(ReportLimitationItem(
            code="dossier_partial",
            severity="info",
        ))
    blocks.append(_limitations_block(
        block_id=f"limitations:{project_id}",
        order=3,
        items=limitations,
    ))

    dossier: ProjectDossier = model.dossier
    view = ProjectDossierView(
        dossier_id=dossier.dossier_id,
        project_id=project_id,
        title=scope.title,
        config_snapshot_id=config.config_snapshot_id,
        config_version=config.version,
        scope_snapshot=scope,
        generated_at=now,
        status=dossier.status,
        confirmed_finding_record_ids=dossier.confirmed_finding_record_ids,
        run_report_ids=dossier.run_report_ids,
        source_run_ids=dossier.source_run_ids,
        missing_report_run_ids=dossier.missing_report_run_ids,
        pending_delivery_run_ids=dossier.pending_delivery_run_ids,
        observed_surface_count=dossier.observed_surface_count,
        confirmed_findings=model.findings,
        proof_chains=tuple(proof_chains),
        reports=model.reports,
        runs=model.runs,
        delivery_outcomes=model.delivery_outcomes,
        blocks=tuple(blocks),
    )
    return view.model_copy(update={"projection_sha256": _view_hash(view)})


def render_report_export(
    source: ProjectDossierView | RunReportDetailView,
    *,
    format: str = "markdown",
) -> ReportExportView:
    """Render Markdown or JSON directly from the already-built canonical blocks."""

    normalized = format.strip().lower()
    if normalized not in {"markdown", "json"}:
        raise ValueError("report export format must be markdown or json")
    if isinstance(source, ProjectDossierView):
        artifact_kind = "project_dossier"
        safe_id = source.project_id.replace("/", "_")
        title = source.title or f"Project dossier {source.project_id}"
    else:
        artifact_kind = "run_report"
        safe_id = source.run_id.replace("/", "_")
        title = f"Run report {source.run_id}"

    if normalized == "json":
        content = json.dumps(
            source.model_dump(mode="json"),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        media_type = "application/json; charset=utf-8"
    else:
        content = _render_blocks_markdown(source, title=title)
        media_type = "text/markdown; charset=utf-8"

    suffix = "json" if normalized == "json" else "md"
    return ReportExportView(
        artifact_kind=artifact_kind,
        format=normalized,
        filename=f"{artifact_kind}-{safe_id}.{suffix}",
        media_type=media_type,
        content=content,
        content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        generated_at=source.generated_at,
        source_projection_sha256=source.projection_sha256,
    )


def _render_blocks_markdown(
    model: ProjectDossierView | RunReportDetailView,
    *,
    title: str,
) -> str:
    lines = [f"# {title}", ""]
    if model.projection_sha256:
        lines.extend((f"Projection SHA-256: `{model.projection_sha256}`", ""))
    for block in model.blocks:
        lines.extend((f"## {block.title or block.title_key}", ""))
        if block.availability != "available":
            lines.extend((f"Availability: {block.availability}" + (f" ({block.reason})" if block.reason else ""), ""))
        if block.summary:
            lines.extend((block.summary, ""))
        if isinstance(block, ProjectScopeReportBlock):
            lines.append(f"Risk mode: {block.risk_mode or 'unspecified'}")
            lines.append("Authorized roots: " + (", ".join(block.allowed_roots) or "none"))
            if block.roe_notes:
                lines.append(f"RoE notes: {block.roe_notes}")
            lines.extend((f"Config snapshot: `{block.config_snapshot_id}`", ""))
        elif isinstance(block, CoverageReportBlock):
            lines.extend((
                f"- Records: {block.record_count}",
                f"- Observed: {block.observed}",
                f"- Observed negative: {block.observed_negative}",
                f"- Unknown: {block.unknown}",
                f"- Blocked: {block.blocked}",
                f"- Unavailable: {block.unavailable}",
                f"- Unclassified observations: {block.unclassified_observations}",
                "",
            ))
        elif isinstance(block, ConfirmedFindingsReportBlock):
            if block.findings:
                for finding in block.findings:
                    lines.extend((
                        f"### {finding.title or finding.finding_id}",
                        finding.summary,
                        f"Run: `{finding.run_id}` · Finding: `{finding.finding_id}`",
                        "Evidence: " + (", ".join(finding.evidence_ids) or "none recorded"),
                        "Verdicts: " + (", ".join(finding.verdict_ids) or "none recorded"),
                        "",
                    ))
            else:
                lines.extend(("No Judge-confirmed findings were recorded.", ""))
        elif isinstance(block, RunSummaryReportBlock):
            lines.extend((
                f"- Status: {block.status}",
                f"- Terminal reason: {block.terminal_reason or 'none'}",
                f"- Task type: {block.task_type or 'unspecified'}",
                f"- Role / preset: {block.agent_role or 'unspecified'} / {block.preset_id or 'unspecified'}",
                f"- Environment / delivery: {block.environment_profile or 'unspecified'} / {block.delivery_mode or 'unspecified'}",
                f"- Adapter: {block.adapter_id or 'none'}",
                f"- Model: {block.provider_identity or 'not recorded'} / {block.model_identity or 'not recorded'}",
                "",
            ))
        elif isinstance(block, ProofReportBlock):
            if block.proof_chains:
                for chain in block.proof_chains:
                    lines.extend((
                        f"### {chain.finding_title or chain.finding_id}",
                        f"Status: {'complete' if chain.complete else 'incomplete'}",
                        "Missing nodes: " + (", ".join(chain.missing_nodes) or "none"),
                        "Claims: " + (", ".join(item.claim_id for item in chain.claims) or "none"),
                        "Evidence: " + (", ".join(item.evidence_id for item in chain.evidence) or "none"),
                        "Observations: " + (", ".join(item.observation_id for item in chain.observations) or "none"),
                        "Artifacts: " + (", ".join(item.artifact_id for item in chain.artifacts) or "none"),
                        "Verdicts: " + (", ".join(item.verdict_id for item in chain.verdicts) or "none"),
                        "",
                    ))
            else:
                lines.extend(("No confirmed proof chains were recorded.", ""))
        elif isinstance(block, DeliveryReportBlock):
            if block.contract:
                lines.append(f"Delivery mode: {block.contract.get('verification_mode', 'unspecified')}")
                lines.append(f"Adapter: {block.contract.get('adapter_id') or 'none'}")
            if block.outcome is not None:
                lines.extend((
                    f"Outcome: {block.outcome.status}",
                    f"Submission: {block.outcome.submission_id or 'none recorded'}",
                    f"Score: {block.outcome.score if block.outcome.score is not None else 'not scored'}",
                    f"Evaluator message: {block.outcome.evaluator_message or 'none recorded'}",
                ))
            else:
                lines.append("No delivery outcome was recorded.")
            lines.extend((f"Authority: {block.authority}", ""))
        elif isinstance(block, LimitationsReportBlock):
            if block.items:
                for item in block.items:
                    suffix = f" ({item.run_id})" if item.run_id else ""
                    detail = f": {item.detail}" if item.detail else ""
                    lines.append(f"- [{item.severity}] {item.code}{suffix}{detail}")
            else:
                lines.append("None recorded.")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


__all__ = [
    "build_project_dossier_view",
    "build_proof_chains",
    "build_run_report_detail",
    "render_report_export",
]
