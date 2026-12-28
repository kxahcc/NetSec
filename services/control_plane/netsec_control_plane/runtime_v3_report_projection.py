"""Build V4.3 report blocks, proof chains, dossier views and exports."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from agent.verification.viewmodel import RuntimeV3ViewModelProjector
from agent.runtime.text_safety import readable_excerpt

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
    ReportDocumentView,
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
    detail = detail.model_copy(
        update={"documents": build_report_documents(detail)}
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
            delivery_outcomes=tuple(
                item
                for item in model.delivery_outcomes
                if item.status == "accepted" and item.answer
            ),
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
    view = view.model_copy(update={"documents": build_report_documents(view)})
    return view.model_copy(update={"projection_sha256": _view_hash(view)})


REPORT_LANGUAGES = ("zh-CN", "en-US")
REPORT_EVIDENCE_PREVIEW_LIMIT = 6


def _path_segment(value: Any, *, fallback: str) -> str:
    normalized = re.sub(
        r"[^a-z0-9]+",
        "-",
        str(value or "").casefold(),
    ).strip("-")
    return normalized[:96].strip("-") or fallback


def _clean_text(value: Any, *, limit: int = 420) -> str:
    return readable_excerpt(str(value or ""), limit=limit)


def _one_line(value: Any, *, limit: int = 240) -> str:
    return re.sub(r"\s+", " ", _clean_text(value, limit=limit)).strip()


def _markdown_cell(value: Any, *, limit: int = 180) -> str:
    return _one_line(value, limit=limit).replace("|", "\\|")


def _finding_heading(
    *,
    title: Any,
    summary: Any,
    index: int,
    language: str,
) -> str:
    normalized_title = _one_line(title, limit=180)
    normalized_summary = _one_line(summary, limit=240)
    if (
        not normalized_title
        or not normalized_summary
        or normalized_title.rstrip("…") in normalized_summary
    ):
        return f"发现 {index}" if language == "zh-CN" else f"Finding {index}"
    return normalized_title


def _verified_run_outcome(outcome: Any) -> Any | None:
    if (
        outcome is not None
        and outcome.status == "accepted"
        and outcome.answer_present
        and outcome.answer
        and outcome.terminal_status == "succeeded"
        and outcome.terminal_reason == "evaluator_accepted"
    ):
        return outcome
    return None


def _document(
    *,
    language: str,
    title: str,
    filename: str,
    archive_path: str,
    lines: list[str],
) -> ReportDocumentView:
    markdown = "\n".join(lines).rstrip() + "\n"
    return ReportDocumentView(
        language=language,  # type: ignore[arg-type]
        title=title,
        filename=filename,
        archive_path=archive_path,
        markdown=markdown,
        content_sha256=hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
    )


def _run_report_document(
    model: RunReportDetailView,
    *,
    language: str,
) -> ReportDocumentView:
    zh = language == "zh-CN"
    summary_block = next(
        (block for block in model.blocks if block.block_kind == "run_summary"),
        None,
    )
    delivery_block = next(
        (block for block in model.blocks if block.block_kind == "delivery"),
        None,
    )
    limitations_block = next(
        (block for block in model.blocks if block.block_kind == "limitations"),
        None,
    )
    outcome = model.delivery_outcome
    verified = _verified_run_outcome(outcome)
    chains = tuple(model.proof_chains)
    finding_count = len(chains) or len(model.findings)
    evidence_count = len(model.evidence)
    artifact_count = len(model.artifacts)
    limitations = limitations_block.items if limitations_block is not None else ()
    title = f"运行报告：{model.run_id}" if zh else f"Run Report: {model.run_id}"
    lines = [
        f"# {title}",
        "",
        f"**{'项目' if zh else 'Project'}:** `{model.project_id}` · "
        f"**{'运行' if zh else 'Run'}:** `{model.run_id}`",
        "",
        f"## {'执行摘要' if zh else 'Executive Summary'}",
        "",
    ]
    if zh:
        delivery_text = (
            "官方 Evaluator 已接受交付"
            if verified is not None
            else f"外部验收状态为 {outcome.status}" if outcome is not None
            else "没有外部验收记录"
        )
        lines.append(
            f"本次运行记录了 **{finding_count}** 项确认发现、**{evidence_count}** 条规范化证据和 "
            f"**{artifact_count}** 个产物；{delivery_text}，并记录了 **{len(limitations)}** 项限制或缺失项。"
        )
        if verified is not None:
            lines.append(f"官方已接受结果：`{verified.answer}`。")
    else:
        delivery_text = (
            "the official evaluator accepted the delivery"
            if verified is not None
            else f"delivery status is {outcome.status}" if outcome is not None
            else "no external delivery outcome is recorded"
        )
        lines.append(
            f"This Run records **{finding_count}** confirmed finding(s), **{evidence_count}** normalized "
            f"evidence item(s) and **{artifact_count}** artifact(s); {delivery_text}, with "
            f"**{len(limitations)}** recorded limitation(s)."
        )
        if verified is not None:
            lines.append(f"Officially accepted result: `{verified.answer}`.")
    lines.extend(("", f"## {'已验证结果' if zh else 'Verified Result'}", ""))
    if verified is not None:
        lines.extend((
            f"- **{'结果' if zh else 'Result'}:** `{verified.answer}`",
            f"- **{'来源' if zh else 'Source'}:** `{verified.terminal_reason or 'evaluator_accepted'}`",
            f"- **{'终态序号' if zh else 'Terminal sequence'}:** `{verified.sequence}`",
            f"- **{'结果 SHA-256' if zh else 'Result SHA-256'}:** `{verified.answer_sha256}`",
        ))
        if verified.submission_id:
            lines.append(
                f"- **{'提交 ID' if zh else 'Submission ID'}:** `{verified.submission_id}`"
            )
    else:
        lines.append(
            "未记录官方已接受的提交结果。"
            if zh
            else "No officially accepted submitted result was recorded."
        )
    lines.extend(("", f"## {'运行摘要' if zh else 'Run summary'}", ""))
    if summary_block is not None and summary_block.block_kind == "run_summary":
        lines.extend((
            f"- **{'目标' if zh else 'Objective'}:** {_clean_text(summary_block.objective, limit=900)}",
            f"- **{'状态' if zh else 'Status'}:** `{summary_block.status}`",
            f"- **{'终止原因' if zh else 'Termination reason'}:** `{summary_block.terminal_reason or 'none'}`",
            f"- **{'任务类型' if zh else 'Task type'}:** `{summary_block.task_type or 'unspecified'}`",
            f"- **{'角色 / Preset' if zh else 'Role / preset'}:** "
            f"`{summary_block.agent_role or 'unspecified'}` / `{summary_block.preset_id or 'unspecified'}`",
            f"- **{'环境 / 交付模式' if zh else 'Environment / delivery'}:** "
            f"`{summary_block.environment_profile or 'unspecified'}` / "
            f"`{summary_block.delivery_mode or 'unspecified'}`",
            f"- **{'适配器' if zh else 'Adapter'}:** `{summary_block.adapter_id or 'none'}`",
            f"- **{'模型' if zh else 'Model'}:** "
            f"`{summary_block.provider_identity or 'not recorded'}` / "
            f"`{summary_block.model_identity or 'not recorded'}`",
        ))
    else:
        lines.append(
            "未记录运行摘要。"
            if zh
            else "No Run summary block was recorded."
        )
    lines.extend(("", f"## {'确认发现与证明链' if zh else 'Findings and proof chains'}", ""))
    if chains:
        for index, chain in enumerate(chains, start=1):
            lines.extend((
                f"### {_finding_heading(title=chain.finding_title or chain.finding_id, summary=chain.finding_summary, index=index, language=language)}",
                "",
                _clean_text(chain.finding_summary, limit=360)
                or ("未记录摘要。" if zh else "No summary was recorded."),
                "",
                f"- **{'证明链' if zh else 'Proof chain'}:** "
                f"{'完整' if zh and chain.complete else '不完整' if zh else 'complete' if chain.complete else 'incomplete'}",
                f"- **{'已接受判定' if zh else 'Accepted verdicts'}:** `{chain.accepted_verdict_count}`",
                f"- **{'证据 / 产物' if zh else 'Evidence / artifacts'}:** "
                f"`{len(chain.evidence)}` / `{len(chain.artifacts)}`",
                "",
            ))
    else:
        lines.append(
            "未记录经 Judge 确认的发现。"
            if zh
            else "No Judge-confirmed finding was recorded."
        )
        lines.append("")
    lines.extend((f"## {'证据概览' if zh else 'Evidence overview'}", ""))
    if model.evidence:
        evidence_by_id = {item.evidence_id: item for item in model.evidence}
        preferred_ids = [
            evidence.evidence_id
            for chain in chains
            for evidence in chain.evidence
        ]
        preview_ids = list(dict.fromkeys(preferred_ids))
        preview_evidence = [
            evidence_by_id[evidence_id]
            for evidence_id in preview_ids
            if evidence_id in evidence_by_id
        ][:REPORT_EVIDENCE_PREVIEW_LIMIT]
        if len(preview_evidence) < REPORT_EVIDENCE_PREVIEW_LIMIT:
            selected_ids = {item.evidence_id for item in preview_evidence}
            preview_evidence.extend(
                item
                for item in model.evidence
                if item.evidence_id not in selected_ids
            )
            preview_evidence = preview_evidence[:REPORT_EVIDENCE_PREVIEW_LIMIT]
        for item in preview_evidence:
            summary = _one_line(item.summary, limit=180) or (
                "无摘要" if zh else "no summary"
            )
            target = _one_line(item.target, limit=140) or (
                "未记录目标" if zh else "no target"
            )
            lines.append(
                f"- **{_one_line(item.kind, limit=48) or 'evidence'}** · "
                f"`{target}` — {summary}"
            )
        remaining = len(model.evidence) - len(preview_evidence)
        if remaining > 0:
            lines.append("")
            lines.append(
                f"另有 **{remaining}** 条规范化证据保留在“证据与证明”视图与 JSON 技术导出中。"
                if zh
                else f"The remaining **{remaining}** normalized evidence item(s) remain in the Evidence and proof view and JSON technical export."
            )
    else:
        lines.append("未记录规范化证据。" if zh else "No normalized evidence was recorded.")
    lines.extend(("", f"## {'交付与外部验收' if zh else 'Delivery and evaluator'}", ""))
    if outcome is not None:
        lines.extend((
            f"- **{'交付状态' if zh else 'Delivery status'}:** `{outcome.status}`",
            f"- **{'交付模式' if zh else 'Delivery mode'}:** `{outcome.delivery_mode or 'none'}`",
            f"- **{'适配器' if zh else 'Adapter'}:** `{outcome.adapter_id or 'none'}`",
            f"- **{'提交 ID' if zh else 'Submission ID'}:** `{outcome.submission_id or 'none recorded'}`",
            f"- **{'分数' if zh else 'Score'}:** "
            f"`{outcome.score if outcome.score is not None else 'not scored'}`",
            f"- **{'Evaluator 信息' if zh else 'Evaluator message'}:** "
            f"{_one_line(outcome.evaluator_message, limit=360) or ('未记录' if zh else 'none recorded')}",
        ))
    else:
        lines.append(
            "未记录交付结果。"
            if zh
            else "No delivery outcome was recorded."
        )
    if delivery_block is not None and delivery_block.block_kind == "delivery":
        lines.append(
            f"- **{'验收权威' if zh else 'Authority'}:** `{delivery_block.authority}`"
        )
    lines.extend(("", f"## {'限制与缺失项' if zh else 'Limitations'}", ""))
    if limitations:
        for item in limitations:
            detail = f" — {_one_line(item.detail, limit=280)}" if item.detail else ""
            lines.append(
                f"- **{item.severity}** · `{item.code}`{detail}"
            )
    else:
        lines.append("未记录额外限制。" if zh else "No additional limitations were recorded.")
    lines.extend(("", f"## {'溯源' if zh else 'Provenance'}", ""))
    lines.extend((
        f"- **Report ID:** `{model.report_id}`",
        f"- **Report status:** `{model.status}`",
        f"- **Content SHA-256:** `{model.content_sha256 or 'not recorded'}`",
        f"- **Source SHA-256:** `{model.source_sha256 or 'not recorded'}`",
        f"- **Source revision:** `{model.source_revision}`",
    ))
    safe_project = _path_segment(model.project_id, fallback="project")
    safe_run = _path_segment(model.run_id, fallback="run")
    filename = f"report.{language}.md"
    return _document(
        language=language,
        title=title,
        filename=filename,
        archive_path=f"reports/{safe_project}/{safe_run}/{filename}",
        lines=lines,
    )
def _dossier_report_document(
    model: ProjectDossierView,
    *,
    language: str,
) -> ReportDocumentView:
    zh = language == "zh-CN"
    scope_block = next(
        (block for block in model.blocks if block.block_kind == "project_scope"),
        None,
    )
    coverage_block = next(
        (block for block in model.blocks if block.block_kind == "coverage"),
        None,
    )
    limitations_block = next(
        (block for block in model.blocks if block.block_kind == "limitations"),
        None,
    )
    limitations = limitations_block.items if limitations_block is not None else ()
    accepted_outcomes = tuple(
        item
        for item in model.delivery_outcomes
        if item.status == "accepted"
        and item.answer_present
        and item.answer
        and item.terminal_status == "succeeded"
        and item.terminal_reason == "evaluator_accepted"
    )
    title = (
        f"项目交付卷宗：{model.title or model.project_id}"
        if zh
        else f"Project Delivery Dossier: {model.title or model.project_id}"
    )
    lines = [
        f"# {title}",
        "",
        f"**{'项目' if zh else 'Project'}:** `{model.project_id}` · "
        f"**{'卷宗' if zh else 'Dossier'}:** `{model.dossier_id}`",
        "",
        f"## {'执行摘要' if zh else 'Executive Summary'}",
        "",
    ]
    if zh:
        lines.append(
            f"本卷宗汇总 **{len(model.source_run_ids)}** 个来源运行、"
            f"**{len(model.confirmed_findings)}** 项确认发现和 "
            f"**{len(model.run_report_ids)}** 份最终报告；卷宗状态为 `{model.status}`，"
            f"并记录 **{len(accepted_outcomes)}** 项官方已接受交付结果。"
        )
    else:
        lines.append(
            f"This dossier aggregates **{len(model.source_run_ids)}** source Run(s), "
            f"**{len(model.confirmed_findings)}** confirmed finding(s) and "
            f"**{len(model.run_report_ids)}** final report(s). Its status is `{model.status}` "
            f"and it records **{len(accepted_outcomes)}** officially accepted delivery result(s)."
        )
    lines.extend(("", f"## {'授权范围与 RoE' if zh else 'Authorized scope and RoE'}", ""))
    if scope_block is not None and scope_block.block_kind == "project_scope":
        roots = ", ".join(
            f"`{_one_line(root, limit=140)}`" for root in scope_block.allowed_roots
        ) or ("未记录" if zh else "none recorded")
        lines.extend((
            f"- **{'项目标题' if zh else 'Project title'}:** "
            f"{_one_line(scope_block.project_title or model.title, limit=180) or ('未记录' if zh else 'not recorded')}",
            f"- **{'授权根' if zh else 'Authorized roots'}:** {roots}",
            f"- **{'风险模式' if zh else 'Risk mode'}:** `{scope_block.risk_mode or 'unspecified'}`",
            f"- **{'RoE' if zh else 'RoE notes'}:** "
            f"{_one_line(scope_block.roe_notes, limit=360) or ('未记录' if zh else 'none recorded')}",
            f"- **{'配置快照' if zh else 'Config snapshot'}:** "
            f"`{scope_block.config_snapshot_id or 'not recorded'}`",
        ))
    else:
        lines.append("未记录授权范围。" if zh else "No authorized scope block was recorded.")
    lines.extend(("", f"## {'覆盖情况' if zh else 'Coverage'}", ""))
    if coverage_block is not None and coverage_block.block_kind == "coverage":
        lines.extend((
            f"- **{'覆盖记录' if zh else 'Coverage records'}:** `{coverage_block.record_count}`",
            f"- **{'已观察 / 阴性观察' if zh else 'Observed / observed negative'}:** "
            f"`{coverage_block.observed}` / `{coverage_block.observed_negative}`",
            f"- **{'未知 / 阻塞 / 不可用' if zh else 'Unknown / blocked / unavailable'}:** "
            f"`{coverage_block.unknown}` / `{coverage_block.blocked}` / "
            f"`{coverage_block.unavailable}`",
            f"- **{'未分类观察' if zh else 'Unclassified observations'}:** "
            f"`{coverage_block.unclassified_observations}`",
        ))
        if coverage_block.surfaces:
            lines.append(
                f"- **{'已观察表面' if zh else 'Observed surfaces'}:** "
                + ", ".join(
                    f"`{_one_line(item, limit=72)}`"
                    for item in coverage_block.surfaces[:20]
                )
            )
    else:
        lines.append("未记录覆盖数据。" if zh else "No coverage records were observed.")
    lines.extend(("", f"## {'已验证交付结果' if zh else 'Verified delivery outcomes'}", ""))
    if accepted_outcomes:
        for outcome in accepted_outcomes:
            lines.extend((
                f"### Run `{outcome.run_id}`",
                "",
                f"- **{'已接受结果' if zh else 'Accepted result'}:** `{outcome.answer}`",
                f"- **{'提交 ID' if zh else 'Submission ID'}:** "
                f"`{outcome.submission_id or 'not recorded'}`",
                f"- **{'结果 SHA-256' if zh else 'Result SHA-256'}:** `{outcome.answer_sha256}`",
                f"- **{'终态序号' if zh else 'Terminal sequence'}:** `{outcome.sequence}`",
                "",
            ))
    else:
        lines.append(
            "未记录官方已接受的提交结果。"
            if zh
            else "No officially accepted submitted result was recorded."
        )
    lines.extend(("", f"## {'确认发现' if zh else 'Confirmed findings'}", ""))
    if model.confirmed_findings:
        chains = {chain.finding_id: chain for chain in model.proof_chains}
        for index, finding in enumerate(model.confirmed_findings, start=1):
            chain = chains.get(finding.finding_id)
            proof_label = (
                "未记录"
                if chain is None
                else "完整"
                if chain.complete
                else "不完整"
            ) if zh else (
                "not recorded"
                if chain is None
                else "complete"
                if chain.complete
                else "incomplete"
            )
            lines.extend((
                f"### {_finding_heading(title=finding.title or finding.finding_id, summary=finding.summary, index=index, language=language)}",
                "",
                _clean_text(finding.summary, limit=360)
                or ("未记录摘要。" if zh else "No summary was recorded."),
                "",
                f"- **{'来源运行' if zh else 'Source Run'}:** `{finding.run_id}`",
                f"- **{'证据数量' if zh else 'Evidence count'}:** `{len(finding.evidence_ids)}`",
                f"- **{'证明链' if zh else 'Proof chain'}:** {proof_label}",
                "",
            ))
    else:
        lines.append(
            "未记录经 Judge 确认的发现。"
            if zh
            else "No Judge-confirmed finding was recorded."
        )
    lines.extend(("", f"## {'来源运行与报告' if zh else 'Source runs and reports'}", ""))
    status_counts: dict[str, int] = {}
    for run in model.runs:
        status_counts[run.status] = status_counts.get(run.status, 0) + 1
    if status_counts:
        lines.append(
            f"- **{'运行状态分布' if zh else 'Run status distribution'}:** "
            + ", ".join(
                f"`{key}`={value}" for key, value in sorted(status_counts.items())
            )
        )
    lines.extend((
        f"- **{'最终报告' if zh else 'Final reports'}:** `{len(model.run_report_ids)}`",
        f"- **{'缺失报告' if zh else 'Missing reports'}:** `{len(model.missing_report_run_ids)}`",
        f"- **{'待确认交付' if zh else 'Pending delivery'}:** `{len(model.pending_delivery_run_ids)}`",
        f"- **{'已观察表面数' if zh else 'Observed surface count'}:** `{model.observed_surface_count}`",
    ))
    lines.extend(("", f"## {'限制与缺失项' if zh else 'Limitations'}", ""))
    if limitations:
        for item in limitations:
            detail = f" — {_one_line(item.detail, limit=280)}" if item.detail else ""
            suffix = f" (`{item.run_id}`)" if item.run_id else ""
            lines.append(f"- **{item.severity}** · `{item.code}`{suffix}{detail}")
    else:
        lines.append("未记录额外限制。" if zh else "No additional limitations were recorded.")
    lines.extend(("", f"## {'溯源' if zh else 'Provenance'}", ""))
    lines.extend((
        f"- **Dossier status:** `{model.status}`",
        f"- **Config snapshot:** `{model.config_snapshot_id or 'not recorded'}`",
        f"- **Config version:** `{model.config_version}`",
        "- **Complete graph, hashes and source identifiers:** available in the UI and JSON export.",
    ))
    safe_project = _path_segment(model.project_id, fallback="project")
    filename = f"dossier.{language}.md"
    return _document(
        language=language,
        title=title,
        filename=filename,
        archive_path=f"reports/{safe_project}/{filename}",
        lines=lines,
    )


def build_report_documents(
    model: ProjectDossierView | RunReportDetailView,
) -> tuple[ReportDocumentView, ...]:
    if isinstance(model, RunReportDetailView):
        return tuple(
            _run_report_document(model, language=language)
            for language in REPORT_LANGUAGES
        )
    return tuple(
        _dossier_report_document(model, language=language)
        for language in REPORT_LANGUAGES
    )


def render_report_export(
    source: ProjectDossierView | RunReportDetailView,
    *,
    format: str = "markdown",
    language: str = "en-US",
) -> ReportExportView:
    """Export a professional readable document or the complete typed projection."""

    normalized = format.strip().lower()
    if normalized not in {"markdown", "json"}:
        raise ValueError("report export format must be markdown or json")
    if isinstance(source, ProjectDossierView):
        artifact_kind = "project_dossier"
    else:
        artifact_kind = "run_report"

    if normalized == "json":
        content = json.dumps(
            source.model_dump(mode="json"),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        media_type = "application/json; charset=utf-8"
        safe_project = _path_segment(source.project_id, fallback="project")
        if isinstance(source, RunReportDetailView):
            safe_run = _path_segment(source.run_id, fallback="run")
            filename = f"{safe_project}--{safe_run}--technical-projection.json"
        else:
            filename = f"{safe_project}--dossier--technical-projection.json"
    else:
        normalized_language = language.strip()
        if normalized_language not in REPORT_LANGUAGES:
            raise ValueError("report language must be zh-CN or en-US")
        documents = source.documents or build_report_documents(source)
        selected = next(
            (item for item in documents if item.language == normalized_language),
            documents[0],
        )
        content = selected.markdown
        media_type = "text/markdown; charset=utf-8"
        safe_project = _path_segment(source.project_id, fallback="project")
        if isinstance(source, RunReportDetailView):
            safe_run = _path_segment(source.run_id, fallback="run")
            filename = f"{safe_project}--{safe_run}--report.{selected.language}.md"
        else:
            filename = f"{safe_project}--dossier.{selected.language}.md"

    return ReportExportView(
        artifact_kind=artifact_kind,
        format=normalized,
        filename=filename,
        media_type=media_type,
        content=content,
        content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        generated_at=source.generated_at,
        source_projection_sha256=source.projection_sha256,
    )


__all__ = [
    "build_project_dossier_view",
    "build_proof_chains",
    "build_report_documents",
    "build_run_report_detail",
    "render_report_export",
]
