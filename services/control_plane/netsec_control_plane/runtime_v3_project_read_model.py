"""Rebuildable project read model over authoritative Runtime V3 events."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from agent.runtime import RuntimeV3ViewModelProjector

from .runtime_v3_product_models import (
    CapabilityAsset,
    ProjectAsset,
    ProjectConfigSnapshot,
    ProjectCoverageRecord,
    ProjectDeliveryOutcome,
    ProjectFinding,
    ProjectReadModel,
    ProjectReportSummary,
    ProjectRunBrief,
    utc_now,
)
from .runtime_v3_product_store import RuntimeV3ProductStore
from .runtime_v3_product_utils import canonical_sha256, stable_id
from .runtime_v3_project_capability_projection import (
    run_capability_results,
)
from .runtime_v3_project_delivery_projection import build_run_delivery_outcome, _dossier
from .runtime_v3_project_runtime_views import (
    _project_runs,
    _run_brief,
    build_project_run_briefs,
)
from .runtime_v3_project_agent_tree import build_run_agent_tree

__all__ = [
    "build_project_capability_results",
    "build_project_read_model",
    "build_project_run_briefs",
    "build_run_agent_tree",
    "canonical_asset_key",
]


def canonical_asset_key(asset_type: str, asset_value: str) -> str:
    value = str(asset_value).strip()
    if asset_type in {"domain", "ip", "cidr", "network_address"}:
        value = value.casefold().rstrip(".")
    return stable_id("asset", [asset_type, value])


def _asset_key(asset: CapabilityAsset) -> str:
    return canonical_asset_key(asset.asset_type, asset.value)


def _coverage_key(surface: str, subject: str) -> str:
    return stable_id("cov", [surface, subject.strip().casefold()])


def _artifact_ids_for_evidence(
    evidence_by_id: dict[str, Any],
    evidence_ids: tuple[str, ...],
) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                str(evidence_by_id[evidence_id].artifact_id)
                for evidence_id in evidence_ids
                if evidence_id in evidence_by_id
                and str(evidence_by_id[evidence_id].artifact_id or "")
            }
        )
    )


def build_project_capability_results(
    project_id: str,
    *,
    runtime_store: Any,
    product_store: RuntimeV3ProductStore,
    run_id: str = "",
) -> tuple[Any, ...]:
    results: list[Any] = []
    for current_run_id, task, _row in _project_runs(project_id, runtime_store):
        if run_id and current_run_id != run_id:
            continue
        events = runtime_store.events(current_run_id)
        results.extend(
            run_capability_results(
                project_id=project_id,
                run_id=current_run_id,
                task=task,
                events=events,
            )
        )
    results.sort(
        key=lambda item: (item.observed_at, item.run_id, item.observation_id),
        reverse=True,
    )
    return tuple(results)


def _merge_asset(
    current: ProjectAsset | None,
    asset: CapabilityAsset,
    *,
    key: str,
    run_id: str,
    observation_id: str,
    capability_id: str,
    result_kind: str,
    evidence_ids: tuple[str, ...],
    artifact_ids: tuple[str, ...],
    observed_at: datetime,
) -> ProjectAsset:
    if current is None:
        return ProjectAsset(
            asset_key=key,
            asset_type=asset.asset_type,
            value=asset.value,
            attributes=dict(asset.attributes),
            confidence=asset.confidence,
            first_seen_at=observed_at,
            last_seen_at=observed_at,
            run_ids=(run_id,),
            observation_ids=(observation_id,),
            evidence_ids=evidence_ids,
            artifact_ids=artifact_ids,
            capabilities=(capability_id,) if capability_id else (),
            result_kinds=(result_kind,) if result_kind else (),
        )
    attributes = {**current.attributes, **asset.attributes}
    return current.model_copy(
        update={
            "attributes": attributes,
            "confidence": (
                asset.confidence
                if asset.confidence is not None
                and (
                    current.confidence is None
                    or asset.confidence >= current.confidence
                )
                else current.confidence
            ),
            "first_seen_at": min(current.first_seen_at, observed_at),
            "last_seen_at": max(current.last_seen_at, observed_at),
            "run_ids": tuple(sorted({*current.run_ids, run_id})),
            "observation_ids": tuple(
                sorted({*current.observation_ids, observation_id})
            ),
            "evidence_ids": tuple(
                sorted({*current.evidence_ids, *evidence_ids})
            ),
            "artifact_ids": tuple(
                sorted({*current.artifact_ids, *artifact_ids})
            ),
            "capabilities": tuple(
                sorted(
                    {
                        *current.capabilities,
                        *([capability_id] if capability_id else []),
                    }
                )
            ),
            "result_kinds": tuple(
                sorted(
                    {
                        *current.result_kinds,
                        *([result_kind] if result_kind else []),
                    }
                )
            ),
        }
    )


def _merge_coverage(
    current: ProjectCoverageRecord | None,
    coverage: Any,
    *,
    key: str,
    run_id: str,
    observation_id: str,
    evidence_ids: tuple[str, ...],
    artifact_ids: tuple[str, ...],
    observed_at: datetime,
) -> ProjectCoverageRecord:
    if current is None:
        return ProjectCoverageRecord(
            coverage_key=key,
            surface=coverage.surface,
            subject=coverage.subject,
            state=coverage.state,
            summary=coverage.summary,
            details=dict(coverage.details),
            observation_count=1,
            run_ids=(run_id,),
            observation_ids=(observation_id,),
            evidence_ids=evidence_ids,
            artifact_ids=artifact_ids,
            last_observed_at=observed_at,
        )
    take_latest = observed_at >= current.last_observed_at
    return current.model_copy(
        update={
            "state": coverage.state if take_latest else current.state,
            "summary": coverage.summary if take_latest else current.summary,
            "details": (
                {**current.details, **coverage.details}
                if take_latest
                else current.details
            ),
            "observation_count": current.observation_count + 1,
            "run_ids": tuple(sorted({*current.run_ids, run_id})),
            "observation_ids": tuple(
                sorted({*current.observation_ids, observation_id})
            ),
            "evidence_ids": tuple(
                sorted({*current.evidence_ids, *evidence_ids})
            ),
            "artifact_ids": tuple(
                sorted({*current.artifact_ids, *artifact_ids})
            ),
            "last_observed_at": max(current.last_observed_at, observed_at),
        }
    )



def build_project_read_model(
    project_id: str,
    config: ProjectConfigSnapshot,
    *,
    runtime_store: Any,
    product_store: RuntimeV3ProductStore,
    generated_at: datetime | None = None,
) -> ProjectReadModel:
    """Rebuild the full project projection from canonical Runtime V3 events."""

    now = generated_at or utc_now()
    projector = RuntimeV3ViewModelProjector()
    assets_by_key: dict[str, ProjectAsset] = {}
    coverage_by_key: dict[str, ProjectCoverageRecord] = {}
    findings: list[ProjectFinding] = []
    reports: list[ProjectReportSummary] = []
    deliveries: list[ProjectDeliveryOutcome] = []
    briefs: list[ProjectRunBrief] = []
    observation_count = 0
    unclassified_count = 0
    for run_id, task, row in _project_runs(project_id, runtime_store):
        view = projector.project(run_id, runtime_store)
        events = runtime_store.events(run_id)
        brief = _run_brief(
            project_id=project_id,
            run_id=run_id,
            task=task,
            run_row=row,
            view=view,
            product_store=product_store,
        )
        briefs.append(brief)
        results = run_capability_results(
            project_id=project_id,
            run_id=run_id,
            task=task,
            events=events,
        )
        evidence_by_id = {
            item.evidence_id: item
            for item in (getattr(view, "evidence", ()) or ())
        }
        observation_count += len(results)
        for result in results:
            artifact_ids = _artifact_ids_for_evidence(
                evidence_by_id,
                result.evidence_ids,
            )
            if result.unclassified:
                unclassified_count += 1
            for asset in result.assets:
                key = _asset_key(asset)
                assets_by_key[key] = _merge_asset(
                    assets_by_key.get(key),
                    asset,
                    key=key,
                    run_id=run_id,
                    observation_id=result.observation_id,
                    capability_id=result.capability_id,
                    result_kind=result.result_kind,
                    evidence_ids=result.evidence_ids,
                    artifact_ids=artifact_ids,
                    observed_at=result.observed_at,
                )
            for coverage in result.coverage:
                key = _coverage_key(coverage.surface, coverage.subject)
                coverage_by_key[key] = _merge_coverage(
                    coverage_by_key.get(key),
                    coverage,
                    key=key,
                    run_id=run_id,
                    observation_id=result.observation_id,
                    evidence_ids=result.evidence_ids,
                    artifact_ids=artifact_ids,
                    observed_at=result.observed_at,
                )
        accepted_verdict_ids = {
            verdict.verdict_id
            for verdict in view.verdicts
            if verdict.status == "accepted"
        }
        for finding in view.findings:
            if not (accepted_verdict_ids & set(finding.verdict_ids)):
                continue
            findings.append(
                ProjectFinding(
                    record_id=stable_id("finding", [run_id, finding.finding_id]),
                    finding_id=finding.finding_id,
                    run_id=run_id,
                    title=finding.title,
                    summary=finding.summary,
                    verified_result=finding.verified_result,
                    verified_result_source=finding.verified_result_source,
                    evidence_ids=finding.evidence_ids,
                    artifact_ids=_artifact_ids_for_evidence(
                        evidence_by_id,
                        finding.evidence_ids,
                    ),
                    verdict_ids=finding.verdict_ids,
                    provenance_ids=finding.provenance_ids,
                    aliases=finding.aliases,
                    created_at=finding.created_at,
                )
            )
        reports.append(
            ProjectReportSummary(
                run_id=run_id,
                report_id=view.report.report_id,
                status=view.report.status,
                generated_at=view.report.generated_at,
                source_revision=view.report.source_revision,
                source_sha256=view.report.source_sha256,
                content_sha256=view.report.content_sha256,
            )
        )
        delivery = build_run_delivery_outcome(
            run_id=run_id,
            task=task,
            events=events,
            product_store=product_store,
        )
        if delivery is not None:
            deliveries.append(delivery)

    briefs_tuple = tuple(
        sorted(
            briefs,
            key=lambda item: (
                item.updated_at or datetime.min.replace(tzinfo=timezone.utc),
                item.run_id,
            ),
            reverse=True,
        )
    )
    assets_tuple = tuple(
        sorted(assets_by_key.values(), key=lambda item: (item.asset_type, item.value))
    )
    coverage_tuple = tuple(
        sorted(
            coverage_by_key.values(),
            key=lambda item: (item.surface, item.subject),
        )
    )
    findings_tuple = tuple(
        sorted(findings, key=lambda item: (item.created_at, item.record_id))
    )
    reports_tuple = tuple(sorted(reports, key=lambda item: item.run_id))
    deliveries_tuple = tuple(sorted(deliveries, key=lambda item: item.run_id))
    dossier = _dossier(
        project_id=project_id,
        briefs=briefs_tuple,
        findings=findings_tuple,
        reports=reports_tuple,
        deliveries=deliveries_tuple,
        coverage=coverage_tuple,
    )
    payload = {
        "project_id": project_id,
        "config_snapshot_id": config.config_snapshot_id,
        "scope_snapshot_id": config.scope_snapshot.snapshot_id,
        "policy_sha256": config.policy_sha256,
        "runs": briefs_tuple,
        "assets": assets_tuple,
        "coverage": coverage_tuple,
        "findings": findings_tuple,
        "reports": reports_tuple,
        "delivery_outcomes": deliveries_tuple,
        "dossier": dossier.model_dump(exclude={"generated_at"}),
    }
    projection_sha256 = canonical_sha256(payload)
    dossier = dossier.model_copy(update={"projection_sha256": projection_sha256})
    return ProjectReadModel(
        project_id=project_id,
        generated_at=now,
        config_snapshot_id=config.config_snapshot_id,
        scope_snapshot_id=config.scope_snapshot.snapshot_id,
        policy_sha256=config.policy_sha256,
        run_count=len(briefs_tuple),
        work_session_count=len(
            product_store.list_work_sessions(project_id=project_id)
        ),
        observation_count=observation_count,
        unclassified_observation_count=unclassified_count,
        assets=assets_tuple,
        coverage=coverage_tuple,
        findings=findings_tuple,
        reports=reports_tuple,
        delivery_outcomes=deliveries_tuple,
        runs=briefs_tuple,
        dossier=dossier,
        projection_sha256=projection_sha256,
    )
