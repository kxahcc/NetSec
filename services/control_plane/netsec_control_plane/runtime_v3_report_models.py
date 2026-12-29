"""Typed V4.3 report, dossier, proof-chain and export contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal, Union

from pydantic import Field

from netsec_runtime_v3_contracts import (
    ArtifactView,
    ClaimView,
    EvaluatorFeedbackView,
    EvidenceView,
    FindingView,
    ObservationView,
    VerdictView,
)

from .runtime_v3_product_base import ProductModel, utc_now
from .runtime_v3_product_models import (
    ProjectDeliveryOutcome,
    ProjectFinding,
    ProjectReportSummary,
    ProjectRunBrief,
    ProjectScopeSnapshot,
)


REPORT_DOSSIER_VIEW_SCHEMA_VERSION = "netsec.runtime_v3_project_dossier_view/1"
RUN_REPORT_DETAIL_SCHEMA_VERSION = "netsec.runtime_v3_run_report_detail/1"
PROOF_CHAIN_SCHEMA_VERSION = "netsec.runtime_v3_proof_chain/1"
REPORT_EXPORT_SCHEMA_VERSION = "netsec.runtime_v3_report_export/1"
REPORT_DOCUMENT_SCHEMA_VERSION = "netsec.runtime_v3_report_document/1"
ReportProfile = Literal[
    "ctf_writeup",
    "vulnerability_assessment",
    "technical_analysis",
    "recon_osint",
    "general_analysis",
    "project_dossier",
]


class ProofClaimNode(ProductModel):
    claim_id: str
    step: int = Field(default=0, ge=0)
    summary: str = ""
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)


class ProofEvidenceNode(ProductModel):
    evidence_id: str
    observation_id: str = ""
    kind: str = ""
    summary: str = ""
    action_summary: str = ""
    target: str = ""
    artifact_id: str = ""
    observed_at: datetime | None = None


class ProofObservationNode(ProductModel):
    observation_id: str
    sequence: int = Field(default=0, ge=0)
    kind: str = ""
    status: str = ""
    summary: str = ""
    target: str = ""
    trust_level: str = ""
    occurred_at: datetime | None = None


class ProofArtifactNode(ProductModel):
    artifact_id: str
    media_type: str = ""
    size: int = Field(default=0, ge=0)
    sha256: str = ""
    summary: str = ""
    download_uri: str = ""


class ProofVerdictNode(ProductModel):
    verdict_id: str
    claim_id: str
    canonical_finding_id: str
    status: Literal["accepted", "rejected", "inconclusive", "pending"]
    reason: str = ""
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    verifier_id: str = ""
    created_at: datetime | None = None


class ProofChainView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_proof_chain/1"
    ] = PROOF_CHAIN_SCHEMA_VERSION
    finding_id: str
    finding_title: str = ""
    finding_summary: str = ""
    verified_result: str = ""
    verified_result_source: str = ""
    run_id: str
    complete: bool = False
    accepted_verdict_count: int = Field(default=0, ge=0)
    missing_nodes: tuple[str, ...] = Field(default_factory=tuple)
    missing_reasons: tuple[str, ...] = Field(default_factory=tuple)
    claims: tuple[ProofClaimNode, ...] = Field(default_factory=tuple)
    evidence: tuple[ProofEvidenceNode, ...] = Field(default_factory=tuple)
    observations: tuple[ProofObservationNode, ...] = Field(default_factory=tuple)
    artifacts: tuple[ProofArtifactNode, ...] = Field(default_factory=tuple)
    verdicts: tuple[ProofVerdictNode, ...] = Field(default_factory=tuple)


class ReportBlockBase(ProductModel):
    block_id: str
    order: int = Field(default=0, ge=0)
    availability: Literal["available", "missing", "not_applicable"]
    reason: str = ""
    title_key: str
    title: str = ""
    summary: str = ""
    source_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    finding_ids: tuple[str, ...] = Field(default_factory=tuple)
    claim_ids: tuple[str, ...] = Field(default_factory=tuple)
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    verdict_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_ids: tuple[str, ...] = Field(default_factory=tuple)
    truncated: bool = False


class ProjectScopeReportBlock(ReportBlockBase):
    block_kind: Literal["project_scope"] = "project_scope"
    project_title: str = ""
    allowed_roots: tuple[str, ...] = Field(default_factory=tuple)
    roe_notes: str = ""
    risk_mode: str = ""
    config_snapshot_id: str = ""


class CoverageReportBlock(ReportBlockBase):
    block_kind: Literal["coverage"] = "coverage"
    surfaces: tuple[str, ...] = Field(default_factory=tuple)
    record_count: int = Field(default=0, ge=0)
    observed: int = Field(default=0, ge=0)
    observed_negative: int = Field(default=0, ge=0)
    unknown: int = Field(default=0, ge=0)
    blocked: int = Field(default=0, ge=0)
    unavailable: int = Field(default=0, ge=0)
    unclassified_observations: int = Field(default=0, ge=0)


class ConfirmedFindingsReportBlock(ReportBlockBase):
    block_kind: Literal["confirmed_findings"] = "confirmed_findings"
    findings: tuple[ProjectFinding, ...] = Field(default_factory=tuple)
    proof_chains: tuple[ProofChainView, ...] = Field(default_factory=tuple)
    delivery_outcomes: tuple[ProjectDeliveryOutcome, ...] = Field(default_factory=tuple)


class RunSummaryReportBlock(ReportBlockBase):
    block_kind: Literal["run_summary"] = "run_summary"
    objective: str = ""
    status: str = ""
    terminal_reason: str = ""
    task_type: str = ""
    agent_role: str = ""
    preset_id: str = ""
    target_context: str = ""
    continuity_mode: str = ""
    environment_profile: str = ""
    delivery_mode: str = ""
    adapter_id: str = ""
    model_identity: str = ""
    provider_identity: str = ""
    created_at: datetime | None = None
    updated_at: datetime | None = None


class ProofReportBlock(ReportBlockBase):
    block_kind: Literal["proof"] = "proof"
    proof_chains: tuple[ProofChainView, ...] = Field(default_factory=tuple)
    claim_count: int = Field(default=0, ge=0)
    evidence_count: int = Field(default=0, ge=0)
    verdict_count: int = Field(default=0, ge=0)
    artifact_count: int = Field(default=0, ge=0)


class DeliveryReportBlock(ReportBlockBase):
    block_kind: Literal["delivery"] = "delivery"
    contract: dict[str, Any] = Field(default_factory=dict)
    outcome: ProjectDeliveryOutcome | None = None
    evaluator_feedback: tuple[EvaluatorFeedbackView, ...] = Field(default_factory=tuple)
    authority: Literal["official_evaluator", "none"] = "none"


class ReportLimitationItem(ProductModel):
    code: str
    severity: Literal["info", "warning", "error"] = "info"
    run_id: str = ""
    detail: str = ""


class LimitationsReportBlock(ReportBlockBase):
    block_kind: Literal["limitations"] = "limitations"
    items: tuple[ReportLimitationItem, ...] = Field(default_factory=tuple)


class ReportDocumentView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_report_document/1"
    ] = REPORT_DOCUMENT_SCHEMA_VERSION
    language: Literal["zh-CN", "en-US"]
    profile: ReportProfile = "general_analysis"
    title: str
    filename: str
    archive_path: str
    markdown: str
    content_sha256: str


ReportBlock = Annotated[
    Union[
        ProjectScopeReportBlock,
        CoverageReportBlock,
        ConfirmedFindingsReportBlock,
        RunSummaryReportBlock,
        ProofReportBlock,
        DeliveryReportBlock,
        LimitationsReportBlock,
    ],
    Field(discriminator="block_kind"),
]


class ProjectDossierView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_dossier_view/1"
    ] = REPORT_DOSSIER_VIEW_SCHEMA_VERSION
    dossier_id: str
    project_id: str
    title: str = ""
    config_snapshot_id: str = ""
    config_version: int = Field(default=0, ge=0)
    scope_snapshot: ProjectScopeSnapshot
    generated_at: datetime = Field(default_factory=utc_now)
    status: Literal["empty", "partial", "complete"]
    confirmed_finding_record_ids: tuple[str, ...] = Field(default_factory=tuple)
    run_report_ids: tuple[str, ...] = Field(default_factory=tuple)
    source_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    missing_report_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    pending_delivery_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    observed_surface_count: int = Field(default=0, ge=0)
    confirmed_findings: tuple[ProjectFinding, ...] = Field(default_factory=tuple)
    proof_chains: tuple[ProofChainView, ...] = Field(default_factory=tuple)
    reports: tuple[ProjectReportSummary, ...] = Field(default_factory=tuple)
    runs: tuple[ProjectRunBrief, ...] = Field(default_factory=tuple)
    delivery_outcomes: tuple[ProjectDeliveryOutcome, ...] = Field(default_factory=tuple)
    documents: tuple[ReportDocumentView, ...] = Field(default_factory=tuple)
    blocks: tuple[ReportBlock, ...] = Field(default_factory=tuple)
    projection_sha256: str = ""


class RunReportDetailView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_run_report_detail/1"
    ] = RUN_REPORT_DETAIL_SCHEMA_VERSION
    project_id: str
    run_id: str
    report_id: str
    status: Literal["not_started", "pending", "final", "failed"]
    generated_at: datetime = Field(default_factory=utc_now)
    source_revision: int = Field(default=0, ge=0)
    source_sha256: str = ""
    content_sha256: str = ""
    projection_sha256: str = ""
    blocks: tuple[ReportBlock, ...] = Field(default_factory=tuple)
    proof_chains: tuple[ProofChainView, ...] = Field(default_factory=tuple)
    evidence: tuple[EvidenceView, ...] = Field(default_factory=tuple)
    claims: tuple[ClaimView, ...] = Field(default_factory=tuple)
    verdicts: tuple[VerdictView, ...] = Field(default_factory=tuple)
    findings: tuple[FindingView, ...] = Field(default_factory=tuple)
    artifacts: tuple[ArtifactView, ...] = Field(default_factory=tuple)
    observations: tuple[ObservationView, ...] = Field(default_factory=tuple)
    evaluator_feedback: tuple[EvaluatorFeedbackView, ...] = Field(default_factory=tuple)
    delivery_outcome: ProjectDeliveryOutcome | None = None
    canonical_markdown: str = ""
    documents: tuple[ReportDocumentView, ...] = Field(default_factory=tuple)


class ReportExportView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_report_export/1"
    ] = REPORT_EXPORT_SCHEMA_VERSION
    artifact_kind: Literal["project_dossier", "run_report"]
    format: Literal["markdown", "json"]
    filename: str
    media_type: str
    content: str
    content_sha256: str
    generated_at: datetime = Field(default_factory=utc_now)
    source_projection_sha256: str = ""


__all__ = [
    "ConfirmedFindingsReportBlock",
    "CoverageReportBlock",
    "DeliveryReportBlock",
    "LimitationsReportBlock",
    "PROOF_CHAIN_SCHEMA_VERSION",
    "ProjectDossierView",
    "ProjectScopeReportBlock",
    "ProofArtifactNode",
    "ProofChainView",
    "ProofClaimNode",
    "ProofEvidenceNode",
    "ProofObservationNode",
    "ProofReportBlock",
    "ProofVerdictNode",
    "REPORT_DOSSIER_VIEW_SCHEMA_VERSION",
    "REPORT_EXPORT_SCHEMA_VERSION",
    "RUN_REPORT_DETAIL_SCHEMA_VERSION",
    "ReportBlock",
    "ReportDocumentView",
    "ReportProfile",
    "REPORT_DOCUMENT_SCHEMA_VERSION",
    "ReportExportView",
    "ReportLimitationItem",
    "RunReportDetailView",
    "RunSummaryReportBlock",
]
