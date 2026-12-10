from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import EvidenceLedger  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ArtifactRef,
    EvidenceRef,
    JudgeDecision,
    Observation,
)


def _observation(observation_id: str, evidence_id: str, *, kind: str = "http_response") -> Observation:
    artifact = ArtifactRef(
        artifact_id=f"artifact-{observation_id}",
        uri=f"artifact://{observation_id}",
        media_type="text/plain",
        summary="response",
    )
    return Observation(
        observation_id=observation_id,
        run_id="run-1",
        step=0,
        kind="tool",
        target="https://target.test/item",
        summary="response body",
        artifact_refs=(artifact,),
        evidence_refs=(
            EvidenceRef(
                evidence_id=evidence_id,
                observation_id=observation_id,
                artifact=artifact,
                target="https://target.test/item",
                kind=kind,
                summary="observed response",
            ),
        ),
    )


def test_observation_normalizes_to_artifact_bound_evidence() -> None:
    ledger = EvidenceLedger()
    records = ledger.record_observation(_observation("obs-1", "evidence-1"))

    assert len(records) == 1
    assert records[0].target == "https://target.test/item"
    assert records[0].artifact is not None
    assert records[0].target_provenance == ("obs-1",)


def test_artifact_only_observation_creates_evidence_without_model_help() -> None:
    ledger = EvidenceLedger()
    artifact = ArtifactRef(
        artifact_id="artifact-raw",
        uri="artifact://raw",
        media_type="text/plain",
        summary="raw output",
    )
    records = ledger.record_observation(
        Observation(
            observation_id="obs-raw",
            run_id="run-1",
            step=0,
            kind="process_result",
            target="workspace://tool-output",
            summary="raw process output",
            artifact_refs=(artifact,),
        )
    )

    assert len(records) == 1
    assert records[0].artifact == artifact
    assert records[0].observation_id == "obs-raw"


def test_aliases_and_all_accepted_verdicts_survive_display_dedup() -> None:
    ledger = EvidenceLedger()
    ledger.record_observation(_observation("obs-1", "evidence-1"))
    ledger.record_observation(_observation("obs-2", "evidence-2"))
    claim1 = ledger.submit_claim(
        run_id="run-1",
        step=1,
        summary="The endpoint exposes the marker.",
        evidence_refs=("evidence-1",),
    )
    claim2 = ledger.submit_claim(
        run_id="run-1",
        step=2,
        summary="Repeated observation confirms the marker.",
        evidence_refs=("evidence-2",),
    )
    verdict1 = ledger.ingest_judge_decision(
        claim1,
        JudgeDecision(
            status="accepted",
            evidence_refs=claim1.evidence_refs,
            judge_id="judge-1",
            finding_signature="marker-exposed",
        ),
    )
    verdict2 = ledger.ingest_judge_decision(
        claim2,
        JudgeDecision(
            status="accepted",
            evidence_refs=claim2.evidence_refs,
            judge_id="judge-1",
            finding_signature="marker-exposed",
        ),
    )

    displayed = ledger.display_findings()
    assert len(displayed) == 1
    assert set(displayed[0].aliases) == {claim1.claim_id, claim2.claim_id}
    assert set(displayed[0].verdict_ids) == {verdict1.verdict_id, verdict2.verdict_id}
    assert set(displayed[0].evidence_refs) == {"evidence-1", "evidence-2"}


def test_rejected_claim_creates_no_finding_but_keeps_verdict() -> None:
    ledger = EvidenceLedger()
    ledger.record_observation(_observation("obs-1", "evidence-1"))
    claim = ledger.submit_claim(
        run_id="run-1",
        step=1,
        summary="Unsupported claim.",
        evidence_refs=("evidence-1",),
    )
    verdict = ledger.ingest_judge_decision(
        claim,
        JudgeDecision(
            status="rejected",
            evidence_refs=claim.evidence_refs,
            judge_id="judge-1",
            reason="evidence does not support the claim",
        ),
    )

    assert ledger.findings() == ()
    assert ledger.verdicts() == (verdict,)


def test_provenance_contains_the_complete_chain() -> None:
    ledger = EvidenceLedger()
    ledger.record_observation(_observation("obs-1", "evidence-1"))
    claim = ledger.submit_claim(
        run_id="run-1",
        step=1,
        summary="Supported claim.",
        evidence_refs=("evidence-1",),
    )
    verdict = ledger.ingest_judge_decision(
        claim,
        JudgeDecision(status="accepted", evidence_refs=claim.evidence_refs, judge_id="judge-1"),
    )
    finding = ledger.findings()[0]
    provenance = ledger.provenance(finding.finding_id)

    assert "obs-1" in provenance
    assert "evidence-1" in provenance
    assert claim.claim_id in provenance
    assert verdict.verdict_id in provenance
    assert finding.finding_id in provenance
