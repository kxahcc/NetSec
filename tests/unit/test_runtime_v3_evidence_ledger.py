from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    EvidenceLedger,
    RuntimeV3SQLiteStore,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ArtifactRef,
    EvidenceRef,
    JudgeDecision,
    Observation,
    RunEventType,
    TaskSpec,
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


def test_reused_evidence_keeps_existing_empty_summary_identity() -> None:
    ledger = EvidenceLedger()
    original = _observation("obs-empty", "evidence-empty")
    original = original.model_copy(
        update={
            "summary": "",
            "evidence_refs": tuple(
                item.model_copy(update={"summary": ""})
                for item in original.evidence_refs
            ),
        }
    )
    ledger.record_observation(original)
    verdict_observation = original.model_copy(
        update={
            "observation_id": "obs-verdict",
            "summary": "Judge accepted the empty-output evidence.",
        }
    )

    records = ledger.record_observation(verdict_observation)

    assert records[0].evidence_id == "evidence-empty"
    assert records[0].summary == ""


def test_replay_applies_evidence_bound_artifact_without_rebinding_identity(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "evidence-bound.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Replay evidence bound artifact."),
    )
    observation = _observation("obs-1", "evidence-1")
    unbound = observation.model_copy(
        update={
            "evidence_refs": tuple(
                item.model_copy(update={"artifact": None})
                for item in observation.evidence_refs
            )
        }
    )
    store.append_event(
        "run-1",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": unbound.model_dump(mode="json")},
        idempotency_key="observation-1",
    )
    store.append_event(
        "run-1",
        RunEventType.EVIDENCE_BOUND,
        {
            "evidence": observation.evidence_refs[0].model_dump(mode="json"),
            "evidence_id": "evidence-1",
            "observation_id": "obs-1",
        },
        idempotency_key="evidence-1",
    )

    restored = EvidenceLedger()
    restored.restore_from_events(store.events("run-1"))

    assert restored.evidence("evidence-1").artifact == observation.artifact_refs[0]


def test_replay_rejects_conflicting_evidence_bound_artifact(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "evidence-bound-conflict.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Reject conflicting evidence binding."),
    )
    observation = _observation("obs-1", "evidence-1")
    store.append_event(
        "run-1",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        idempotency_key="observation-1",
    )
    conflicting = observation.evidence_refs[0].model_copy(
        update={
            "artifact": observation.artifact_refs[0].model_copy(
                update={"artifact_id": "artifact-other"}
            )
        }
    )
    store.append_event(
        "run-1",
        RunEventType.EVIDENCE_BOUND,
        {"evidence": conflicting.model_dump(mode="json")},
        idempotency_key="evidence-conflict",
    )

    with pytest.raises(ValueError, match="evidence identity conflict"):
        EvidenceLedger().restore_from_events(store.events("run-1"))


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


def test_evidence_identity_cannot_be_rebound_to_different_content() -> None:
    ledger = EvidenceLedger()
    ledger.record_observation(_observation("obs-1", "evidence-1"))
    conflicting = _observation("obs-2", "evidence-1").model_copy(
        update={"summary": "different evidence content"}
    )

    with pytest.raises(ValueError, match="evidence identity conflict"):
        ledger.record_observation(conflicting)


def test_replay_preserves_canonical_evidence_description_for_historical_refs(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "historical-evidence-refs.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Replay historical evidence references."),
    )
    original = _observation("obs-1", "evidence-1")
    store.append_event(
        "run-1",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": original.model_dump(mode="json")},
        idempotency_key="observation-1",
    )
    legacy_verdict = Observation(
        observation_id="obs-2-verdict",
        run_id="run-1",
        step=2,
        kind="verdict",
        target=original.target,
        summary="judge accepted the claim",
        evidence_refs=(
            original.evidence_refs[0].model_copy(
                update={"summary": "legacy copied summary"}
            ),
        ),
    )
    store.append_event(
        "run-1",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": legacy_verdict.model_dump(mode="json")},
        idempotency_key="verdict-observation",
    )

    restored = EvidenceLedger()
    restored.restore_from_events(store.events("run-1"))

    record = restored.evidence("evidence-1")
    assert record.summary == "observed response"
    assert record.observation_id == "obs-1"
    assert record.artifact == original.artifact_refs[0]


def test_replay_rejects_immutable_evidence_identity_change_in_later_observation(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "historical-evidence-conflict.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Reject immutable evidence changes."),
    )
    original = _observation("obs-1", "evidence-1")
    store.append_event(
        "run-1",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": original.model_dump(mode="json")},
        idempotency_key="observation-1",
    )
    later = Observation(
        observation_id="obs-2-verdict",
        run_id="run-1",
        step=2,
        kind="verdict",
        target=original.target,
        summary="judge rejected a conflicting reference",
        evidence_refs=(
            original.evidence_refs[0].model_copy(
                update={"observation_id": "obs-other"}
            ),
        ),
    )
    store.append_event(
        "run-1",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": later.model_dump(mode="json")},
        idempotency_key="conflicting-observation",
    )

    with pytest.raises(ValueError, match="evidence identity conflict"):
        EvidenceLedger().restore_from_events(store.events("run-1"))


def test_duplicate_claim_submission_is_idempotent() -> None:
    ledger = EvidenceLedger()
    ledger.record_observation(_observation("obs-1", "evidence-1"))
    first = ledger.submit_claim(
        run_id="run-1",
        step=1,
        summary="The same supported claim.",
        evidence_refs=("evidence-1",),
    )
    second = ledger.submit_claim(
        run_id="run-1",
        step=1,
        summary="The same supported claim.",
        evidence_refs=("evidence-1",),
    )

    assert second is first
    assert ledger.claims() == (first,)


def test_claim_with_unknown_evidence_is_an_invalid_argument() -> None:
    ledger = EvidenceLedger()

    with pytest.raises(ValueError, match="unknown evidence ids: evidence-missing"):
        ledger.submit_claim(
            run_id="run-1",
            step=1,
            summary="The claim cites an unavailable observation.",
            evidence_refs=("evidence-missing",),
        )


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


def test_canonical_ledger_redacts_claim_evidence_and_verdict_reason() -> None:
    ledger = EvidenceLedger()
    observation = _observation("obs-1", "evidence-1")
    observation = observation.model_copy(
        update={"summary": "target token=super-secret"}
    )
    ledger.record_observation(observation)
    claim = ledger.submit_claim(
        run_id="run-1",
        step=1,
        summary="Observed password=super-secret",
        evidence_refs=("evidence-1",),
    )
    verdict = ledger.ingest_judge_decision(
        claim,
        JudgeDecision(
            status="accepted",
            evidence_refs=claim.evidence_refs,
            judge_id="judge-1",
            reason="authorization=Bearer super-secret",
        ),
    )

    assert "super-secret" not in claim.summary
    assert "super-secret" not in ledger.evidence("evidence-1").summary
    assert "super-secret" not in verdict.reason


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


def test_replay_uses_the_verdict_creation_identity_not_a_new_digest(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "identity.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Preserve finding identity."),
    )
    observation = _observation("obs-1", "evidence-1")
    store.append_event(
        "run-1",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        idempotency_key="observation-1",
    )
    ledger = EvidenceLedger()
    ledger.record_observation(observation)
    claim = ledger.submit_claim(
        run_id="run-1",
        step=1,
        summary="The endpoint exposes the marker.",
        evidence_refs=("evidence-1",),
    )
    decision = JudgeDecision(
        status="accepted",
        evidence_refs=claim.evidence_refs,
        judge_id="judge-1",
        finding_signature="marker-exposed",
    )
    created = ledger.ingest_judge_decision(claim, decision)
    frozen = created.model_copy(
        update={
            "verdict_id": "verdict-frozen",
            "canonical_finding_id": "finding-frozen",
        }
    )
    store.append_event(
        "run-1",
        RunEventType.CLAIM_SUBMITTED,
        {"claim": claim.model_dump(mode="json")},
        idempotency_key="claim-1",
    )
    store.append_event(
        "run-1",
        RunEventType.VERDICT_RECORDED,
        {
            "claim": claim.model_dump(mode="json"),
            "decision": decision.model_dump(mode="json"),
            "verdict": frozen.model_dump(mode="json"),
        },
        idempotency_key="verdict-1",
    )

    restored = EvidenceLedger()
    restored.restore_from_events(store.events("run-1"))
    restored.restore_from_events(store.events("run-1"))

    assert restored.verdicts() == (frozen,)
    assert len(restored.findings()) == 1
    assert restored.findings()[0].finding_id == "finding-frozen"


def test_replay_fails_closed_when_a_verdict_event_is_incomplete(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "incomplete.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Reject incomplete verdict history."),
    )
    observation = _observation("obs-1", "evidence-1")
    store.append_event(
        "run-1",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        idempotency_key="observation-1",
    )
    ledger = EvidenceLedger()
    ledger.record_observation(observation)
    claim = ledger.submit_claim(
        run_id="run-1",
        step=1,
        summary="Claim with durable evidence.",
        evidence_refs=("evidence-1",),
    )
    store.append_event(
        "run-1",
        RunEventType.CLAIM_SUBMITTED,
        {"claim": claim.model_dump(mode="json")},
        idempotency_key="claim-1",
    )
    store.append_event(
        "run-1",
        RunEventType.VERDICT_RECORDED,
        {
            "claim": claim.model_dump(mode="json"),
            "decision": JudgeDecision(
                status="accepted",
                evidence_refs=claim.evidence_refs,
                judge_id="judge-1",
            ).model_dump(mode="json"),
        },
        idempotency_key="verdict-1",
    )

    with pytest.raises(ValueError, match="missing its durable"):
        EvidenceLedger().restore_from_events(store.events("run-1"))
