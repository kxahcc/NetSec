from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    AgentAction,
    Claim,
    EvaluatorFeedback,
    EvidenceRef,
    Finding,
    Observation,
    RunEventType,
    Verdict,
)

from agent.verification.evidence import EvidenceLedger


@dataclass(frozen=True)
class OfficialEvaluatorOutcome:
    disposition: str
    completion: str
    confirmed_value: str
    evaluator_id: str
    evidence_refs: tuple[EvidenceRef, ...]


def project_official_evaluator_outcome(
    feedback: EvaluatorFeedback,
    action: AgentAction,
    *,
    run_id: str,
    step: int,
    fallback_evaluator_id: str,
) -> OfficialEvaluatorOutcome:
    receipt = feedback.receipt
    disposition = receipt.disposition if receipt is not None else feedback.status
    completion = (
        receipt.completion
        if receipt is not None
        else "complete"
        if feedback.status == "accepted"
        else "none"
        if feedback.status == "rejected"
        else "unknown"
    )
    confirmed_value = ""
    if feedback.status == "accepted" and disposition in {"accepted", "duplicate"}:
        confirmed_value = (
            receipt.accepted_answer
            if receipt is not None and receipt.accepted_answer
            else action.solution
        )
    evaluator_id = (
        receipt.evaluator_id
        if receipt is not None and receipt.evaluator_id
        else fallback_evaluator_id or "official"
    )
    evidence: tuple[EvidenceRef, ...] = ()
    if confirmed_value:
        digest = hashlib.sha256(
            f"{run_id}|{evaluator_id}|{confirmed_value}".encode("utf-8")
        ).hexdigest()[:24]
        evidence = (
            EvidenceRef(
                evidence_id=f"official-evidence-{digest}",
                observation_id=f"obs-{run_id}-{step}-evaluator",
                target=f"official-evaluator:{evaluator_id}"[:1000],
                kind="official_evaluator_result",
                summary="Official evaluator confirmed the submitted result.",
            ),
        )
    return OfficialEvaluatorOutcome(
        disposition=disposition,
        completion=completion,
        confirmed_value=confirmed_value,
        evaluator_id=evaluator_id,
        evidence_refs=evidence,
    )


def build_official_evaluator_observation(
    feedback: EvaluatorFeedback,
    outcome: OfficialEvaluatorOutcome,
    *,
    run_id: str,
    step: int,
) -> Observation:
    return Observation(
        observation_id=f"obs-{run_id}-{step}-evaluator",
        run_id=run_id,
        step=step,
        kind="evaluator",
        status=(
            "ok"
            if feedback.status == "accepted"
            else "pending"
            if feedback.status == "pending"
            else "error"
        ),
        error_code=(
            ActionErrorCode.EVALUATOR_REJECTED
            if feedback.status == "rejected"
            else None
        ),
        source_capability="evaluator",
        trust_level="operator",
        summary=feedback.message,
        target=f"official-evaluator:{outcome.evaluator_id}"[:1000],
        evidence_refs=outcome.evidence_refs,
        payload={
            "status": feedback.status,
            "accepted": feedback.status == "accepted",
            "submission_id": feedback.submission_id,
            "score": feedback.score,
            "disposition": outcome.disposition,
            "completion": outcome.completion,
            "receipt": (
                feedback.receipt.model_dump(mode="json")
                if feedback.receipt is not None
                else None
            ),
        },
    )


def record_official_evaluator_result(
    ledger: EvidenceLedger | None,
    outcome: OfficialEvaluatorOutcome,
    *,
    run_id: str,
    step: int,
) -> tuple[Claim, Verdict, Finding] | None:
    if ledger is None or not outcome.confirmed_value or not outcome.evidence_refs:
        return None
    return ledger.ingest_official_result(
        run_id=run_id,
        step=step,
        evaluator_id=outcome.evaluator_id,
        evidence_refs=(outcome.evidence_refs[0].evidence_id,),
        verified_result=outcome.confirmed_value,
        disposition=outcome.disposition,
    )


def official_result_event(
    result: tuple[Claim, Verdict, Finding],
    outcome: OfficialEvaluatorOutcome,
) -> tuple[dict[str, Any], str]:
    claim, verdict, finding = result
    return (
        {
            "claim": claim.model_dump(mode="json"),
            "verdict": verdict.model_dump(mode="json"),
            "finding": finding.model_dump(mode="json"),
            "evaluator_id": outcome.evaluator_id,
            "disposition": outcome.disposition,
            "summary": "official evaluator confirmed a submitted result",
        },
        f"official-result:{verdict.verdict_id}",
    )


def emit_official_evaluator_result(
    ledger: EvidenceLedger | None,
    outcome: OfficialEvaluatorOutcome,
    *,
    run_id: str,
    step: int,
    append_event: Callable[..., Any],
) -> None:
    result = record_official_evaluator_result(
        ledger,
        outcome,
        run_id=run_id,
        step=step,
    )
    if result is None:
        return
    payload, idempotency_key = official_result_event(result, outcome)
    append_event(
        run_id,
        RunEventType.OFFICIAL_RESULT_RECORDED,
        payload,
        actor="evaluator",
        idempotency_key=idempotency_key,
    )
