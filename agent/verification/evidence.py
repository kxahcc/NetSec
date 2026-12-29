from __future__ import annotations

import hashlib
import re
from threading import RLock

from netsec_runtime_v3_contracts import (
    Claim,
    EvidenceRef,
    EvidenceRecord,
    Finding,
    JudgeDecision,
    Observation,
    RunEvent,
    RunEventType,
    Verdict,
)

from agent.verification.evidence_redaction import redact_evidence_text
from agent.verification.persisted_redaction import (
    redact_action_for_persistence as redact_action,
    redact_event_for_persistence as redact_event,
    redact_observation_for_persistence as redact_observation,
)
def _redact(value: object) -> str:
    text = str(value or "")
    return redact_evidence_text(text, max(4096, len(text) * 2))


def _normalize_claim_summary(value: object) -> str:
    text = str(value or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = [re.sub(r"[ \t]{2,}", " ", line).strip() for line in text.split("\n")]
    normalized = re.sub(r"\n{3,}", "\n\n", "\n".join(lines).strip())
    return _redact(normalized)


def _digest(value: str, prefix: str) -> str:
    return f"{prefix}-{hashlib.sha256(value.encode('utf-8')).hexdigest()[:24]}"


class EvidenceLedger:
    """Canonical observation/evidence/claim/verdict/finding projection."""

    def __init__(self) -> None:
        self._evidence: dict[str, EvidenceRecord] = {}
        self._claims: dict[str, Claim] = {}
        self._verdicts: dict[str, Verdict] = {}
        self._findings: dict[str, Finding] = {}
        self._lock = RLock()

    def record_observation(
        self,
        observation: Observation,
        *,
        replay_compatible: bool = False,
    ) -> tuple[EvidenceRecord, ...]:
        records: list[EvidenceRecord] = []
        with self._lock:
            for evidence in observation.evidence_refs:
                existing = self._evidence.get(evidence.evidence_id)
                artifact = evidence.artifact or (
                    existing.artifact if existing is not None else None
                )
                observation_id = evidence.observation_id or (
                    existing.observation_id
                    if existing is not None
                    else observation.observation_id
                )
                target = evidence.target or (
                    existing.target if existing is not None else observation.target
                )
                kind = evidence.kind or (
                    existing.kind if existing is not None else observation.kind
                )
                if evidence.summary:
                    summary = evidence.summary
                elif existing is not None:
                    summary = existing.summary
                else:
                    summary = observation.summary
                record = EvidenceRecord(
                    evidence_id=evidence.evidence_id,
                    observation_id=observation_id,
                    target=_redact(target),
                    kind=kind,
                    summary=_redact(summary),
                    artifact=artifact,
                    observed_at=evidence.observed_at or observation.observed_at,
                    target_provenance=(
                        existing.target_provenance
                        if existing is not None
                        else (evidence.observation_id or observation.observation_id,)
                    ),
                    claim_refs=existing.claim_refs if existing else (),
                )
                if existing is not None and (
                    existing.observation_id != record.observation_id
                    or existing.target != record.target
                    or existing.artifact != record.artifact
                    or (
                        not replay_compatible
                        and (
                            existing.kind != record.kind
                            or existing.summary != record.summary
                        )
                    )
                ):
                    raise ValueError(
                        f"evidence identity conflict: {record.evidence_id}"
                    )
                if existing is not None and replay_compatible:
                    records.append(existing)
                    continue
                self._evidence[record.evidence_id] = record
                records.append(record)
            if not records:
                for artifact in observation.artifact_refs:
                    evidence_id = _digest(
                        f"{observation.observation_id}|{artifact.artifact_id}",
                        "evidence",
                    )
                    record = EvidenceRecord(
                        evidence_id=evidence_id,
                        observation_id=observation.observation_id,
                        target=_redact(observation.target),
                        kind=observation.kind,
                        summary=_redact(observation.summary),
                        artifact=artifact,
                        observed_at=observation.observed_at,
                        target_provenance=(observation.observation_id,),
                        claim_refs=(
                            self._evidence[evidence_id].claim_refs
                            if evidence_id in self._evidence
                            else ()
                        ),
                    )
                    existing = self._evidence.get(evidence_id)
                    if existing is not None:
                        if (
                            existing.observation_id != record.observation_id
                            or existing.target != record.target
                            or existing.artifact != record.artifact
                            or (
                                not replay_compatible
                                and existing != record
                            )
                        ):
                            raise ValueError(
                                f"evidence identity conflict: {evidence_id}"
                            )
                        if replay_compatible:
                            records.append(existing)
                            continue
                    self._evidence[evidence_id] = record
                    records.append(record)
            if (
                not records
                and observation.status == "ok"
                and observation.target
                and observation.trust_level != "model"
            ):
                evidence_id = _digest(observation.observation_id, "evidence")
                record = EvidenceRecord(
                    evidence_id=evidence_id,
                    observation_id=observation.observation_id,
                    target=_redact(observation.target),
                    kind=observation.kind,
                    summary=_redact(observation.summary),
                    observed_at=observation.observed_at,
                    target_provenance=(observation.observation_id,),
                    claim_refs=(
                        self._evidence[evidence_id].claim_refs
                        if evidence_id in self._evidence
                        else ()
                    ),
                )
                existing = self._evidence.get(evidence_id)
                if existing is not None:
                    if (
                        existing.observation_id != record.observation_id
                        or existing.target != record.target
                        or existing.artifact != record.artifact
                        or (not replay_compatible and existing != record)
                    ):
                        raise ValueError(
                            f"evidence identity conflict: {evidence_id}"
                        )
                    if replay_compatible:
                        records.append(existing)
                    else:
                        self._evidence[evidence_id] = record
                        records.append(record)
                else:
                    self._evidence[evidence_id] = record
                    records.append(record)
        return tuple(records)

    def bind_evidence(self, evidence: EvidenceRef) -> EvidenceRecord:
        """Merge an explicit evidence.bound event without weakening identity checks."""

        with self._lock:
            existing = self._evidence.get(evidence.evidence_id)
            if existing is None:
                record = EvidenceRecord(
                    evidence_id=evidence.evidence_id,
                    observation_id=evidence.observation_id,
                    target=_redact(evidence.target),
                    kind=evidence.kind,
                    summary=_redact(evidence.summary),
                    artifact=evidence.artifact,
                    observed_at=evidence.observed_at,
                    target_provenance=(
                        (evidence.observation_id,)
                        if evidence.observation_id
                        else ()
                    ),
                )
                self._evidence[evidence.evidence_id] = record
                return record
            if (
                evidence.artifact is not None
                and existing.artifact is not None
                and existing.artifact != evidence.artifact
            ):
                raise ValueError(
                    f"evidence identity conflict: {evidence.evidence_id}"
                )
            artifact = existing.artifact or evidence.artifact
            if artifact == existing.artifact:
                return existing
            updated = existing.model_copy(update={"artifact": artifact})
            self._evidence[evidence.evidence_id] = updated
            return updated

    def restore_from_events(self, events: tuple[RunEvent, ...]) -> None:
        with self._lock:
            self._evidence.clear()
            self._claims.clear()
            self._verdicts.clear()
            self._findings.clear()
        for event in events:
            if event.event_type == RunEventType.OBSERVATION_RECORDED:
                raw_observation = event.payload.get("observation")
                if isinstance(raw_observation, dict):
                    self.record_observation(
                        Observation.model_validate(raw_observation),
                        replay_compatible=True,
                    )
                else:
                    raise ValueError(
                        "observation.recorded is missing its durable observation"
                    )
            elif event.event_type == RunEventType.EVIDENCE_BOUND:
                raw_evidence = event.payload.get("evidence")
                if isinstance(raw_evidence, dict):
                    self.bind_evidence(
                        EvidenceRef.model_validate(raw_evidence)
                    )
            elif event.event_type == RunEventType.CLAIM_SUBMITTED:
                raw_claim = event.payload.get("claim")
                if isinstance(raw_claim, dict):
                    claim = Claim.model_validate(raw_claim)
                    with self._lock:
                        missing = [
                            item
                            for item in claim.evidence_refs
                            if item not in self._evidence
                        ]
                        if missing:
                            raise ValueError(
                                "claim references missing evidence: "
                                + ",".join(missing)
                            )
                        self._claims[claim.claim_id] = claim
                        for evidence_id in claim.evidence_refs:
                            record = self._evidence.get(evidence_id)
                            self._evidence[evidence_id] = record.model_copy(
                                update={
                                    "claim_refs": tuple(
                                        dict.fromkeys(
                                            (*record.claim_refs, claim.claim_id)
                                        )
                                    )
                                }
                            )
            elif event.event_type == RunEventType.VERDICT_RECORDED:
                raw_claim = event.payload.get("claim")
                raw_decision = event.payload.get("decision")
                raw_verdict = event.payload.get("verdict")
                if not (
                    isinstance(raw_claim, dict)
                    and isinstance(raw_decision, dict)
                    and isinstance(raw_verdict, dict)
                ):
                    raise ValueError(
                        "verdict.recorded is missing its durable claim, decision or verdict"
                    )
                self.restore_verdict(
                    Claim.model_validate(raw_claim),
                    JudgeDecision.model_validate(raw_decision),
                    Verdict.model_validate(raw_verdict),
                )
            elif event.event_type == RunEventType.OFFICIAL_RESULT_RECORDED:
                raw_claim = event.payload.get("claim")
                raw_verdict = event.payload.get("verdict")
                raw_finding = event.payload.get("finding")
                if not (
                    isinstance(raw_claim, dict)
                    and isinstance(raw_verdict, dict)
                    and isinstance(raw_finding, dict)
                ):
                    raise ValueError(
                        "official_result.recorded is missing its durable result"
                    )
                self.restore_official_result(
                    Claim.model_validate(raw_claim),
                    Verdict.model_validate(raw_verdict),
                    Finding.model_validate(raw_finding),
                )

    def submit_claim(
        self,
        *,
        run_id: str,
        step: int,
        summary: str,
        evidence_refs: tuple[str, ...],
    ) -> Claim:
        normalized_summary = _normalize_claim_summary(summary)
        with self._lock:
            missing = [item for item in evidence_refs if item not in self._evidence]
            if missing:
                raise ValueError(
                    "claim references unknown evidence ids: "
                    + ",".join(missing)
                    + "; cite evidence ids from the current workboard/evidence pointers"
                )
            if not evidence_refs:
                raise ValueError("claim requires evidence")
            if any(not self._evidence[item].target for item in evidence_refs):
                raise ValueError("accepted claim evidence must be target-bound")
            claim_id = _digest(
                f"{run_id}|{step}|{normalized_summary}|"
                + "|".join(sorted(evidence_refs)),
                "claim",
            )
            claim = Claim(
                claim_id=claim_id,
                run_id=run_id,
                step=step,
                summary=normalized_summary,
                evidence_refs=tuple(evidence_refs),
            )
            existing_claim = self._claims.get(claim_id)
            if existing_claim is not None:
                if (
                    existing_claim.run_id != claim.run_id
                    or existing_claim.step != claim.step
                    or existing_claim.summary != claim.summary
                    or existing_claim.evidence_refs != claim.evidence_refs
                ):
                    raise ValueError(f"claim identity conflict: {claim_id}")
                return existing_claim
            self._claims[claim_id] = claim
            for evidence_id in evidence_refs:
                record = self._evidence[evidence_id]
                self._evidence[evidence_id] = record.model_copy(
                    update={
                        "claim_refs": tuple(
                            dict.fromkeys((*record.claim_refs, claim_id))
                        )
                    }
                )
            return claim

    def ingest_judge_decision(
        self,
        claim: Claim,
        decision: JudgeDecision,
    ) -> Verdict:
        if not set(decision.evidence_refs).issubset(claim.evidence_refs):
            raise ValueError("Judge evidence must be a subset of claim evidence")
        canonical = self._canonical_finding_id(claim, decision)
        verdict_id = _digest(
            f"{claim.claim_id}|{decision.status}|{canonical}",
            "verdict",
        )
        verdict = Verdict(
            verdict_id=verdict_id,
            claim_id=claim.claim_id,
            canonical_finding_id=canonical,
            status=decision.status,
            evidence_refs=decision.evidence_refs,
            reason=_redact(decision.reason),
            verifier_id=decision.judge_id,
        )
        with self._lock:
            existing = self._verdicts.get(verdict_id)
            if existing is not None:
                if existing != verdict:
                    raise ValueError(f"verdict identity conflict: {verdict_id}")
                return existing
            self._verdicts[verdict_id] = verdict
            if decision.status == "accepted":
                self._merge_finding(claim, verdict)
        return verdict

    def ingest_official_result(
        self,
        *,
        run_id: str,
        step: int,
        evaluator_id: str,
        evidence_refs: tuple[str, ...],
        verified_result: str,
        disposition: str = "accepted",
    ) -> tuple[Claim, Verdict, Finding]:
        """Create a platform-owned finding from an official evaluator acceptance."""

        value = str(verified_result or "")
        if not value:
            raise ValueError("official evaluator result requires an accepted value")
        if not evidence_refs:
            raise ValueError("official evaluator result requires evidence")
        result_digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
        summary = (
            "Official evaluator confirmed a previously accepted submission."
            if disposition == "duplicate"
            else "Official evaluator confirmed the submitted result."
        )
        claim_id = _digest(
            f"{run_id}|{step}|{evaluator_id}|{result_digest}|"
            + "|".join(sorted(evidence_refs)),
            "claim",
        )
        finding_id = _digest(
            f"official|{run_id}|{evaluator_id}|{result_digest}",
            "finding",
        )
        verifier_id = f"official_evaluator:{evaluator_id}"[:240]
        with self._lock:
            missing = [item for item in evidence_refs if item not in self._evidence]
            if missing:
                raise ValueError(
                    "official evaluator result references missing evidence: "
                    + ",".join(missing)
                )
            if any(not self._evidence[item].target for item in evidence_refs):
                raise ValueError("official evaluator evidence must be target-bound")
            claim = Claim(
                claim_id=claim_id,
                run_id=run_id,
                step=step,
                summary=summary,
                evidence_refs=evidence_refs,
            )
            verdict = Verdict(
                verdict_id=_digest(
                    f"{claim_id}|accepted|{finding_id}", "verdict"
                ),
                claim_id=claim_id,
                canonical_finding_id=finding_id,
                status="accepted",
                evidence_refs=evidence_refs,
                reason=summary,
                verifier_id=verifier_id,
            )
            existing = self._findings.get(finding_id)
            if existing is not None and existing.verified_result != value:
                raise ValueError("official finding identity conflict")
            evidence_ids = tuple(
                dict.fromkeys(
                    (
                        *((existing.evidence_refs if existing else ())),
                        *evidence_refs,
                    )
                )
            )
            verdict_ids = tuple(
                dict.fromkeys(
                    (
                        *((existing.verdict_ids if existing else ())),
                        verdict.verdict_id,
                    )
                )
            )
            aliases = tuple(
                dict.fromkeys(
                    (
                        *((existing.aliases if existing else ())),
                        claim.claim_id,
                    )
                )
            )
            provenance = tuple(
                dict.fromkeys(
                    (
                        *((existing.provenance_ids if existing else ())),
                        claim.claim_id,
                        verdict.verdict_id,
                        *evidence_refs,
                    )
                )
            )
            finding = Finding(
                finding_id=finding_id,
                title=existing.title if existing is not None else "",
                summary=existing.summary if existing is not None else "",
                verified_result=value,
                verified_result_source=verifier_id,
                evidence_refs=evidence_ids,
                verdict_ids=verdict_ids,
                aliases=aliases,
                provenance_ids=provenance,
                created_at=existing.created_at if existing is not None else claim.created_at,
            )
            self._claims[claim_id] = claim
            self._verdicts[verdict.verdict_id] = verdict
            self._findings[finding_id] = finding
            for evidence_id in evidence_refs:
                record = self._evidence[evidence_id]
                self._evidence[evidence_id] = record.model_copy(
                    update={
                        "claim_refs": tuple(
                            dict.fromkeys((*record.claim_refs, claim_id))
                        )
                    }
                )
            return claim, verdict, finding

    def restore_official_result(
        self,
        claim: Claim,
        verdict: Verdict,
        finding: Finding,
    ) -> None:
        if not finding.verified_result.strip():
            raise ValueError("official finding is missing its verified result")
        if verdict.status != "accepted":
            raise ValueError("official finding verdict must be accepted")
        if finding.finding_id != verdict.canonical_finding_id:
            raise ValueError("official finding identity does not match verdict")
        if not set(verdict.evidence_refs).issubset(set(finding.evidence_refs)):
            raise ValueError("official verdict evidence is missing from finding")
        with self._lock:
            missing = [item for item in claim.evidence_refs if item not in self._evidence]
            if missing:
                raise ValueError(
                    "official result references missing evidence: "
                    + ",".join(missing)
                )
            existing = self._findings.get(finding.finding_id)
            if existing is not None and existing.verified_result != finding.verified_result:
                raise ValueError("official finding replay conflict")
            self._claims[claim.claim_id] = claim
            self._verdicts[verdict.verdict_id] = verdict
            self._findings[finding.finding_id] = finding
            for evidence_id in claim.evidence_refs:
                record = self._evidence[evidence_id]
                self._evidence[evidence_id] = record.model_copy(
                    update={
                        "claim_refs": tuple(
                            dict.fromkeys((*record.claim_refs, claim.claim_id))
                        )
                    }
                )

    def restore_verdict(
        self,
        claim: Claim,
        decision: JudgeDecision,
        verdict: Verdict,
    ) -> Verdict:
        """Restore the durable verdict identity without recomputing it."""

        if verdict.claim_id != claim.claim_id:
            raise ValueError("stored verdict claim identity does not match claim")
        if verdict.status != decision.status:
            raise ValueError("stored verdict status does not match Judge decision")
        if not set(verdict.evidence_refs).issubset(claim.evidence_refs):
            raise ValueError("stored verdict evidence must be a claim subset")
        with self._lock:
            existing = self._verdicts.get(verdict.verdict_id)
            if existing is not None:
                if existing != verdict:
                    raise ValueError(
                        f"verdict identity conflict: {verdict.verdict_id}"
                    )
                return existing
            self._verdicts[verdict.verdict_id] = verdict
            if verdict.status == "accepted":
                self._merge_finding(claim, verdict)
        return verdict

    def _canonical_finding_id(
        self,
        claim: Claim,
        decision: JudgeDecision,
    ) -> str:
        signatures = sorted(
            {
                (self._evidence[item].target, self._evidence[item].kind)
                for item in decision.evidence_refs
            }
        )
        semantic_key = decision.finding_signature or claim.summary.casefold()
        return _digest(
            _canonical_list(signatures) + "|" + semantic_key,
            "finding",
        )

    def _merge_finding(self, claim: Claim, verdict: Verdict) -> None:
        existing = self._findings.get(verdict.canonical_finding_id)
        aliases = tuple(
            dict.fromkeys((*((existing.aliases if existing else ())), claim.claim_id))
        )
        evidence_refs = tuple(
            dict.fromkeys(
                (
                    *((existing.evidence_refs if existing else ())),
                    *verdict.evidence_refs,
                )
            )
        )
        verdict_ids = tuple(
            dict.fromkeys(
                (
                    *((existing.verdict_ids if existing else ())),
                    verdict.verdict_id,
                )
            )
        )
        provenance = tuple(
            dict.fromkeys(
                (
                    *((existing.provenance_ids if existing else ())),
                    claim.claim_id,
                    verdict.verdict_id,
                    *verdict.evidence_refs,
                )
            )
        )
        self._findings[verdict.canonical_finding_id] = Finding(
            finding_id=verdict.canonical_finding_id,
            title=claim.summary[:200],
            summary=claim.summary,
            evidence_refs=evidence_refs,
            verdict_ids=verdict_ids,
            aliases=aliases,
            provenance_ids=provenance,
            created_at=existing.created_at if existing else verdict.created_at,
        )

    def evidence(self, evidence_id: str) -> EvidenceRecord:
        return self._evidence[evidence_id]

    def evidence_records(self) -> tuple[EvidenceRecord, ...]:
        return tuple(self._evidence.values())

    def claims(self) -> tuple[Claim, ...]:
        return tuple(self._claims.values())

    def verdicts(self) -> tuple[Verdict, ...]:
        return tuple(self._verdicts.values())

    def findings(self) -> tuple[Finding, ...]:
        return tuple(self._findings.values())

    def display_findings(self) -> tuple[Finding, ...]:
        """Display dedup keeps canonical verdicts and aliases intact."""
        by_id = {item.finding_id: item for item in self._findings.values()}
        return tuple(by_id[key] for key in sorted(by_id))

    def provenance(self, finding_id: str) -> tuple[str, ...]:
        finding = self._findings[finding_id]
        observation_ids = {
            self._evidence[item].observation_id
            for item in finding.evidence_refs
        }
        return tuple(
            dict.fromkeys(
                (
                    *sorted(observation_ids),
                    *finding.evidence_refs,
                    *finding.aliases,
                    *finding.verdict_ids,
                    finding.finding_id,
                )
            )
        )


def _canonical_list(values: list[tuple[str, str]]) -> str:
    return "|".join(f"{target}:{kind}" for target, kind in values)


__all__ = [
    "EvidenceLedger",
    "redact_action",
    "redact_event",
    "redact_observation",
]
