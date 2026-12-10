from __future__ import annotations

import hashlib
import re
from threading import RLock

from netsec_runtime_v3_contracts import (
    Claim,
    EvidenceRecord,
    Finding,
    JudgeDecision,
    Observation,
    RunEvent,
    RunEventType,
    Verdict,
)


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

    def record_observation(self, observation: Observation) -> tuple[EvidenceRecord, ...]:
        records: list[EvidenceRecord] = []
        with self._lock:
            for evidence in observation.evidence_refs:
                existing = self._evidence.get(evidence.evidence_id)
                record = EvidenceRecord(
                    evidence_id=evidence.evidence_id,
                    observation_id=observation.observation_id,
                    target=evidence.target or observation.target,
                    kind=evidence.kind or observation.kind,
                    summary=evidence.summary or observation.summary,
                    artifact=evidence.artifact,
                    target_provenance=(observation.observation_id,),
                    claim_refs=existing.claim_refs if existing else (),
                )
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
                        target=observation.target,
                        kind=observation.kind,
                        summary=observation.summary,
                        artifact=artifact,
                        target_provenance=(observation.observation_id,),
                    )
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
                    target=observation.target,
                    kind=observation.kind,
                    summary=observation.summary,
                    target_provenance=(observation.observation_id,),
                )
                self._evidence[evidence_id] = record
                records.append(record)
        return tuple(records)

    def restore_from_events(self, events: tuple[RunEvent, ...]) -> None:
        for event in events:
            if event.event_type == RunEventType.OBSERVATION_RECORDED:
                raw_observation = event.payload.get("observation")
                if isinstance(raw_observation, dict):
                    self.record_observation(
                        Observation.model_validate(raw_observation)
                    )
            elif event.event_type == RunEventType.CLAIM_SUBMITTED:
                raw_claim = event.payload.get("claim")
                if isinstance(raw_claim, dict):
                    claim = Claim.model_validate(raw_claim)
                    with self._lock:
                        self._claims[claim.claim_id] = claim
                        for evidence_id in claim.evidence_refs:
                            record = self._evidence.get(evidence_id)
                            if record is None:
                                continue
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
                if isinstance(raw_claim, dict) and isinstance(raw_decision, dict):
                    self.ingest_judge_decision(
                        Claim.model_validate(raw_claim),
                        JudgeDecision.model_validate(raw_decision),
                    )

    def submit_claim(
        self,
        *,
        run_id: str,
        step: int,
        summary: str,
        evidence_refs: tuple[str, ...],
    ) -> Claim:
        normalized_summary = re.sub(r"\s+", " ", summary).strip()
        with self._lock:
            missing = [item for item in evidence_refs if item not in self._evidence]
            if missing:
                raise KeyError("unknown evidence: " + ",".join(missing))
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
            reason=decision.reason,
            verifier_id=decision.judge_id,
        )
        with self._lock:
            self._verdicts[verdict_id] = verdict
            if decision.status == "accepted":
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
