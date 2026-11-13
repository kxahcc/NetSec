"""The counterexample suite: the checks that catch "looks fixed" regressions.

Three properties are load-bearing for the whole design and each one is cheap to
verify, so they run as ordinary tests:

1. **rename invariance** -- replacing every reference/claim/host name with a
   random string must not change a single verdict or depth (review 01 §5.3);
2. **tamper downgrades** -- changing one byte of a cited artifact must demote the
   judgement to ``needs_evidence`` (independent verification actually runs);
3. **hint-free coverage** -- mechanism candidates come from observed field,
   location, type and path semantics, never from a fixed class matrix.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from netsec_control_plane.evidence_diff import verify_evidence_judgements_independently
from netsec_control_plane.judgement_ledger import ledger_from_events, summarize
from netsec_agent_framework.host_coverage_contract import (
    infer_mechanism_requirements,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _turn(*, claim: str, ref_name: str, target: str, evidence_ref: str) -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "task_id": "task-1",
            "metadata": {
                "command_primitive_refs": [
                    {"id": ref_name, "proof_type": "readback", "evidence_ref": evidence_ref}
                ]
            },
            "evidence_judgements": [
                {
                    "claim": claim,
                    "evidence_ref": evidence_ref,
                    "target": target,
                    "status": "confirmed",
                    "evidence_shape": "readback",
                    "category": "command_injection",
                }
            ],
        },
    )


def test_rename_invariance_holds_for_claims_refs_and_targets() -> None:
    """Same evidence, different names everywhere -> identical verdicts."""

    plain = ledger_from_events(
        (
            _turn(
                claim="marker read back from the parameter",
                ref_name="l5/impact/marker-readback",
                target="http://host.example/item?id=1",
                evidence_ref="ev_tool_alpha",
            ),
        )
    )
    renamed = ledger_from_events(
        (
            _turn(
                claim="qzx vbn mkj wpl",
                ref_name="zz/qq/vv",
                target="http://zq7v.example/zzz?id=1",
                evidence_ref="ev_tool_beta",
            ),
        )
    )
    plain_summary = summarize(plain)
    renamed_summary = summarize(renamed)
    for key in (
        "claim_count",
        "accepted_claim_count",
        "accepted_finding_claim_count",
        "refuted_claim_count",
        "inconclusive_claim_count",
        "not_attempted_claim_count",
    ):
        assert plain_summary[key] == renamed_summary[key], key
    plain_record = next(iter(plain.records.values()))
    renamed_record = next(iter(renamed.records.values()))
    assert plain_record.status == renamed_record.status
    assert plain_record.depth == renamed_record.depth
    assert plain_record.claim_kind == renamed_record.claim_kind
    assert plain_record.claim_class == renamed_record.claim_class
    assert plain_record.verified_by == renamed_record.verified_by


def test_tampering_with_a_cited_artifact_downgrades_the_judgement(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Independent verification must actually read the bytes it is trusting."""

    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    monkeypatch.chdir(tmp_path)
    artifact = artifacts / "readback.txt"
    artifact.write_text("uid=33(www-data) gid=33(www-data)\n", encoding="utf-8")
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    judgements = ({"claim": "command readback", "evidence_id": "ev_1", "status": "confirmed"},)
    evidence = {"ev_1": {"artifact_uri": str(artifact), "artifact_hash": digest}}

    verified, notes = verify_evidence_judgements_independently(
        judgements, evidence_by_id=evidence
    )
    assert verified[0]["status"] == "confirmed", notes

    # One extra byte is enough: the hash no longer matches the citation.
    artifact.write_text("uid=33(www-data) gid=33(www-data)\n# tampered\n", encoding="utf-8")
    downgraded, notes = verify_evidence_judgements_independently(
        judgements, evidence_by_id=evidence
    )
    assert downgraded[0]["status"] == "needs_evidence"
    assert any("artifact_recheck_failed" in str(note) for note in notes) or any(
        "artifact_recheck_failed" in str(downgraded[0].get("reason") or "") for _ in (0,)
    )


def test_mechanism_candidates_come_from_semantics_not_a_class_floor() -> None:
    hints = infer_mechanism_requirements(
        [
            {
                "endpoint": "http://h/sqli/",
                "method": "GET",
                "location": "path",
                "name": "path_id",
            },
            {
                "endpoint": "http://h/item",
                "method": "GET",
                "location": "query",
                "name": "id",
            },
        ]
    )
    sqli_units = {
        (hint["unit"]["endpoint"], hint["unit"]["name"])
        for hint in hints
        if hint["class"] == "sqli"
    }

    assert sqli_units == {("http://h/item", "id")}
