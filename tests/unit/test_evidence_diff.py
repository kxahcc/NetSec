from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.evidence_diff import (  # noqa: E402
    ResponseSnapshot,
    compare_response_snapshots,
    evidence_judgement_ref,
    recheck_artifact,
    verify_evidence_judgements_independently,
)
from netsec_control_plane.app_helpers import _normalize_evidence_judgements  # noqa: E402


def test_compare_identical_responses_is_not_differential() -> None:
    baseline = ResponseSnapshot(
        response_status=200,
        response_length=10,
        headers={"content-type": "text/html"},
        body_preview="hello world",
    )
    result = compare_response_snapshots(baseline, baseline.model_copy())
    assert result["differential"] is False
    assert result["status"]["changed"] is False
    assert result["length"]["changed"] is False
    assert result["body_similarity"] == 1.0


def test_compare_detects_status_length_header_marker_changes() -> None:
    baseline = ResponseSnapshot(
        response_status=200,
        response_length=100,
        headers={"content-type": "text/html"},
        body_preview="normal page without canary",
    )
    candidate = ResponseSnapshot(
        response_status=500,
        response_length=512,
        headers={"content-type": "application/json", "x-canary": "hit"},
        body_preview="error page with canary nc-1234567890abcdef0123456789abcdef",
    )
    result = compare_response_snapshots(
        baseline,
        candidate,
        markers=("nc-1234567890abcdef0123456789abcdef",),
    )
    assert result["differential"] is True
    assert result["status"]["changed"] is True
    assert result["length"]["delta"] == 412
    assert "x-canary" in result["headers"]["added"]
    assert result["marker_checks"][0]["baseline_present"] is False
    assert result["marker_checks"][0]["candidate_present"] is True
    assert result["marker_changed"] is True


def test_recheck_artifact_hash_and_markers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    artifact_dir = tmp_path / "artifacts" / "runs" / "run-1" / "evidence"
    artifact_dir.mkdir(parents=True)
    path = artifact_dir / "000001.response.txt"
    content = "marker nc-abc\npayload data"
    path.write_bytes(content.encode("utf-8"))
    sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()

    ok = recheck_artifact(
        str(path),
        expected_sha256=sha256,
        expected_markers=("nc-abc",),
    )
    assert ok["ok"] is True
    assert ok["sha256"] == sha256

    prefixed = recheck_artifact(
        str(path),
        expected_sha256=f"sha256:{sha256}",
        expected_markers=("nc-abc",),
    )
    assert prefixed["ok"] is True
    assert prefixed["hash_ok"] is True

    bad_hash = recheck_artifact(str(path), expected_sha256="0" * 64)
    assert bad_hash["ok"] is False
    assert bad_hash["hash_ok"] is False

    missing_marker = recheck_artifact(str(path), expected_markers=("not-there",))
    assert missing_marker["ok"] is False
    assert missing_marker["markers_ok"] is False


def test_recheck_artifact_allows_runtime_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    artifact_dir = tmp_path / "runtime" / "evidence"
    artifact_dir.mkdir(parents=True)
    path = artifact_dir / "web-surface.json"
    path.write_text("{}", encoding="utf-8")
    result = recheck_artifact(str(path))
    assert result["ok"] is True


def test_recheck_artifact_rejects_arbitrary_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    outside = tmp_path / "secret.txt"
    outside.write_text("secret", encoding="utf-8")
    result = recheck_artifact(str(outside))
    assert result["ok"] is False
    assert "not_found_or_outside" in result["reason"]


def test_independent_judgement_verification_downgrades_bad_refs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    artifact_dir = tmp_path / "artifacts" / "evidence"
    artifact_dir.mkdir(parents=True)
    path = artifact_dir / "obs.json"
    content = '{"marker": "nc-1"}'
    path.write_bytes(content.encode("utf-8"))
    sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
    good = str(path)
    missing = str(artifact_dir / "missing.json")

    judgements, notes = verify_evidence_judgements_independently(
        (
            {"level": "l3_candidate", "status": "accepted", "evidence_ref_id": "ev:good", "canary_id": ""},
            {"level": "l3_candidate", "status": "accepted", "evidence_ref_id": "ev:missing"},
            {"level": "l3_candidate", "status": "accepted", "evidence_ref_id": "ev:good", "canary_id": "canary-1"},
            {"level": "l3_candidate", "status": "accepted", "evidence_ref_id": "ev:good", "canary_id": "canary-2"},
            {"level": "l3_candidate", "status": "needs_evidence", "evidence_ref_id": "ev:good"},
        ),
        evidence_by_id={
            "ev:good": {"artifact_uri": good, "artifact_hash": sha256},
            "ev:missing": {"artifact_uri": missing, "artifact_hash": ""},
        },
        canary_status_by_id={"canary-1": "seen", "canary-2": "confirmed"},
    )
    by_id = {
        (index, item.get("evidence_ref_id") or "", item.get("canary_id") or ""): item
        for index, item in enumerate(judgements)
    }
    assert by_id[(0, "ev:good", "")]["status"] == "accepted"
    assert by_id[(3, "ev:good", "canary-2")]["status"] == "accepted"
    assert by_id[(1, "ev:missing", "")]["status"] == "needs_evidence"
    assert "artifact_recheck_failed" in by_id[(1, "ev:missing", "")]["reason"]
    assert by_id[(2, "ev:good", "canary-1")]["status"] == "needs_evidence"
    assert "canary_not_confirmed" in by_id[(2, "ev:good", "canary-1")]["reason"]
    passthrough = [item for item in judgements if item["status"] == "needs_evidence" and "Independent" not in item.get("reason", "")]
    assert len(passthrough) == 1
    assert len(notes) == 2


def test_independent_verification_reads_contract_evidence_ref(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    artifact_dir = tmp_path / "artifacts" / "evidence"
    artifact_dir.mkdir(parents=True)
    path = artifact_dir / "obs.json"
    content = '{"url": "http://example.test/config/"}'
    path.write_bytes(content.encode("utf-8"))
    sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
    judgement = {
        "level": "l3_candidate",
        "status": "accepted",
        "finding_id": "candidate:config-index",
        "evidence_ref": "ev_tool_real-1",
    }

    assert evidence_judgement_ref(judgement) == "ev_tool_real-1"
    verified, notes = verify_evidence_judgements_independently(
        (judgement,),
        evidence_by_id={
            "ev_tool_real-1": {"artifact_uri": str(path), "artifact_hash": sha256}
        },
    )

    assert verified[0]["status"] == "accepted"
    assert notes == ()


def test_normalization_accepts_contract_evidence_ref_field() -> None:
    judgements = _normalize_evidence_judgements(
        (
            {
                "level": "l3_candidate",
                "status": "accepted",
                "information_source": "observation",
                "finding_id": "candidate:config-index",
                "evidence_ref": "ev_tool_real-1",
            },
        ),
        candidate_ids=frozenset({"ev_tool_real-1"}),
    )

    assert judgements[0]["status"] == "accepted"


def test_normalization_accepts_contract_evidence_list_field() -> None:
    judgements = _normalize_evidence_judgements(
        (
            {
                "level": "l5_impact",
                "status": "accepted",
                "information_source": "observation",
                "claim_id": "obligation:web:input:http://target.test/search:id:get:query:sqli",
                "class": "sqli",
                "evidence": ["ev_tool_real-1", "ev_tool_real-2"],
                "evidence_shape": "readback",
                "self_review": {"counter_hypothesis": "baseline drift", "ruled_out": True},
            },
        ),
        candidate_ids=frozenset({"ev_tool_real-1", "ev_tool_real-2"}),
    )

    assert evidence_judgement_ref(judgements[0]) == "ev_tool_real-1"
    assert judgements[0]["status"] == "accepted"


def test_independent_judgement_verification_diff_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    artifact_dir = tmp_path / "artifacts" / "evidence"
    artifact_dir.mkdir(parents=True)
    baseline = artifact_dir / "baseline.txt"
    candidate = artifact_dir / "candidate.txt"
    baseline.write_bytes(b"normal response")
    candidate.write_bytes(b"error response with canary nc-xyz")

    judgements, notes = verify_evidence_judgements_independently(
        (
            {
                "level": "l3_candidate",
                "status": "accepted",
                "evidence_ref_id": "ev:1",
                "diff": {
                    "baseline_artifact_uri": str(baseline),
                    "candidate_artifact_uri": str(candidate),
                    "markers": ["nc-xyz"],
                },
            },
            {
                "level": "l3_candidate",
                "status": "accepted",
                "evidence_ref_id": "ev:2",
                "diff": {
                    "baseline_artifact_uri": str(baseline),
                    "candidate_artifact_uri": str(baseline),
                },
            },
        ),
        evidence_by_id={},
    )
    assert judgements[0]["status"] == "accepted"
    assert judgements[1]["status"] == "needs_evidence"
    assert "diff_not_differential" in judgements[1]["reason"]
