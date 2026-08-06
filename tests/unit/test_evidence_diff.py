from __future__ import annotations

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.evidence_diff import (  # noqa: E402
    ResponseSnapshot,
    compare_response_snapshots,
    recheck_artifact,
)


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


def test_recheck_artifact_hash_and_markers(tmp_path: Path) -> None:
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

    bad_hash = recheck_artifact(str(path), expected_sha256="0" * 64)
    assert bad_hash["ok"] is False
    assert bad_hash["hash_ok"] is False

    missing_marker = recheck_artifact(str(path), expected_markers=("not-there",))
    assert missing_marker["ok"] is False
    assert missing_marker["markers_ok"] is False


def test_recheck_artifact_rejects_arbitrary_paths(tmp_path: Path) -> None:
    outside = tmp_path / "secret.txt"
    outside.write_text("secret", encoding="utf-8")
    result = recheck_artifact(str(outside))
    assert result["ok"] is False
    assert "not_found_or_outside" in result["reason"]
