from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.agent_worker_runner import _enforce_fingerprint_cve_step  # noqa: E402


def _completed(metadata: dict[str, object] | None = None) -> dict[str, object]:
    return {"status": "completed", "metadata": metadata or {}}


def test_g8_fingerprints_without_cve_lookup_retry() -> None:
    parsed = {"technologies": [{"name": "jQuery", "version": "1.11.3"}]}
    normalized = _enforce_fingerprint_cve_step(
        _completed(),
        parsed=parsed,
        claimed_tool_ids=set(),
        worker_kind="technology_waf",
        envelope={},
    )
    assert normalized["status"] == "deferred"
    assert normalized["blocker"] == "cve_lookup_required"
    assert normalized["failure_attribution"]["category"] == "structured_output_invalid"
    assert "cve_lookup_required" in normalized["repair_actions"]


def test_g8_cve_lookup_in_claim_satisfies_step() -> None:
    parsed = {"technologies": [{"name": "jQuery", "version": "1.11.3"}]}
    normalized = _enforce_fingerprint_cve_step(
        _completed(),
        parsed=parsed,
        claimed_tool_ids={"cve_lookup"},
        worker_kind="technology_waf",
        envelope={},
    )
    assert normalized["status"] == "completed"


def test_g8_no_fingerprints_no_retry() -> None:
    normalized = _enforce_fingerprint_cve_step(
        _completed(),
        parsed={},
        claimed_tool_ids=set(),
        worker_kind="technology_waf",
        envelope={},
    )
    assert normalized["status"] == "completed"
