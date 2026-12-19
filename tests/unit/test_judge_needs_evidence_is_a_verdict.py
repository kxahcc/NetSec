from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    _normalize_final_agent_response,
)


def test_needs_evidence_completes_judge_and_routes_to_repair() -> None:
    parsed = {
        "status": "completed",
        "summary": "The SQL injection claim needs the exact request pair.",
        "evidence_judgements": [
            {
                "id": "candidate:sqli",
                "channel_id": "candidate:sqli",
                "claim_id": "candidate:sqli",
                "class": "sqli",
                "status": "needs_evidence",
                "evidence": ["ev_tool_sqli"],
                "evidence_id": "ev_tool_sqli",
                "evidence_shape": "differential",
                "reason": "The response pair was summarized but the baseline body was not read.",
                "missing": "the exact baseline and injected response bodies",
                "self_review": {
                    "counter_hypothesis": "The difference came from a dynamic page.",
                    "ruled_out": False,
                },
                "information_source": "observation",
            }
        ],
        "failure_attribution": {
            "category": "evidence_gap",
            "blockers": ["host_evidence_needs_evidence"],
        },
    }

    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "{}"},
        envelope={
            "node_id": "host_evidence_judge",
            "response_language": "en-US",
            "context_refs": {"extra_context": {"judgement_queue": [{"channel_id": "candidate:sqli"}]}},
        },
        task={
            "worker_kind": "host_pentest",
            "metadata": {"target_phase": "host_evidence_judge"},
        },
    )

    assert normalized["status"] == "completed"
    assert normalized["blocker"] == "host_evidence_needs_evidence"
    assert normalized["metadata"]["evidence_judge_feedback"]["blockers"]
