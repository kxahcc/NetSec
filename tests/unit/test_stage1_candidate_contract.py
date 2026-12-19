from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/web_intel", "services/control_plane"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_legacy_v2_runtime.runner_helpers import _normalize_final_agent_response  # noqa: E402


def _normalize(parsed: dict, *, worker_kind: str = "web_surface") -> dict:
    return _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "stage 1"},
        envelope={
            "agent_role": "web_asset_intelligence",
            "node_id": "web_surface",
            "node_phase": "web_surface",
            "response_language": "en-US",
            "system_prompt": "worker",
            "context_refs": {},
        },
        task={
            "task_id": "task-stage1",
            "worker_kind": worker_kind,
            "metadata": {"target_phase": "web_surface"},
        },
    )


def test_stage1_context_rows_do_not_become_proof_obligations() -> None:
    normalized = _normalize(
        {
            "status": "completed",
            "summary": "surface mapped",
            "next_action": "continue",
            "candidate_findings": [
                {
                    "finding_id": "tech-1",
                    "category": "technology-disclosure",
                    "url": "https://app.example.test/",
                },
                {
                    "finding_id": "tech-no-url-1",
                    "category": "technology-disclosure",
                    "url": "",
                },
                {
                    "finding_id": "headers-1",
                    "category": "missing-security-headers",
                    "url": "https://app.example.test/",
                },
                {
                    "finding_id": "login-1",
                    "category": "login-interface",
                    "url": "https://app.example.test/login",
                },
            ],
            "web_assessment": {
                "candidate_findings": [
                    {"finding_id": "waf-1", "category": "waf-detect", "url": "https://app.example.test/"},
                    {"finding_id": "upload-1", "category": "file_upload", "url": "https://app.example.test/upload"},
                ]
            },
        }
    )
    metadata = normalized.get("metadata") or {}

    assert [row["finding_id"] for row in metadata["candidate_findings"]] == ["login-1"]
    assert {row["finding_id"] for row in metadata["surface_context_findings"]} == {
        "tech-1",
        "tech-no-url-1",
        "headers-1",
    }
    assessment = metadata["web_assessment_candidate"]
    assert [row["finding_id"] for row in assessment["candidate_findings"]] == ["upload-1"]
    assert [row["finding_id"] for row in assessment["surface_context_findings"]] == ["waf-1"]
    assert normalized["status"] == "completed"


def test_stage1_non_context_candidate_requires_exact_url() -> None:
    normalized = _normalize(
        {
            "status": "completed",
            "summary": "surface mapped",
            "next_action": "continue",
            "candidate_findings": [
                {"finding_id": "sqli-1", "category": "sqli", "url": ""},
            ],
        }
    )
    metadata = normalized.get("metadata") or {}

    assert metadata["candidate_findings"] == []
    assert normalized["status"] == "deferred"
    assert normalized["blocker"] == "stage1_candidate_url_missing"
    assert "emit_exact_url_for_every_candidate_finding" in metadata.get("repair_actions") or []
