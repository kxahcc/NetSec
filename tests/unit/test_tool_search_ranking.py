"""Tool discovery must rank capabilities by the requested effect, not by one loose word."""

from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_tool_mixins import (  # noqa: E402
    _rank_tool_search_candidates,
    _tool_search_empty_result_guidance,
)


def _candidate(
    tool_id: str,
    *,
    title: str = "",
    category: str = "",
    capabilities: tuple[str, ...] = (),
    evidence_shapes: tuple[str, ...] = (),
    notes: str = "",
) -> dict:
    return {
        "tool_id": tool_id,
        "title": title,
        "category": category,
        "capabilities": list(capabilities),
        "evidence_shapes": list(evidence_shapes),
        "notes": notes,
    }


def test_sql_injection_query_ranks_the_execution_capability_above_coordination() -> None:
    candidates = [
        _candidate("agent_spawn", title="Spawn a child agent", notes="Use for coordination."),
        _candidate(
            "api_contract_plan",
            title="Plan an API contract check",
            notes="A verifier can consume the result later.",
        ),
        _candidate(
            "sqlmap_safe_probe",
            title="Safe SQL injection probe",
            category="web_validation",
            capabilities=("injection.probe", "http.response_compare"),
            evidence_shapes=("differential", "readback"),
            notes="SQL injection scanner with bounded request pairs.",
        ),
    ]

    ranked = _rank_tool_search_candidates(
        candidates,
        "sqlmap sql injection scanner verifier",
        limit=3,
    )

    assert ranked[0]["tool_id"] == "sqlmap_safe_probe"
    assert "agent_spawn" not in {row["tool_id"] for row in ranked}
    assert len(ranked) == len({row["tool_id"] for row in ranked})


def test_upload_query_prefers_execution_proof_and_keeps_browser_as_a_secondary_check() -> None:
    candidates = [
        _candidate(
            "file_edit_patch",
            title="Edit a helper file",
            notes="Generated helpers stay under artifacts.",
        ),
        _candidate(
            "knowledge_verify_citation",
            title="Verify a knowledge citation",
            category="knowledge_lookup",
        ),
        _candidate(
            "browser_verify",
            title="Verify client-side execution in a browser",
            category="web_validation",
            capabilities=("browser.execute", "http.response_compare"),
            evidence_shapes=("browser_execution",),
            notes="Confirm rendered behavior and webshell callbacks.",
        ),
        _candidate(
            "webshell_probe",
            title="Probe webshell upload and command execution",
            category="web_validation",
            capabilities=("file.upload", "command.execute"),
            evidence_shapes=("readback", "callback"),
            notes="Verify a PHP file can be uploaded and executed.",
        ),
    ]

    ranked = _rank_tool_search_candidates(
        candidates,
        "file upload webshell rce verify php",
        limit=4,
    )
    ids = [row["tool_id"] for row in ranked]

    assert ids[0] == "webshell_probe"
    assert "browser_verify" in ids
    assert "knowledge_verify_citation" not in ids


def test_control_action_zero_result_returns_actionable_guidance() -> None:
    guidance = _tool_search_empty_result_guidance("submit claims")

    assert guidance["kind"] == "agent_control_action"
    assert guidance["matched_action"] == "submit_claims"
    assert "decision field" in guidance["instruction"]


def test_generic_zero_result_does_not_silently_abandon_capability_search() -> None:
    guidance = _tool_search_empty_result_guidance(
        "browser observable window mutation"
    )

    assert guidance["kind"] == "no_capability_match"
    assert "Do not silently abandon" in guidance["instruction"]
