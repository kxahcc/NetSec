"""Objective scoping must reach class-specific specialist tools."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    _filter_tool_catalog_for_objectives,
    _objective_excluded_tool_ids,
)


def test_objective_excludes_non_target_specialist_tools() -> None:
    envelope = {
        "context_refs": {
            "scope": {
                "objectives": (
                    "Prove SQL injection. Authentication is only a prerequisite. "
                    "Do not test XSS or other unrelated classes."
                )
            }
        },
        "tool_catalog": {
            "callable_tools": [
                {"tool_id": "curl_http_probe"},
                {"tool_id": "sqlmap_safe_probe"},
                {"tool_id": "dalfox_xss_scan"},
            ],
            "gated_tools": [{"tool_id": "jwt_tool_analyze"}],
        },
    }

    excluded = _objective_excluded_tool_ids(envelope)
    filtered = _filter_tool_catalog_for_objectives(
        envelope["tool_catalog"],
        excluded_tool_ids=excluded,
    )

    assert excluded == ("dalfox_xss_scan", "jwt_tool_analyze")
    assert [row["tool_id"] for row in filtered["callable_tools"]] == [
        "curl_http_probe",
        "sqlmap_safe_probe",
    ]
    assert filtered["gated_tools"] == []
    assert filtered["metrics"]["objective_excluded_tool_count"] == 2


def test_no_objective_keeps_the_general_catalog() -> None:
    envelope = {"context_refs": {"scope": {}}}

    assert _objective_excluded_tool_ids(envelope) == ()
