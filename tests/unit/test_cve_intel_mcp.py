from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.app import _cve_candidates_from_mcp_payload  # noqa: E402


def test_cve_parser_extracts_ids_from_text_content() -> None:
    payload = {
        "status": "called",
        "decision": "allow",
        "result": {"content": [{"type": "text", "text": "CVE-2021-44228 and cve-2024-3400 found"}]},
    }
    candidates = _cve_candidates_from_mcp_payload(payload)
    assert [item["cve_id"] for item in candidates] == ["CVE-2021-44228", "CVE-2024-3400"]
    assert candidates[0]["source"] == "cve_mcp"
    assert candidates[0]["severity"] == "unknown"


def test_cve_parser_reads_structured_cve_records() -> None:
    payload = {
        "status": "called",
        "decision": "allow",
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": (
                        '{"total": 2, "cves": ['
                        '{"id": "CVE-2021-41773", "description": "path traversal", '
                        '"cvssV3Severity": "CRITICAL"}, '
                        '{"id": "CVE-2021-42013", "description": "bypass", "cvssV3Severity": "HIGH"}'
                        "]}"
                    ),
                }
            ]
        },
    }
    candidates = _cve_candidates_from_mcp_payload(payload)
    assert [(item["cve_id"], item["severity"]) for item in candidates] == [
        ("CVE-2021-41773", "CRITICAL"),
        ("CVE-2021-42013", "HIGH"),
    ]
    assert all(item["source"] == "cve_mcp" for item in candidates)


def test_cve_parser_maps_scores_to_severity() -> None:
    payload = {
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": (
                        '{"cves": ['
                        '{"id": "CVE-2020-11022", "description": "xss", "cvssV3Score": 6.1}, '
                        '{"id": "CVE-2013-2022", "description": "xss", "cvssV2Score": 4.3}, '
                        '{"id": "CVE-2013-1942", "description": "xss"}'
                        "]}"
                    ),
                }
            ]
        },
    }
    candidates = _cve_candidates_from_mcp_payload(payload)
    assert [(item["cve_id"], item["severity"]) for item in candidates] == [
        ("CVE-2020-11022", "MEDIUM"),
        ("CVE-2013-2022", "MEDIUM"),
        ("CVE-2013-1942", "UNKNOWN"),
    ]


def test_cve_parser_returns_empty_without_ids() -> None:
    assert _cve_candidates_from_mcp_payload({"status": "failed", "result": {}}) == []
    assert (
        _cve_candidates_from_mcp_payload(
            {"result": {"content": [{"type": "text", "text": "no identifiers present"}]}}
        )
        == []
    )
