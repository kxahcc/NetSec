from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "agent_acceptance_scorecard",
    ROOT / "scripts" / "agent_acceptance_scorecard.py",
)
assert SPEC and SPEC.loader
scorecard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scorecard)


def test_duplicate_tool_metric_uses_fingerprints_and_ignores_unknown_identity() -> None:
    events = [
        {
            "event_type": "host.tool_batch.completed",
            "payload": {
                "recent_results": [
                    {
                        "call_id": "a",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "argument_fingerprint": "same",
                    },
                    {
                        "call_id": "b",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "argument_fingerprint": "same",
                    },
                    {
                        "call_id": "c",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "argument_fingerprint": "different",
                    },
                    {
                        "call_id": "d",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "request_arguments": {},
                    },
                ]
            },
        }
    ]

    stats = scorecard._event_tool_stats(events)

    assert stats["calls"] == 4
    assert stats["identified_calls"] == 3
    assert stats["unknown_identity_calls"] == 1
    assert stats["duplicate_calls"] == 1
    assert stats["duplicate_ratio"] == 1 / 3


def test_tool_metric_accepts_runtime_tool_calls_and_deduplicates_call_ids() -> None:
    event = {
        "event_type": "agent_runtime.tool_call_completed",
        "payload": {
            "tool_call_id": "runtime-1",
            "tool_id": "web_login_form",
            "status": "completed",
            "metadata": {"arguments_preview": {"target": "http://target.test/login"}},
        },
    }

    stats = scorecard._event_tool_stats([event, event])

    assert stats["calls"] == 1
    assert stats["identified_calls"] == 1
    assert stats["duplicate_calls"] == 0


def test_confirmed_findings_take_cvss_from_the_model_authored_report() -> None:
    report = {
        "sections": [
            {
                "section_id": "vulnerability_findings",
                "items": [
                    {"title": "SQLi", "verified": True},
                    {"title": "LFI", "verified": True},
                ],
            }
        ],
        "markdown": (
            "## 漏洞发现\n"
            "### 已确认漏洞\n"
            "#### 1. SQLi\n"
            "- **CVSS 3.1**：8.8（`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`）\n"
            "#### 2. LFI\n"
            "- **CVSS 3.1**：7.5（`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`）\n"
            "### 候选发现与观察\n"
            "#### 3. Candidate\n"
            "- **CVSS 3.1**：未评分\n"
            "## 修复建议汇总\n"
        ),
    }

    findings = scorecard._confirmed_findings(report)

    assert [row["cvss_score"] for row in findings] == [8.8, 7.5]
    assert all(str(row["cvss_vector"]).startswith("CVSS:3.1/") for row in findings)
