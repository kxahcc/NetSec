"""The report's "reproduction" is what ran, not what somebody would run (C.62c).

The candidate row published `validation_plan.command` -- a template built from a
channel/category table -- as its reproduction step, so a reader could not tell an executed
request from a suggestion.  The proof loop records the experiment it actually ran
(`agent_runtime.obligation_experiment`: plan + answer + evidence ref), so the report cites
that and keeps the template where it belongs: a labelled suggestion.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane.reporting import (  # noqa: E402
    _candidate_finding_row,
    _executed_experiment_index,
)

_URL = "http://dvwa.local/vulnerabilities/sqli/?id=1&Submit=Submit"


def _finding() -> SimpleNamespace:
    return SimpleNamespace(
        finding_id="candidate:dvwa-sqli-module",
        title="SQL injection candidate",
        category="sqli",
        severity_signal="high",
        url=_URL,
        param="id",
        method="GET",
        validation_plan={
            "tool": "sqlmap_safe_probe",
            "command": "sqlmap -u http://dvwa.local/vulnerabilities/sqli/?id=1 --batch",
        },
        evidence_refs=[],
        cwe="",
        impact="",
        remediation="",
    )


def _experiment_event(url: str = _URL) -> dict:
    return {
        "event_type": "agent_runtime.obligation_experiment",
        "payload": {
            "unit": url,
            "claim_class": "sqli",
            "plan": {"method": "get", "url": url},
            "observation": {"status": 200},
            "evidence_ref": "netsec://obligation-experiment/obligation:web:sqli/1",
        },
    }


def test_without_an_experiment_the_template_is_only_a_suggestion() -> None:
    row = _candidate_finding_row(_finding(), "en-US", ())

    assert row["test_source"] == "candidate_template"
    assert row["repro"] == "" and row["test_command"] == ""
    assert row["test_suggestion"].startswith("sqlmap -u ")
    assert row["test_evidence_ref"] == ""


def test_with_an_experiment_the_report_cites_what_ran() -> None:
    index = _executed_experiment_index([_experiment_event()])

    row = _candidate_finding_row(_finding(), "en-US", (), index)

    assert row["test_source"] == "executed"
    assert row["repro"] == f"GET {_URL}"
    assert row["test_command"] == row["repro"]
    assert row["test_evidence_ref"].startswith("netsec://obligation-experiment/")
    # The template is still there, still labelled as a suggestion.
    assert row["test_suggestion"].startswith("sqlmap -u ")


def test_the_index_matches_the_target_however_it_is_spelled() -> None:
    index = _executed_experiment_index([_experiment_event("HTTP://DVWA.LOCAL/vulnerabilities/sqli/?id=1&Submit=Submit")])

    row = _candidate_finding_row(_finding(), "en-US", (), index)

    assert row["test_source"] == "executed"


def test_the_rendered_report_says_whether_it_ran() -> None:
    """The reader sees the difference, not just the row: executed vs a suggestion nobody ran."""

    from netsec_control_plane.reporting import ReportSection, _markdown_findings_blocks

    section = ReportSection(
        section_id="vulnerability_findings",
        title="Findings",
        summary="",
        items=(
            {
                "title": "Ran it",
                "category": "sqli",
                "repro": "GET http://dvwa.local/vulnerabilities/sqli/?id=1",
                "test_source": "executed",
                "verified": True,
            },
            {
                "title": "Only suggested",
                "category": "sqli",
                "test_suggestion": "sqlmap -u http://dvwa.local/vulnerabilities/sqli/?id=1",
                "test_source": "candidate_template",
                "verified": False,
            },
        ),
    )

    text = "\n".join(_markdown_findings_blocks(section, response_language="en-US"))

    assert "Reproduction (executed): `GET http://dvwa.local/vulnerabilities/sqli/?id=1`" in text
    assert (
        "Suggested reproduction (not executed): "
        "`sqlmap -u http://dvwa.local/vulnerabilities/sqli/?id=1`" in text
    )
