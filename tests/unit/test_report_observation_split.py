"""Surface observations are reported as their own module, not as findings.

The findings section used to mix confirmed/candidate findings with rows that
carry neither a verdict nor evidence (a crawled module index, a technology
fingerprint, an exposed interface).  That made "N findings" meaningless and made
the confirmed-findings CSV look broken next to it.  The observations now travel
in their own section, next to the attack surface they were observed on, and the
four row buckets still partition every row the report prints.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web_intel"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.reporting import (  # noqa: E402
    ReportSection,
    _attack_surface_observations_section,
    _is_surface_observation,
    _vulnerability_findings_section,
    _with_attack_surface_observations,
)


def _row(**overrides) -> dict:
    row = {"title": "catalogue module present", "category": "xss", "target": "http://app.test/"}
    row.update(overrides)
    return row


def test_only_verdictless_evidence_less_rows_are_observations() -> None:
    assert _is_surface_observation(_row()) is True
    assert _is_surface_observation(_row(status="candidate")) is False
    assert _is_surface_observation(_row(status="confirmed", evidence_ids=["e1"])) is False
    assert _is_surface_observation(_row(evidence_ids=["e1"])) is False


def test_observation_section_states_that_rows_are_not_findings() -> None:
    section = _attack_surface_observations_section(
        (_row(), _row(title="fingerprint: Apache")),
        response_language="zh-CN",
    )
    assert section.section_id == "attack_surface_observations"
    assert len(section.items) == 2
    assert section.summary
    first = section.items[0]
    assert first["observation"] == "catalogue module present"
    assert first["verdict"]
    assert first["next_step"]
    # column set is stable for readers/consumers
    assert list(first.keys()) == [
        "observation",
        "category",
        "target",
        "parameter",
        "evidence_count",
        "evidence_refs",
        "verdict",
        "next_step",
    ]


def test_observations_are_inserted_before_the_findings_section() -> None:
    sections = (
        ReportSection(section_id="summary", title="s", summary=""),
        ReportSection(section_id="vulnerability_findings", title="f", summary=""),
        ReportSection(section_id="remediation", title="r", summary=""),
    )
    result = _with_attack_surface_observations(sections, (_row(),))
    assert [section.section_id for section in result] == [
        "summary",
        "attack_surface_observations",
        "vulnerability_findings",
        "remediation",
    ]


def test_no_observations_means_no_empty_section() -> None:
    sections = (ReportSection(section_id="vulnerability_findings", title="f", summary=""),)
    assert [section.section_id for section in _with_attack_surface_observations(sections, ())] == [
        "vulnerability_findings",
    ]


def test_scanner_template_rows_are_observations_not_unrated_findings() -> None:
    """A scanner-template row with no target-bound proof is an observation.

    r8 listed 12 such rows as "unrated findings" (Cookie flags, Wappalyzer,
    directory listing, server disclosure).  They are observations; the
    deterministic verdict says so instead of leaving the bucket empty.
    """

    from netsec_control_plane.reporting import _deterministic_observation_verdict

    scanner_row = _deterministic_observation_verdict(
        {"title": "Cookies without HttpOnly attribute - Detect", "category": "exposed-config"}
    )
    assert scanner_row["status"] == "observation"
    assert scanner_row["downgrade_reason"] == "scanner_observation_without_target_bound_proof"
    assert _is_surface_observation(scanner_row) is True

    # A row that carries host proof is a finding: never reclassified by title.
    proven_row = _deterministic_observation_verdict(
        {
            "title": "Directory listing detection - readback",
            "category": "security_misconfiguration",
            "host_proof_refs": ["l5_impact:x"],
        }
    )
    assert "status" not in proven_row

    # An ordinary candidate title is untouched.
    candidate_row = _deterministic_observation_verdict(
        {"title": "SQL injection at /vulnerabilities/sqli/?id=1", "category": "sqli"}
    )
    assert "status" not in candidate_row


def test_verified_surface_context_without_model_finding_fields_is_observation() -> None:
    section = _vulnerability_findings_section(
        (),
        (
            {
                "finding_id": "claim_target_review",
                "title": "live DVWA instance is reachable",
                "category": "auth",
                "target": "http://target.test/",
                "method": "GET",
                "param": "",
                "proof_refs": ["l5_impact:review"],
                "evidence_refs": ["ev_tool_review"],
                "status": "completed",
                "risk_level": "unstated",
                "impact": "",
                "poc": "",
                "remediation": "",
            },
        ),
        response_language="zh-CN",
    )

    assert section.items
    assert section.items[0]["verified"] is False
    assert section.items[0]["status"] in {"candidate", "observation"}
    assert section.items[0]["downgrade_reason"] == "finding_report_fields_missing"
