"""One endpoint instance is one report row.

The operator's complaint: the same module appeared in the report several times
with different wording ("module present", "at /path/", "signal confirmed",
"readback").  The old dedupe key was (exact category string, raw URL), so a
reworded category or a different query string minted a new row.  Rows now
collapse on (category family, endpoint path) and the merge keeps the best
evidence plus an explicit instance count.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web_intel"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.reporting import (  # noqa: E402
    _merge_finding_instance_rows,
    _vulnerability_findings_section,
)
from netsec_control_plane.report_export import row_status  # noqa: E402


def _candidate(
    *,
    finding_id: str,
    title: str,
    category: str,
    severity: str,
    url: str,
    param: str = "",
    evidence_ids: tuple[str, ...] = (),
) -> SimpleNamespace:
    return SimpleNamespace(
        finding_id=finding_id,
        title=title,
        category=category,
        severity_signal=severity,
        url=url,
        param=param,
        method="GET",
        validation_plan={},
        evidence_refs=tuple(
            SimpleNamespace(evidence_id=evidence_id, artifact_uri="") for evidence_id in evidence_ids
        ),
    )


def test_same_instance_collapses_across_wording_and_query_strings() -> None:
    findings = (
        _candidate(
            finding_id="cand:xss-r",
            title="XSS module at /vulnerabilities/xss_r/",
            category="reflected_xss",
            severity="medium",
            url="http://app.test/vulnerabilities/xss_r/?name=a",
            param="name",
        ),
        _candidate(
            finding_id="cand:xss-r-confirmed",
            title="XSS (signal confirmed) /vulnerabilities/xss_r/",
            category="reflected_xss",
            severity="high",
            url="http://app.test/vulnerabilities/xss_r/?name=b",
            param="name",
            evidence_ids=("evidence-xss-1",),
        ),
    )
    section = _vulnerability_findings_section(findings, ())
    assert len(section.items) == 1
    row = section.items[0]
    assert row["instance_count"] == 2
    # the merge keeps the evidence and the more severe signal, not the first row
    assert row["evidence_ids"] == ["evidence-xss-1"]
    assert row["risk_level"] == "high"


def test_a_merged_row_cannot_be_verified_and_candidate_at_once() -> None:
    """The merged row's level is derived from its merged proof state.

    The merge OR-ed ``verified`` (``base or extra``) but kept the base row's
    ``status``, so merging a host-proven row into an unconfirmed one produced a
    row that was ``verified=True`` and ``status="candidate"`` at the same time.
    The renderer read the status and the writer's fact bundle read the flag, so
    the same row could be a candidate on one surface and confirmed on another.
    """

    base = {
        "finding_id": "cand:xss-r",
        "title": "XSS module at /vulnerabilities/xss_r/",
        "category": "reflected_xss",
        "status": "candidate",
        "verified": False,
        "evidence_ids": ["evidence-xss-1"],
        "target": "http://app.test/vulnerabilities/xss_r/",
        "param": "name",
    }
    proven = {**base, "finding_id": "cand:xss-r-confirmed", "verified": True}

    merged = _merge_finding_instance_rows(base, proven)

    assert merged["verified"] is True
    assert merged["status"] == "confirmed"
    assert row_status(merged) == "confirmed"


def test_different_endpoints_stay_separate_rows() -> None:
    findings = (
        _candidate(
            finding_id="cand:exec",
            title="command injection module at /vulnerabilities/exec/",
            category="command_injection",
            severity="high",
            url="http://app.test/vulnerabilities/exec/",
            param="ip",
        ),
        _candidate(
            finding_id="cand:fi",
            title="file inclusion module at /vulnerabilities/fi/",
            category="file_inclusion",
            severity="high",
            url="http://app.test/vulnerabilities/fi/?page=include.php",
            param="page",
        ),
    )
    section = _vulnerability_findings_section(findings, ())
    assert len(section.items) == 2
    assert all("instance_count" not in row for row in section.items)
