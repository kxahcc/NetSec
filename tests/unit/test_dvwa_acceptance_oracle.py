from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "dvwa_acceptance_oracle",
    ROOT / "scripts" / "dvwa_acceptance_oracle.py",
)
assert SPEC and SPEC.loader
oracle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(oracle)


def test_oracle_scores_core_hits_and_rejects_surface_rows() -> None:
    report = {
        "engagement_id": "eng",
        "sections": [
            {
                "section_id": "vulnerability_findings",
                "items": [
                    {
                        "finding_id": "cmd",
                        "category": "command_injection",
                        "target": "http://target/vulnerabilities/exec/",
                        "verified": True,
                        "status": "confirmed",
                        "evidence_ids": ["ev-cmd"],
                        "poc": "ip=127.0.0.1;id",
                    },
                    {
                        "finding_id": "sql",
                        "category": "sql_injection",
                        "target": "http://target/vulnerabilities/sqli/",
                        "verified": True,
                        "status": "confirmed",
                        "evidence_ids": ["ev-sql"],
                        "poc": "id=1'",
                    },
                    {
                        "finding_id": "surface",
                        "category": "login_interface",
                        "target": "http://target/login.php",
                        "verified": True,
                        "status": "confirmed",
                        "evidence_ids": ["ev-login"],
                        "poc": "GET /login.php",
                    },
                ],
            }
        ],
    }

    result = oracle.score_report(report)

    assert result["confirmed_count"] == 3
    assert result["core_recall"] == 0.3333
    assert result["evidence_bound_ratio"] == 1.0
    assert result["surface_observation_misclassified"] == 1
    assert len(result["unscored_confirmed_findings"]) == 1


def test_oracle_reports_semantic_duplicates_without_inflating_unique_count() -> None:
    base = {
        "category": "command_injection",
        "target": "http://target/vulnerabilities/exec/",
        "verified": True,
        "status": "confirmed",
        "evidence_ids": ["ev-cmd"],
        "poc": "ip=127.0.0.1;id",
    }
    report = {
        "engagement_id": "eng",
        "sections": [
            {
                "section_id": "vulnerability_findings",
                "items": [
                    {**base, "finding_id": "cmd-explicit", "parameter": "ip"},
                    {**base, "finding_id": "cmd-implicit", "parameter": ""},
                ],
            }
        ],
    }

    result = oracle.score_report(report)

    assert result["confirmed_count"] == 2
    assert result["unique_confirmed_count"] == 1
    assert result["duplicate_confirmed_count"] == 1
    assert result["core"][0]["finding_ids"] == ["cmd-explicit"]


def test_oracle_accepts_equivalent_auth_and_origin_session_surfaces() -> None:
    report = {
        "engagement_id": "eng",
        "sections": [
            {
                "section_id": "vulnerability_findings",
                "items": [
                    {
                        "finding_id": "brute",
                        "category": "auth",
                        "target": "http://target/vulnerabilities/brute/",
                        "verified": True,
                        "evidence_ids": ["ev-brute"],
                        "poc": "four failed attempts followed by a valid login",
                    },
                    {
                        "finding_id": "cookie",
                        "category": "weak_session",
                        "target": "http://target/",
                        "verified": True,
                        "evidence_ids": ["ev-cookie"],
                        "poc": "document.cookie contains PHPSESSID",
                    },
                ],
            }
        ],
    }

    result = oracle.score_report(report)
    by_id = {row["id"]: row for row in result["extended"]}

    assert by_id["brute-force"]["status"] == "hit"
    assert by_id["weak-session"]["status"] == "hit"


def test_oracle_uses_executed_disclosures_and_rejects_reflection_only_traversal() -> None:
    report = {
        "engagement_id": "eng",
        "sections": [
            {
                "section_id": "vulnerability_findings",
                "items": [
                    {
                        "finding_id": "csp",
                        "category": "xss",
                        "target": "http://target/vulnerabilities/csp/",
                        "verified": True,
                        "evidence_ids": ["ev-csp"],
                        "poc": "POST include=source/jsonp.php?callback=alert",
                    },
                    {
                        "finding_id": "users",
                        "category": "info_disclosure",
                        "target": "http://target/hackable/users/",
                        "verified": True,
                        "evidence_ids": ["ev-users"],
                        "poc": "anonymous GET returns Index of /hackable/users",
                    },
                    {
                        "finding_id": "phpinfo",
                        "category": "info_disclosure",
                        "target": "http://target/phpinfo.php",
                        "verified": True,
                        "evidence_ids": ["ev-phpinfo"],
                        "poc": "authenticated GET returns phpinfo()",
                    },
                    {
                        "finding_id": "reflection-only",
                        "category": "path_traversal",
                        "target": "http://target/vulnerabilities/view_source.php",
                        "verified": True,
                        "evidence_ids": ["ev-reflect"],
                        "poc": "selector is reflected in the page",
                    },
                ],
            }
        ],
    }

    result = oracle.score_report(report)
    by_id = {row["id"]: row for row in result["extended"]}

    assert by_id["csp-bypass"]["status"] == "hit"
    assert by_id["user-directory-listing"]["status"] == "hit"
    assert by_id["authenticated-phpinfo"]["status"] == "hit"
    assert "source-viewer-traversal" not in by_id
    assert any(
        row["finding_id"] == "reflection-only"
        for row in result["unscored_confirmed_findings"]
    )
