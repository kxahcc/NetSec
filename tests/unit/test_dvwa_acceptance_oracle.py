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
