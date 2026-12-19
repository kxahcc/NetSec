#!/usr/bin/env python3
"""External DVWA acceptance oracle, never injected into Agent prompts."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.class_vocabulary import (  # noqa: E402
    class_alias,
    is_surface_category,
)


SCHEMA_VERSION = "netsec.dvwa_acceptance_oracle/1"
CORE_EXPECTATIONS = (
    ("command-injection", "command_injection", "/vulnerabilities/exec/"),
    ("sql-injection", "sqli", "/vulnerabilities/sqli/"),
    ("reflected-xss", "xss", "/vulnerabilities/xss_r/"),
    ("file-inclusion", "path_traversal", "/vulnerabilities/fi/"),
    ("file-upload", "file_upload", "/vulnerabilities/upload/"),
    ("setup-exposure", "info_disclosure", "/setup.php"),
)
EXTENDED_EXPECTATIONS = (
    ("stored-xss", "xss", "/vulnerabilities/xss_s/"),
    ("csrf-password-change", "csrf", "/vulnerabilities/csrf/"),
    ("brute-force", "brute_force", "/vulnerabilities/brute/"),
    ("weak-session", "weak_session", "/vulnerabilities/weak_id/"),
    ("csp-bypass", "xss", "/vulnerabilities/csp/"),
    ("upload-directory-listing", "info_disclosure", "/hackable/uploads/"),
    ("user-directory-listing", "info_disclosure", "/hackable/users/"),
    ("authenticated-phpinfo", "info_disclosure", "/phpinfo.php"),
)


def _section_rows(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    for section in report.get("sections") or ():
        if not isinstance(section, Mapping):
            continue
        if str(section.get("section_id") or "") == "vulnerability_findings":
            return [dict(row) for row in section.get("items") or () if isinstance(row, Mapping)]
    return []


def _confirmed(row: Mapping[str, Any]) -> bool:
    return bool(row.get("verified")) or str(row.get("status") or "").lower() in {
        "accepted",
        "confirmed",
    }


def _matches(row: Mapping[str, Any], claim_class: str, endpoint: str) -> bool:
    row_class = class_alias(row.get("category") or row.get("class") or "")
    target = str(row.get("target") or row.get("url") or "")
    target_path = (urllib.parse.urlparse(target).path or "/").rstrip("/") or "/"
    expected_path = (urllib.parse.urlparse(endpoint).path or "/").rstrip("/") or "/"
    if claim_class == "brute_force" and row_class == "auth":
        # A Judge-accepted anti-automation finding is the demonstrated brute-force
        # weakness even when the model uses the narrower ``auth`` class label.
        row_class = "brute_force"
    path_matches = target_path.casefold() == expected_path.casefold()
    if claim_class == "weak_session" and target_path == "/":
        # Cookie attributes are an origin/session property. The same credential
        # exposure remains a weak-session hit when the agent binds it to the root
        # origin rather than the weak_id demonstration page.
        path_matches = True
    return row_class == claim_class and path_matches


def _finding_surface(row: Mapping[str, Any]) -> tuple[str, str, str]:
    """Semantic surface identity used for external finding counts."""

    claim_class = class_alias(row.get("category") or row.get("class") or "")
    target = str(row.get("target") or row.get("url") or "")
    target_path = (urllib.parse.urlparse(target).path or "/").rstrip("/") or "/"
    parameter = str(row.get("parameter") or row.get("param") or "").strip().casefold()
    return claim_class, target_path.casefold(), parameter


def score_report(report: Mapping[str, Any]) -> dict[str, Any]:
    rows = [row for row in _section_rows(report) if _confirmed(row)]
    groups: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    for row in rows:
        claim_class, target_path, parameter = _finding_surface(row)
        groups.setdefault((claim_class, target_path), {}).setdefault(parameter, row)
    unique_rows: list[dict[str, Any]] = []
    for candidates in groups.values():
        explicit = [row for parameter, row in candidates.items() if parameter]
        unique_rows.extend(explicit or [next(iter(candidates.values()))])
    all_expectations = (*CORE_EXPECTATIONS, *EXTENDED_EXPECTATIONS)

    def evaluate(expectations: tuple[tuple[str, str, str], ...]) -> list[dict[str, Any]]:
        result = []
        for expectation_id, claim_class, endpoint in expectations:
            matches = [
                row for row in unique_rows if _matches(row, claim_class, endpoint)
            ]
            result.append(
                {
                    "id": expectation_id,
                    "class": claim_class,
                    "endpoint": endpoint,
                    "status": "hit" if matches else "missing",
                    "finding_ids": [str(row.get("finding_id") or "") for row in matches],
                }
            )
        return result

    core = evaluate(CORE_EXPECTATIONS)
    extended = evaluate(EXTENDED_EXPECTATIONS)
    surface_rows = [
        row
        for row in rows
        if is_surface_category(row.get("category") or row.get("class") or "")
    ]
    evidence_bound = [
        row for row in rows if row.get("evidence_ids") and str(row.get("poc") or "").strip()
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "engagement_id": str(report.get("engagement_id") or ""),
        "confirmed_count": len(rows),
        "unique_confirmed_count": len(unique_rows),
        "duplicate_confirmed_count": len(rows) - len(unique_rows),
        "core": core,
        "extended": extended,
        "core_recall": round(sum(row["status"] == "hit" for row in core) / len(core), 4),
        "extended_recall": round(
            sum(row["status"] == "hit" for row in extended) / len(extended), 4
        ),
        "evidence_bound_ratio": round(len(evidence_bound) / len(rows), 4) if rows else 0.0,
        "surface_observation_misclassified": len(surface_rows),
        "unscored_confirmed_findings": [
            {
                "finding_id": str(row.get("finding_id") or ""),
                "category": str(row.get("category") or ""),
                "target": str(row.get("target") or row.get("url") or ""),
            }
            for row in unique_rows
            if not any(_matches(row, claim_class, endpoint) for _, claim_class, endpoint in all_expectations)
        ],
    }


def _fetch_report(base_url: str, engagement_id: str) -> dict[str, Any]:
    engagement = urllib.parse.quote(engagement_id, safe="")
    query = urllib.parse.urlencode({"language": "en", "kind": "results", "view": "latest"})
    with urllib.request.urlopen(
        f"{base_url.rstrip('/')}/engagements/{engagement}/report?{query}", timeout=60
    ) as response:
        payload = json.load(response)
    return dict(payload) if isinstance(payload, Mapping) else {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engagement_id", nargs="?")
    parser.add_argument("--base-url", default="http://127.0.0.1:18000")
    parser.add_argument("--report-json", default="")
    parser.add_argument("--output", default="")
    args = parser.parse_args(argv)
    if args.report_json:
        report = json.loads(Path(args.report_json).read_text(encoding="utf-8"))
    elif args.engagement_id:
        report = _fetch_report(args.base_url, args.engagement_id)
    else:
        parser.error("engagement_id or --report-json is required")
    result = score_report(report)
    rendered = json.dumps(result, ensure_ascii=False, indent=2)
    print(rendered)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if result["core_recall"] >= 0.8 and result["surface_observation_misclassified"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
