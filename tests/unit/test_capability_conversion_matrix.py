from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_legacy_v2_runtime.host_target_loop import _candidate_claim_drafts  # noqa: E402


@pytest.mark.parametrize(
    ("claim_class", "fact_kind"),
    (
        ("command_injection", "command_output"),
        ("sqli", "sql_error_signal"),
        ("xss", "browser_execution"),
        ("path_traversal", "file_readback"),
        ("file_upload", "upload_readback"),
        ("csrf", "csrf_state_change"),
        ("weak_session", "session_cookie_script_access"),
        ("info_disclosure", "directory-listing"),
        ("brute_force", "credential_accepted"),
    ),
)
def test_each_supported_effect_shape_has_a_conservative_claim_draft(
    claim_class: str,
    fact_kind: str,
) -> None:
    target = f"http://target.test/{claim_class}"
    row = {
        "target": target,
        "method": "POST" if claim_class in {"file_upload", "csrf", "brute_force"} else "GET",
        "parameter": "input",
        "fact_kinds": [fact_kind],
        "evidence_ref_auth_modes": {"ev-matrix": ["credentialed_request"]},
        "proof_plans": [
            {
                "claim_ready": True,
                "claim_class": claim_class,
                "effect_kind": "state_change"
                if claim_class in {"file_upload", "csrf"}
                else "client_execution"
                if claim_class == "xss"
                else "data_access"
                if claim_class in {"sqli", "path_traversal", "command_injection"}
                else "disclosure"
                if claim_class == "info_disclosure"
                else "authentication",
                "claim_ready_evidence_refs": ["ev-matrix"],
            }
        ],
    }

    drafts = _candidate_claim_drafts(row)

    assert drafts, f"no conservative draft for {claim_class}"
    assert drafts[0]["claim_class"] == claim_class
    assert drafts[0]["evidence_refs"] == ["ev-matrix"]
    assert drafts[0]["report_fields"]["title"]
    assert drafts[0]["report_fields"]["impact"]
