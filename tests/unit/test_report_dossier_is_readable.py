"""The report writer is fed facts in the reader's words, not field names (ledger C.50).

r22's narrative said "拒绝模式：无（denied_patterns 为空）" and "凭据：credential_ref_count = 0":
the model quoted the dossier's key names back at the reader, because the dossier handed it the
raw scope document.  The platform's own prompt already forbids internal ids; the input it gives
the model has to stop handing over the other half.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app import (  # noqa: E402
    _readable_results_dossier,
    _readable_scope,
    _workspace_state_readable,
)

#: Field names the reader must never meet.  A name here reaching a report is the defect.
FORBIDDEN = (
    "denied_patterns",
    "credential_ref_count",
    "passive_candidates",
    "dns_verification",
    "http_probe",
    "port_scan",
    "deep_test_targets",
    "auto_approve_candidates",
    "risk_mode",
    "open_mode",
    "safe_mode",
)


def _dossier() -> dict:
    return {
        "project_name": "Acceptance r22 (no profile)",
        "confirmed_count": 2,
        "candidate_count": 1,
        "highest_risk": "medium",
        "targets": ["http://192.168.78.1:9100/"],
        "scope": {
            "title": "Acceptance r22 (no profile)",
            "allowed_roots": ["http://192.168.78.1:9100/"],
            "risk_mode": "open_mode",
            "denied_patterns": [],
            "quotas": {"passive_candidates": 10000, "http_probe": 2000, "auto_approve_candidates": True},
            "credential_refs": [],
            "proof_channels": [],
            "objectives": "",
            "roe_notes": "",
        },
        "findings": [],
        "verified_findings": [],
        "candidate_findings": [],
        "observations": [],
        "judgement_rows": [],
        "proof_channels": [],
        "submission_rows": [],
        "evidence_number_map": {},
        "aggregated_stats": {},
        "audit_metrics": {},
        "timeline_rows": [],
        "workspace_state": {
            "phase": "web_surface_assessment",
            "channel_count": 3,
            "terminal_channel_count": 1,
            "candidate_channel_count": 2,
            "evidence_count": 4,
            "evidence_judgement_count": 2,
            "unadjudicated_channels": [],
            "evidence": [
                {
                    "evidence_id": "ev_tool_abc",
                    "tool_id": "curl_http_probe",
                    "target": "http://192.168.78.1:9100/login.php",
                    "summary": "HTTP 200 with a login form",
                    "binding": "url",
                }
            ],
            "judgement_summary": [
                {"evidence_id": "ev_tool_abc", "status": "accepted", "validation_depth": "readback", "reason": "response body"}
            ],
        },
    }


def test_the_readable_dossier_carries_no_field_names() -> None:
    readable = _readable_results_dossier(_dossier())
    blob = json.dumps(readable, ensure_ascii=False)
    leaked = [name for name in FORBIDDEN if name in blob]
    assert leaked == [], f"the dossier still hands the model these field names: {leaked}"
    # The facts themselves survive -- this is a rename, not a deletion.
    scope = readable["授权范围"]
    assert scope["风险模式"] == "完全放开模式"
    assert scope["配额上限"]["被动候选资产上限"] == 10000
    assert scope["凭据条数"] == 0
    detailed = _workspace_state_readable(_dossier()["workspace_state"], include_details=True)
    assert detailed["证据事实摘要"][0]["证据编号"] == "ev_tool_abc"
    assert "evidence_id" not in json.dumps(detailed, ensure_ascii=False)


def test_the_scope_labeller_keeps_unknown_keys_visible() -> None:
    """An unmapped key stays in the dossier: the platform must not silently drop a fact."""

    scope = _readable_scope({"risk_mode": "custom_mode", "quotas": {"something_new": 3}})
    assert scope["风险模式"] == "custom_mode"
    assert scope["配额上限"]["something_new"] == 3


def test_the_results_prompt_forbids_platform_field_names() -> None:
    source = (ROOT / "services" / "api" / "netsec_control_plane" / "app.py").read_text(encoding="utf-8")
    marker = source.index("禁止出现平台字段名与代号")
    block = source[marker : marker + 400]
    for name in ("denied_patterns", "credential_ref_count", "passive_candidates"):
        assert name in block, f"the prompt no longer names {name} among the forbidden field names"


def test_the_writer_sees_the_coverage_it_must_state() -> None:
    """The dossier carried channels and evidence but not what the ledger still owed."""

    workspace = {
        "phase": "host_run_review",
        "coverage_depth": "standard",
        "channel_count": 1,
        "terminal_channel_count": 0,
        "candidate_channel_count": 1,
        "evidence_count": 1,
        "evidence_judgement_count": 1,
        "coverage_readings": {
            "obligation_total": 232,
            "obligation_open_count": 155,
            "obligation_terminal_rate": 0.33,
            "obligation_terminal_by_status": {"accepted": 61, "not_attempted": 12},
            "host_run_executed_node_count": 5,
            "host_run_skipped_node_count": 11,
            "host_run_skipped_nodes": ["l3_safe_validation"],
            "host_run_open_obligation_count": 155,
        },
    }

    readable = _workspace_state_readable(workspace)

    assert readable["覆盖读数"]["未结义务数"] == 155
    assert readable["覆盖读数"]["主机运行跳过节点数"] == 11
    assert readable["覆盖读数"]["义务终态率"] == 0.33
    blob = json.dumps(readable, ensure_ascii=False)
    assert "obligation_open_count" not in blob, "an internal field name reached the model again"


def test_the_writer_receives_host_judge_rows_not_only_benchmark_verdicts() -> None:
    dossier = _dossier()
    dossier["proof_channels"] = []
    dossier["submission_rows"] = []
    dossier["judgement_rows"] = [
        {
            "status": "accepted",
            "category": "sqli",
            "target": "http://target.test/item?id=1",
            "proof_refs": ["ev-readback"],
            "summary": "boolean differential and backend row readback",
        },
        {
            "status": "refuted",
            "category": "info_disclosure",
            "target": "http://target.test/phpinfo.php",
            "proof_refs": ["ev-control"],
            "summary": "anonymous control redirected to login",
        },
    ]
    dossier["evidence_number_map"] = {
        "ev-readback": 3,
        "ev-control": 7,
    }

    readable = _readable_results_dossier(dossier)
    rows = readable["判定反馈"]

    assert rows[0]["判定"] == "接受"
    assert rows[0]["证据"] == "证据 3"
    assert rows[1]["判定"] == "否定"
    assert rows[1]["目标"] == "http://target.test/phpinfo.php"
    assert "claims" not in json.dumps(rows, ensure_ascii=False).lower()


def test_the_prompt_forbids_calling_a_partial_run_complete() -> None:
    """A writing rule the model needs: 155 undecided obligations is not 'all complete'."""

    source = (ROOT / "services" / "api" / "netsec_control_plane" / "app.py").read_text(encoding="utf-8")
    marker = source.index("覆盖读数（工作台状态里的")
    block = source[marker : marker + 400]
    assert "不得" in block and "全部完成" in block
