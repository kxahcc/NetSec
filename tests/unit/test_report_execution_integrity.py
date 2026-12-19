from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.reporting import (  # noqa: E402
    _canonical_domain_finding_rows,
    _executive_summary,
    _execution_integrity_section,
    _markdown_section,
    _summary_section,
    _target_impact_finding_ids,
)
from netsec_control_plane.app import (  # noqa: E402
    _readable_results_dossier,
    _report_writer_full_markdown,
)
from netsec_agent_framework.host_domain_contract import effect_kind_for_claim  # noqa: E402
from netsec_v2_contracts.class_names import canonical_class_name  # noqa: E402
from netsec_control_plane.class_vocabulary import is_vulnerability_class  # noqa: E402


def _runtime_failure_event() -> SimpleNamespace:
    containing = "Port could not be cast to integer value as '9100$u'"
    return SimpleNamespace(
        event_type="host_run.completed",
        payload={
            "run_id": "host-r147",
            "status": "failed",
            "completion_outcome": "failed",
            "message": containing,
            "host_terminal_reason": containing,
            "turn_index": 22,
        },
    )


def test_runtime_failure_reports_its_cause_without_becoming_a_security_finding() -> None:
    run = SimpleNamespace(
        run_id="host-r147",
        status=SimpleNamespace(value="failed"),
        last_message="Port could not be cast to integer value as '9100$u'",
    )

    section = _execution_integrity_section(
        (run,),
        host_validation_findings=(),
        events=(_runtime_failure_event(),),
        response_language="zh-CN",
    )
    row = section.items[0]

    assert row["failure_owner"] == "agent_runtime"
    assert row["terminal_reason"] == "Port could not be cast to integer value as '9100$u'"
    assert row["security_classification"] == "not_a_security_finding"
    assert row["target_impact_finding_ids"] == []
    assert "9100$u" in "\n".join(
        _markdown_section(section, response_language="zh-CN")
    )


def test_evidence_bound_target_impact_is_retained_as_a_core_finding() -> None:
    run = SimpleNamespace(
        run_id="host-impact",
        status=SimpleNamespace(value="failed"),
        last_message="target process became unreachable after confirmed impact",
    )
    event = SimpleNamespace(
        event_type="host_run.completed",
        payload={
            "run_id": "host-impact",
            "status": "failed",
            "host_terminal_reason": "target_unreachable after payload",
        },
    )
    impact_finding = {
        "finding_id": "finding-service-down",
        "title": "Confirmed process termination caused service unavailability",
        "category": "dos",
        "risk_level": "high",
        "status": "confirmed",
        "evidence_refs": ["ev-impact-readback"],
        "proof_refs": ["l5_impact:finding-service-down"],
    }

    section = _execution_integrity_section(
        (run,),
        host_validation_findings=(impact_finding,),
        events=(event,),
        response_language="zh-CN",
    )
    row = section.items[0]

    assert row["failure_owner"] == "target_transport_or_impact"
    assert row["target_impact_finding_ids"] == ["finding-service-down"]
    assert row["security_classification"] == "target_impact_finding"

    summary = _summary_section((), (impact_finding,), (event,), host_runs=(run,))
    assert summary.items[0]["target_impact_finding_count"] == 1
    assert summary.items[0]["target_impact_finding_ids"] == ["finding-service-down"]


def test_runtime_failure_does_not_enter_the_target_impact_summary_count() -> None:
    run = SimpleNamespace(
        run_id="host-r147",
        status=SimpleNamespace(value="failed"),
        last_message="Port could not be cast to integer value as '9100$u'",
    )

    summary = _summary_section(
        (),
        (),
        (_runtime_failure_event(),),
        host_runs=(run,),
    )

    assert summary.items[0]["target_impact_finding_count"] == 0
    assert summary.items[0]["target_impact_finding_ids"] == []

    executive = _executive_summary(
        assets=(),
        assessment=None,
        host_runs=(run,),
        host_evidence_syncs=(),
        agent_actions=(),
        flow={"current_phase": "host_run_review", "metrics": {}},
        response_language="zh-CN",
        coverage={},
    )
    assert "Port could not be cast" in executive
    assert "失败原因" in executive


def test_only_target_impact_effects_are_projected_as_l5_impact() -> None:
    ordinary = {
        "finding_id": "finding-config",
        "title": "Configuration source disclosed",
        "target": "http://target/config.bak",
        "claim_class": "info_disclosure",
        "effect_kind": "disclosure",
        "evidence_refs": ["ev-config"],
    }
    impact = {
        "finding_id": "finding-service-down",
        "title": "Process termination removed the service",
        "target": "http://target/action",
        "claim_class": "dos",
        "effect_kind": "availability_impact",
        "evidence_refs": ["ev-impact"],
    }

    rows = _canonical_domain_finding_rows((ordinary, impact))
    by_id = {row["finding_id"]: row for row in rows}

    assert by_id["finding-config"]["channel"] == "accepted_claim"
    assert by_id["finding-config"]["proof_refs"] == ["accepted_claim:finding-config"]
    assert by_id["finding-service-down"]["channel"] == "l5_impact"
    assert by_id["finding-service-down"]["proof_refs"] == [
        "l5_impact:finding-service-down"
    ]
    assert _target_impact_finding_ids(rows) == ["finding-service-down"]


def test_real_target_destruction_classes_keep_a_target_impact_effect() -> None:
    assert canonical_class_name("denial_of_service") == "dos"
    assert canonical_class_name("service_disruption") == "dos"
    assert canonical_class_name("data_destruction") == "integrity_impact"
    assert is_vulnerability_class("dos")
    assert is_vulnerability_class("integrity_impact")
    assert effect_kind_for_claim({"claim_class": "dos"}) == "availability_impact"
    assert effect_kind_for_claim({"claim_class": "data_destruction"}) == "integrity_impact"


def test_report_writer_receives_the_exact_runtime_failure_and_reporting_boundary() -> None:
    reason = "Port could not be cast to integer value as '9100$u'"
    execution_row = {
        "run_id": "host-r147",
        "host_terminal_status": "failed",
        "completion_outcome": "failed",
        "failure_owner": "agent_runtime",
        "terminal_reason": reason,
        "security_classification": "not_a_security_finding",
        "target_availability_conclusion": "no_target_impact_finding_recorded",
        "target_impact_finding_ids": [],
        "reporting_note": "runtime failure is not a target vulnerability",
    }
    dossier = {
        "project_name": "R147",
        "verified_findings": [],
        "candidate_findings": [],
        "observations": [],
        "evidence_ids": [],
        "execution_integrity_rows": [execution_row],
    }

    readable = _readable_results_dossier(dossier)
    assert readable["执行完整性与目标影响"][0]["失败原因"] == reason

    markdown = (
        "# R147 测试报告\n\n"
        "## 执行摘要\n无确认漏洞。\n\n"
        "## 范围与授权\n范围。\n\n"
        "## 测试方法与限制\n方法。\n\n"
        "## 判定反馈\n无外部证明通道。\n\n"
        f"## 执行完整性与目标影响\nHost 内部失败：{reason}。这不是目标漏洞。\n\n"
        "## 攻击面观测\n本范围没有需要单独记录的观测。\n\n"
        "## 漏洞发现\n### 已确认漏洞\n无。\n\n### 候选发现与观察\n无。\n\n"
        "## 修复建议汇总\n修复。\n\n"
        "<!-- coverage: confirmed=0 candidate=0 -->\n"
    )
    captured: list[list[dict]] = []

    class _Provider:
        def chat(self, messages, temperature=0.1):  # noqa: ANN001
            captured.append([dict(item) for item in messages])
            return SimpleNamespace(message={"content": markdown})

    _report_writer_full_markdown(_Provider(), dossier, "results", "zh-CN")
    prompt = "\n".join(str(item.get("content") or "") for item in captured[0])
    assert "Agent、runtime、tool、provider 或 parser 的失败不得改写成目标漏洞" in prompt
    assert reason in prompt
