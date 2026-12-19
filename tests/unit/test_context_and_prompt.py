from __future__ import annotations

import json
from pathlib import Path

from agent.core.attack_paths import has_unresolved_attack_surfaces, select_primary_control_path, should_defer_repeated_path
from agent.core.context import build_decision_context, prompt_context_from_runtime, prompt_delta_from_runtime, summarize_observation, tool_output_feedback
from agent.core.critic import assess_latest_feedback
from agent.core.models import ToolOutput
from agent.core.memory import select_salient_observations
from agent.core.observer import observe_tool_output
from agent.core.parsers import attach_request_context, parse_metasploit_exploit
from agent.core.render import render_run_overview
from agent.core.run_state import AttackPathRecord, ControlProofAttempt, HumanGateRecord, RunIntent, RunState, ServiceFinding, ToolObservation, VulnerabilityHypothesis
from agent.core.models import Scope
from agent.core.tool_registry import ToolRegistry
from agent.core.tool_result_envelope import build_tool_result_envelope
from agent.core.prompt_slimming import compact_finding_for_prompt
from netsec_v2_contracts import EvidenceReference, EvidenceStage, EvidenceType, TargetBinding


def test_build_decision_context_contains_model_ready_fields(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="safe_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry)

    assert context["kind"] == "three_layer_runtime_context_v1"
    assert context["stable_prefix"]["kind"] == "stable_prefix_v1"
    assert context["session_recap"]["kind"] == "structured_session_recap_v1"
    window = context["working_window"]
    assert window["run"]["phase"] == "initialized"
    assert window["scope"]["allowed_hosts"] == ["192.168.78.130"]
    assert window["response_contract"]["preferred"].startswith("Return exactly one useful function call")
    assert window["attack_path_manager"]["callable"] is False
    assert window["attack_path_manager"]["not_a_tool"] is True
    assert "Do not call attack_path_manager" in window["attack_path_manager"]["access_rule"]
    assert any(tool["id"] == "nmap_service_scan" for tool in window["available_tools"])


def test_prompt_context_omits_stable_prefix_and_slims_tool_details(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    context = build_decision_context(state, Scope(("192.168.78.130",)), registry)
    context["working_window"]["recent_failures"] = [
        {
            "tool_id": "metasploit_console_rpc",
            "status": "failed",
            "summary": "B" * 2000,
            "parsed_findings": [{"type": "noise", "index": index} for index in range(20)],
            "artifact_paths": [f"evidence/{index}.txt" for index in range(10)],
        }
    ]
    prompt_context = prompt_context_from_runtime(context)
    window = prompt_context["working_window"]

    assert "stable_prefix" not in prompt_context
    assert "available_tools" not in window
    assert any(item["id"] == "target_shell_command" for item in window["tool_index"])
    assert "notes" not in window["tool_index"][0]
    assert len(window["recent_failures"][0]["summary"]) < 700
    assert len(window["recent_failures"][0]["parsed_findings"]) == 5
    assert "control_schema" not in window["response_contract"]

    prompt_delta = prompt_delta_from_runtime(context)
    assert prompt_delta["kind"] == "append_only_runtime_delta_v1"
    assert prompt_delta["state_pointer"]["resource_uri"] == "netsec://current-context"
    assert "working_window" not in prompt_delta
    assert prompt_delta["latest_failures"][0]["parsed_findings"]
    assert any(item["id"] == "target_shell_command" for item in prompt_delta["tool_policy"]["tool_index_sample"])


def test_run_overview_separates_total_turns_from_current_budget() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        llm_turn_count=42,
        step_budget=32,
    )

    overview = render_run_overview(state)

    assert "LLM turns total: 42" in overview
    assert "Current budget: 32" in overview
    assert "42/32" not in overview


def test_build_decision_context_includes_memory_and_gates() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="safe_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
        step_index=3,
        tool_exec_count=4,
        step_budget=6,
        last_control_action="continue",
        last_control_reason="Need more evidence",
        phase_memory={"validation": "phase=validation\ntarget=192.168.78.130"},
        gates=[
            HumanGateRecord(
                action="request_human_gate",
                tool_id="metasploit_exploit",
                phase="validation",
                mode="manual_review",
                target="192.168.78.130",
                risk_level="critical",
                reason="confirm before RCE",
                confirmed=False,
                timestamp="2026-06-24T00:00:00Z",
            )
        ],
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=6, remaining_steps=2)

    window = context["working_window"]
    assert window["run"]["step_index"] == 3
    assert window["run"]["tool_exec_count"] == 4
    assert window["run"]["step_budget"] == 6
    assert window["run"]["last_control_action"] == "continue"
    assert window["run"]["last_control_reason"] == "Need more evidence"
    assert window["state"]["phase_memory"]["validation"].startswith("phase=validation")
    assert window["state"]["gates"][0]["tool_id"] == "metasploit_exploit"
    assert window["response_contract"]["budget"]["remaining_steps"] == 2
    assert window["response_contract"]["control_schema"]["phase_change"]["next_phase"] == "string"
    assert context["session_recap"]["session"]["latest_step_index"] == 3


def test_open_mode_context_targets_full_chain_not_validation_stop() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.summary.l3_validation = True
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=8161, state="open", service="http", product="Jetty"),
            ServiceFinding(host="192.168.78.130", port=445, state="open", service="microsoft-ds"),
            ServiceFinding(host="192.168.78.130", port=3389, state="open", service="ms-wbt-server"),
            ServiceFinding(host="192.168.78.130", port=5985, state="open", service="http"),
        ]
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=16, remaining_steps=8)

    window = context["working_window"]
    assert "Open-mode objective" in window["response_contract"]["mode_completion_target"]["target"]
    assert "rce_confirmation" in window["response_contract"]["phase_transition_hint"]
    assert "coverage_gaps" in window["attack_chain"]
    assert any("remote command output" in item and "target-readable proof file" in item for item in window["attack_chain"]["coverage_gaps"])
    assert "channel-confirmation" in window["attack_path_manager"]["channel_confirmation_rule"]
    assert "stopping before gated high-risk actions" not in window["run"]["goal"]


def test_positive_l3_context_exposes_primary_control_path_and_budget_guard(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_check",
            command=("msfconsole", "-x", "check"),
            status="success",
            returncode=0,
            stdout="The target appears to be vulnerable. CVE-2099-0001",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=(
                {
                    "type": "metasploit_check_result",
                    "status": "vulnerable",
                    "service": "tcp:1234",
                    "cve": "CVE-2099-0001",
                    "raw": "The target appears to be vulnerable.",
                },
            ),
            summary="The target appears to be vulnerable.",
        ),
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=32, remaining_steps=5)
    manager = context["working_window"]["attack_path_manager"]
    delta = prompt_delta_from_runtime(context)

    assert manager["primary_control_path"]["active"] is True
    assert manager["primary_control_path"]["primary"]["cve"] == "CVE-2099-0001"
    assert manager["attack_surface_queue"]
    assert delta["attack_surface_queue"]
    assert manager["budget_guard"]["active"] is True
    assert delta["primary_control_path"]["active"] is True
    assert delta["budget_guard"]["active"] is True


def test_primary_control_path_prefers_operator_attack_surface_focus() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.attack_surface_focus = {
        "source": "service_cve_hint",
        "id": "service-cve:192.168.78.130:61616:CVE-2023-46604",
        "target": "192.168.78.130",
        "service": "tcp:61616",
        "title": "Apache ActiveMQ OpenWire CVE-2023-46604 candidate",
        "cve": "CVE-2023-46604",
        "status": "validation_ready",
        "confidence": "high_confidence_fingerprint",
        "evidence": ["ActiveMQ OpenWire transport 5.18.2"],
        "next_goal": "validate_surface",
        "stage": "l3_candidate",
        "evidence_level": "product_version_cve_hint",
    }
    state.observations.append(
        ToolObservation(
            tool_id="curl_http_probe",
            status="success",
            summary="HTTP/1.1 200 OK after authenticated ActiveMQ console request",
            parsed_findings=(
                {
                    "type": "vulnerability_hypothesis",
                    "target": "192.168.78.130",
                    "service": "http:8161",
                    "status": "validation_evidence_seen",
                    "title": "Apache ActiveMQ default admin credentials enabled",
                    "evidence": ["HTTP/1.1 200 OK after authenticated request"],
                },
            ),
        )
    )

    primary = select_primary_control_path(state)

    assert primary["active"] is True
    assert primary["primary"]["service"] == "tcp:61616"
    assert primary["primary"]["cve"] == "CVE-2023-46604"


def test_prompt_delta_slims_primary_path_and_proof_attempt_evidence(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.control_proof_attempts.append(
        ControlProofAttempt(
            id="proof-1",
            target="192.168.78.130",
            service="tcp:1234",
            module="exploit/multi/example",
            status="active",
            command="whoami && " + "A" * 2000,
            required_next_steps=["Inspect listener log " + "B" * 1000],
            evidence=["very long evidence " + "C" * 5000],
        )
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, remaining_steps=4)
    manager = context["working_window"]["attack_path_manager"]
    manager["primary_control_path"] = {
        "active": True,
        "reason": "R" * 2000,
        "primary": {
            "source": "finding",
            "target": "192.168.78.130",
            "service": "tcp:1234",
            "module": "exploit/multi/example",
            "evidence": ["E" * 5000],
        },
        "alternates": [{"evidence": "A" * 1000} for _ in range(10)],
        "linked_attack_paths": [{"id": "p", "next_guidance": ["G" * 1000], "evidence": ["E" * 1000]}],
        "recovery_hint": "H" * 1000,
        "priority_next_tools": ["kali_bash_exec"],
        "control_proof_sequence": ["S" * 1000],
    }

    delta = prompt_delta_from_runtime(context)
    rendered = json.dumps(delta, ensure_ascii=False)

    assert len(json.dumps(delta["primary_control_path"], ensure_ascii=False)) < 2200
    assert len(json.dumps(delta["active_control_proof_attempts"], ensure_ascii=False)) < 1000
    assert "CCCCC" not in rendered
    assert "EEEEE" not in rendered


def test_metasploit_delivery_context_keeps_primary_cve_port_and_module(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = (
        "RHOSTS => 192.168.78.130\n"
        "RPORT => 61616\n"
        "[+] 192.168.78.130:61616 - The target appears to be vulnerable. Apache ActiveMQ 5.18.2\n"
        "[*] 192.168.78.130:61616 - Using URL: http://192.168.78.129:8080/proof\n"
        "[*] 192.168.78.130:61616 - Sent ClassPathXmlApplicationContext configuration file.\n"
        "[*] Exploit completed, but no session was created.\n"
    )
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
            parsed_findings=tuple(
                attach_request_context(
                    findings,
                    tool_id="metasploit_exploit",
                    arguments={
                        "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
                        "target": "192.168.78.130",
                        "rport": 61616,
                    },
                )
            ),
            summary=text,
            request_arguments={
                "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
                "target": "192.168.78.130",
                "rport": 61616,
            },
        ),
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=48, remaining_steps=16)
    primary = context["working_window"]["attack_path_manager"]["primary_control_path"]["primary"]

    assert primary["cve"] == "CVE-2023-46604"
    assert primary["service"] == "tcp:61616"
    assert primary["module"] == "exploit/multi/misc/apache_activemq_rce_cve_2023_46604"
    assert primary["status"] == "delivered"
    assert primary["recommended_next_goal"] == "command_proof_or_target_readable_proof"


def test_rce_confirmation_context_prefers_small_command_proof_first(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=32, remaining_steps=16)
    manager = context["working_window"]["attack_path_manager"]
    sequence = [item.lower() for item in manager["primary_control_path"]["control_proof_sequence"]]
    assert any("remote command output" in item for item in sequence)
    assert any("target-side proof file" in item or "target-readable proof file" in item for item in sequence)
    assert any("oob callback" in item for item in sequence)
    assert "remote command output" in context["working_window"]["control_proof_sequence"][0].lower()
    assert "target-readable proof file" in context["working_window"]["response_contract"]["phase_transition_hint"].lower()


def test_open_mode_context_targets_l5_after_l4_control(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.summary.l4_control = True

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=48, remaining_steps=12)
    target = context["working_window"]["response_contract"]["mode_completion_target"]

    assert target["mode"] == "open_mode"
    assert "Open-mode objective" in target["target"]
    assert target["missing"] == ["impact"]


def test_context_exposes_kali_shell_workspace_for_parallel_proof_roles(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    context = build_decision_context(
        state,
        Scope(("192.168.78.130",)),
        registry,
        kali_shell_state={
            "sessions": {
                "listener": {
                    "alive": True,
                    "cwd": str(tmp_path),
                    "shell": ["/bin/bash", "--noprofile"],
                    "last_command": "python3 -m http.server 8000",
                    "updated_at": "2026-06-28T00:00:00Z",
                }
            },
            "jobs": {
                "listener-job": {
                    "session_id": "listener",
                    "alive": True,
                    "pid": 1234,
                    "cwd": str(tmp_path),
                    "log_path": str(tmp_path / "listener.log"),
                    "log_tail": "GET /proof from 192.168.78.130",
                    "last_command": "python3 -m http.server 8000",
                    "updated_at": "2026-06-28T00:00:00Z",
                },
                "trigger-job": {
                    "session_id": "trigger",
                    "alive": True,
                    "pid": 2345,
                    "cwd": str(tmp_path),
                    "log_path": str(tmp_path / "trigger.log"),
                    "log_tail": "msfconsole exploit triggered",
                    "last_command": "msfconsole -x run",
                    "updated_at": "2026-06-28T00:00:00Z",
                },
            },
            "events": [
                {"kind": "exec", "session_id": "listener", "job_id": "listener-job", "summary": "listener started"},
            ],
        },
        max_steps=32,
        remaining_steps=16,
    )

    workspace = context["working_window"]["kali_shell_workspace"]
    delta = prompt_delta_from_runtime(context)

    assert workspace["kind"] == "kali_shell_workspace_v1"
    assert workspace["alive_job_count"] == 2
    assert workspace["active_roles"]["listener"] == ["listener-job"]
    assert workspace["active_roles"]["trigger"] == ["trigger-job"]
    assert "listener" in workspace["operator_hint"].lower()
    assert delta["kali_shell_workspace"]["alive_job_count"] == 2


def test_l3_attack_surface_queue_exposes_multiple_candidate_paths() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.hypotheses.extend(
        [
            VulnerabilityHypothesis(
                id="H-web",
                target="192.168.78.130",
                service="http",
                title="Web admin surface",
                severity="medium",
                status="validation_evidence_seen",
            ),
            VulnerabilityHypothesis(
                id="H-winrm",
                target="192.168.78.130",
                service="winrm",
                title="WinRM credential path",
                severity="medium",
                status="hypothesis",
            ),
        ]
    )
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=80, state="open", service="http", product="IIS", version="10.0"),
            ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http", product="Jetty", version="9.4"),
            ServiceFinding(host="192.168.78.130", port=5985, state="open", service="http", product="Microsoft HTTPAPI"),
        ]
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=32, remaining_steps=12)
    queue = context["working_window"]["attack_path_manager"]["attack_surface_queue"]
    delta = prompt_delta_from_runtime(context)

    assert len(queue) >= 2
    assert any(item["source"] == "hypothesis" for item in queue)
    assert any(item["source"] == "observed_service" for item in queue)
    assert any(item["service"] == "tcp:80/http" for item in queue)
    assert any(item["service"] == "tcp:8080/http" for item in queue)
    assert any(item["stage"] == "l3_attack_surface" for item in queue)
    assert any(item["stage"] == "l2_candidate" for item in queue)
    assert any(item["next_goal"] in {"l4_control_or_alternate_validation", "validate_surface"} for item in queue)
    assert "command primitive" in context["working_window"]["attack_path_manager"]["operator_control_strategy_rule"]
    assert "service_version" in delta["proof_rules"]["fast_discovery_followup"]
    assert "After L3 focus selection" in delta["proof_rules"]["channel_confirmation"]
    assert delta["attack_surface_queue"]


def test_fast_port_scan_context_requires_service_version_followup() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    observe_tool_output(
        state,
        ToolOutput(
            tool_id="rustscan_fast_ports",
            command=("rustscan", "-a", "192.168.78.130"),
            status="success",
            returncode=0,
            stdout="Open 192.168.78.130:8080\n",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=(
                {
                    "type": "service",
                    "host": "192.168.78.130",
                    "port": 8080,
                    "protocol": "tcp",
                    "service": "unknown",
                    "state": "open",
                    "source": "rustscan",
                },
            ),
            request_arguments={"target": "192.168.78.130"},
        ),
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=32, remaining_steps=24)
    gaps = context["working_window"]["attack_chain"]["coverage_gaps"]
    work_orders = context["working_window"]["attack_chain"]["work_orders"]
    role_workflow = context["working_window"]["attack_chain"]["agent_role_workflow"]
    delta = prompt_delta_from_runtime(context)

    assert any("Fast port discovery" in item and "service_version" in item for item in gaps)
    assert any(item["kind"] == "broad_port_discovery" for item in work_orders)
    assert any(item["role"] == "Evidence Judge" for item in role_workflow)
    assert "nmap service_version" in delta["proof_rules"]["fast_discovery_followup"]


def test_ttp_playbooks_include_operator_reference_command_skeletons() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=32, remaining_steps=24)
    playbooks = json.dumps(context["working_window"]["attack_chain"]["ttp_playbooks"], ensure_ascii=False)

    assert "X-Lab-Input" in playbooks
    assert "LDAPRefServer" in playbooks
    assert "GET /Exploit.class" in playbooks
    assert "/tmp/amq46604_oob.py" in playbooks
    assert "GET /poc.xml" in playbooks
    assert "GET /l4-" in playbooks


def test_prompt_delta_surfaces_focused_log4j_channel_playbook() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.attack_surface_focus = {
        "id": "log4j-focus",
        "target": "192.168.78.130",
        "service": "tcp:8080",
        "title": "Apache Log4j2 JNDI RCE test application",
        "cve": "CVE-2021-44228",
        "status": "validated",
    }
    state.attack_surface_selection_confirmed = True

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=32, remaining_steps=20)
    delta = prompt_delta_from_runtime(context)
    playbook = json.dumps(delta["focused_channel_playbook"], ensure_ascii=False)

    assert "LDAPRefServer" in playbook
    assert "X-Lab-Input" in playbook
    assert "/l4-" in playbook


def test_prompt_delta_surfaces_focused_activemq_oob_playbook() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.attack_surface_focus = {
        "id": "amq-focus",
        "target": "192.168.78.130",
        "service": "tcp:61616",
        "title": "Apache ActiveMQ OpenWire RCE",
        "cve": "CVE-2023-46604",
        "status": "validated",
    }
    state.attack_surface_selection_confirmed = True

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=32, remaining_steps=20)
    delta = prompt_delta_from_runtime(context)
    playbook = json.dumps(delta["focused_channel_playbook"], ensure_ascii=False)

    assert "/tmp/amq46604_oob.py" in playbook
    assert "/l4-" in playbook
    assert "61616,8161" in playbook


def test_fast_targeted_unknown_service_does_not_force_hypothesis_synthesis() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.services.append(ServiceFinding(host="192.168.78.130", port=61616, state="open", service="unknown"))
    state.observations.extend(
        [
            ToolObservation(
                tool_id="rustscan_fast_ports",
                status="success",
                summary="Open 192.168.78.130:61616",
                request_arguments={"target": "192.168.78.130"},
            ),
            ToolObservation(
                tool_id="nmap_service_scan",
                status="success",
                summary="61616/tcp open unknown",
                request_arguments={"target": "192.168.78.130", "ports": [61616]},
            ),
        ]
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=32, remaining_steps=24)
    gaps = context["working_window"]["attack_chain"]["coverage_gaps"]
    work_orders = context["working_window"]["attack_chain"]["work_orders"]

    assert any("service" in item for item in gaps)
    assert not any(item["kind"] == "hypothesis_synthesis" and item["status"] == "pending" for item in work_orders)


def test_has_unresolved_attack_surfaces_requires_l3_attack_surface_when_l4_missing() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-web",
            target="192.168.78.130",
            service="http",
            title="Web admin surface",
            severity="medium",
            status="hypothesis",
        )
    )

    assert has_unresolved_attack_surfaces(state, require_l4=True) is False


def test_phase_aliases_share_validation_memory_and_context() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="vulnerability_validation",
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry)

    assert state.phase == "validation"
    assert context["working_window"]["run"]["phase"] == "validation"
    assert "L3" in context["working_window"]["response_contract"]["phase_transition_hint"]


def test_attack_path_manager_marks_repeated_no_session_and_context_guides_switch() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-validation",
            target="192.168.78.130",
            service="tcp",
            title="Validation evidence exists",
            severity="high",
            status="validation_evidence_seen",
        )
    )
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=8161, state="open", service="http", product="Jetty"),
            ServiceFinding(host="192.168.78.130", port=445, state="open", service="microsoft-ds"),
            ServiceFinding(host="192.168.78.130", port=3389, state="open", service="ms-wbt-server"),
            ServiceFinding(host="192.168.78.130", port=5985, state="open", service="http"),
        ]
    )
    text = "Exploit completed, but no session was created.\n[*] Metasploit local handler/server stopped (tool lifecycle; not target impact evidence by itself)."

    for _ in range(2):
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
                    "rport": "61616",
                    "payload": "cmd/unix/reverse_python",
                },
            ),
        )

    assert state.attack_paths
    assert state.attack_paths[0].status == "exhausted"
    assert "no_session" in state.attack_paths[0].failure_reasons

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=16, remaining_steps=8)
    path_rows = context["working_window"]["attack_path_manager"]["paths"]
    assert path_rows[0]["status"] == "exhausted"
    assert any("switch" in item.lower() for item in path_rows[0]["next_guidance"])

    feedback = tool_output_feedback(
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
        ),
        state.observations[-1],
    )
    assessment = assess_latest_feedback(state, feedback)
    assert assessment.status == "path_exhausted_switch_required"
    assert "remote command" in assessment.reason.lower() or "target-readable proof file" in assessment.reason.lower()

    deferred = should_defer_repeated_path(
        state,
        tool_id="metasploit_exploit",
        arguments={
            "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
            "target": "192.168.78.130",
            "rport": "61616",
            "payload": "cmd/unix/reverse_python",
        },
    )
    assert deferred is not None
    assert deferred["type"] == "attack_path_retry_deferred"
    assert "target_command_proof" in deferred["candidate_next_paths"]
    assert "target_command_proof" in deferred["candidate_next_paths"]
    assert deferred["active_alternative_paths"]
    assert any(item["family"] == "untried_service" for item in deferred["active_alternative_paths"])

    proof_deferred = should_defer_repeated_path(
        state,
        tool_id="metasploit_module_run",
        arguments={
            "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
            "target": "192.168.78.130",
            "rport": "61616",
            "payload": "cmd/windows/generic",
            "extra_options": {"CMD": "cmd /c whoami"},
        },
    )
    assert proof_deferred is None


def test_attack_path_manager_guides_listener_conflict_and_invalid_payload() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-control",
            target="192.168.78.130",
            service="tcp:61616",
            title="Validated exploit surface",
            severity="high",
            status="validation_evidence_seen",
        )
    )

    for tool_id, text in (
        (
            "metasploit_exploit",
            "Exploit failed [bad-config]: Rex::BindFailed The address is already in use or unavailable: (0.0.0.0:8080).",
        ),
        (
            "metasploit_module_run",
            "[-] The value specified for PAYLOAD is not valid.",
        ),
    ):
        observe_tool_output(
            state,
            ToolOutput(
                tool_id=tool_id,
                command=("msfconsole", "-x", "run"),
                status="failed",
                returncode=1,
                stdout=text,
                stderr="",
                started_at="start",
                ended_at="end",
                parsed_findings=tuple(parse_metasploit_exploit(text)),
                summary=text,
                request_arguments={
                    "module": "exploit/multi/misc/example",
                    "target": "192.168.78.130",
                    "rport": "61616",
                    "payload": "invalid/payload",
                },
            ),
        )

    assert state.attack_paths
    record = state.attack_paths[0]
    assert "listener_port_conflict" in record.failure_reasons
    assert "invalid_payload_option" in record.failure_reasons
    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=16, remaining_steps=6)
    path_rows = context["working_window"]["attack_path_manager"]["paths"]
    guidance = " ".join(path_rows[0]["next_guidance"]).lower()
    assert "fresh" in guidance or "stale" in guidance
    assert "compatible payload" in guidance


def test_local_script_error_does_not_exhaust_attack_path_retry_budget() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.attack_paths.append(
        AttackPathRecord(
            id="proof-loop",
            family="proof_loop",
            target="192.168.78.130",
            service="tcp:8080",
            status="active",
            attempts=1,
            no_progress_attempts=1,
            retry_budget=5,
            remaining_retry_budget=4,
            last_updated_step=10,
        )
    )
    text = 'File "/tmp/proof.py", line 3\n    print(f"{x["bad"]}")\n                   ^\nSyntaxError: invalid syntax'
    observe_tool_output(
        state,
        ToolOutput(
            tool_id="python_probe_runner",
            command=("python3", "/tmp/proof.py"),
            status="failed",
            returncode=1,
            stdout="",
            stderr=text,
            started_at="start",
            ended_at="end",
            parsed_findings=(
                {
                    "type": "tool_exec_failure_feedback",
                    "tool_id": "python_probe_runner",
                    "status": "failed",
                    "failure_class": "script_traceback",
                    "stderr_preview": text,
                    "repair_guidance": ["Patch the generated helper artifact instead of changing target paths."],
                },
            ),
            summary=text,
            request_arguments={"script_ref": "proof.py"},
        ),
    )

    record = state.attack_paths[0]
    assert record.status == "active"
    assert record.attempts == 1
    assert record.no_progress_attempts == 1
    assert record.remaining_retry_budget == 4
    assert "script_traceback" in record.failure_reasons
    assert any("Patch the generated helper" in action for action in state.next_actions)


def test_payload_delivery_creates_active_control_proof_attempt_in_context() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    text = """
RHOSTS => 192.168.78.130
RPORT => 61616
PAYLOAD => cmd/windows/powershell_reverse_tcp
[*] 192.168.78.130:61616 - Using URL: http://192.168.78.129:9997/proof
[*] 192.168.78.130:61616 - Sent ClassPathXmlApplicationContext configuration file.
[*] Exploit completed, but no session was created.
"""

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
                "module": "exploit/multi/misc/example",
                "target": "192.168.78.130",
                "rport": "61616",
                "payload": "cmd/windows/powershell_reverse_tcp",
            },
        ),
    )

    assert state.control_proof_attempts
    assert state.control_proof_attempts[0].status == "active"
    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=16, remaining_steps=8)
    attempts = context["working_window"]["attack_path_manager"]["active_control_proof_attempts"]
    assert attempts
    assert "target-readable proof file" in " ".join(attempts[0]["required_next_steps"])


def test_context_tells_model_to_try_bounded_credentials_before_operator_password() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=445, state="open", service="microsoft-ds"),
            ServiceFinding(host="192.168.78.130", port=5985, state="open", service="http"),
            ServiceFinding(host="192.168.78.130", port=3389, state="open", service="ms-wbt-server"),
            ServiceFinding(host="192.168.78.130", port=8161, state="open", service="http"),
        ]
    )

    context = build_decision_context(state, Scope(("192.168.78.130",)), registry, max_steps=24, remaining_steps=12)

    manager = context["working_window"]["attack_path_manager"]
    assert "credential_candidate_query" in manager["credential_rule"]
    assert "operator" in manager["credential_rule"]
    assert set(manager["credential_candidate_status"]["suggested_candidate_queries"]) == {"smb", "winrm", "rdp", "http"}
    tool_ids = {tool["id"] for tool in context["working_window"]["available_tools"]}
    assert "credential_candidate_query" in tool_ids


def test_observer_marks_validation_progress_from_evidence() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="safe_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
    )
    output = ToolOutput(
        tool_id="searchsploit_lookup",
        command=("searchsploit",),
        status="success",
        returncode=0,
        stdout="Apache ActiveMQ 5.18.2 | some reference",
        stderr="",
        started_at="start",
        ended_at="end",
        parsed_findings=(
            {
                "type": "exploitdb_result",
                "title": "Apache ActiveMQ 5.18.2 reference",
                "path": "docs/reference.txt",
            },
        ),
        summary="Apache ActiveMQ 5.18.2 | some reference",
    )

    observation = observe_tool_output(state, output)
    feedback = tool_output_feedback(output, observation)
    compact = summarize_observation(observation)

    assert feedback["tool_id"] == "searchsploit_lookup"
    assert compact["status"] == "success"
    assert state.summary.l2_hypothesis is False
    assert state.summary.l3_validation is False


def test_resource_read_feedback_is_prompt_slimmed() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    resource_text = json.dumps(
        {
            "run_id": "test",
            "context_snapshot": {
                "phase": "rce_confirmation",
                "step_index": 42,
                "llm_turn_count": 21,
                "selected_target": "192.168.78.130",
                "decision_context": {
                    "working_window": {
                        "attack_chain": {
                            "success_levels": {"l3_validation": True, "l4_control": False},
                            "coverage_gaps": ["need hard proof"],
                        },
                        "attack_path_manager": {
                            "paths": [{"id": f"path-{idx}", "status": "active"} for idx in range(50)],
                            "primary_control_path": {"id": "path-1"},
                        },
                    }
                },
                "large_blob": "X" * 200_000,
            },
            "context_budget": {"estimated_tokens": 50000},
        }
    )
    output = ToolOutput(
        tool_id="resource_read",
        command=("tool-runtime", "resource_read", "netsec://current-context"),
        status="success",
        returncode=0,
        stdout=resource_text,
        stderr="",
        started_at="start",
        ended_at="end",
        artifact_paths=("artifacts/runs/test/evidence/resource_read.stdout.json",),
        parsed_findings=(
            {
                "type": "resource_read_result",
                "resource": {
                    "uri": "netsec://current-context",
                    "mimeType": "application/json",
                    "text": resource_text,
                },
            },
        ),
        summary="Read Tool Runtime resource netsec://current-context.",
        request_arguments={"uri": "netsec://current-context", "reason": "inspect state"},
    )

    observation = observe_tool_output(state, output)
    feedback = tool_output_feedback(output, observation)
    encoded = json.dumps(feedback, ensure_ascii=False)

    assert len(encoded) < 8_000
    assert "X" * 1000 not in encoded
    assert "parsed_findings" not in feedback
    assert feedback["observation_packet"]["key_facts"][0]["type"] == "resource_read_result"
    assert feedback["raw_artifacts"] == ["artifacts/runs/test/evidence/resource_read.stdout.json"]
    assert state.observations[0].parsed_findings[0]["text_chars"] > 200_000


def test_resource_read_feedback_exposes_nested_slice_content() -> None:
    finding = {
        "type": "resource_read_result",
        "resource": {
            "uri": "artifacts/runs/demo/evidence/http.stdout.json",
            "mimeType": "application/json",
            "text": json.dumps(
                {
                    "status": "ok",
                    "mode": "grep",
                    "artifact_hash": "sha256:abc123",
                    "returned_line_start": 4,
                    "returned_line_end": 5,
                    "truncated": False,
                    "text": "HTTP/1.1 200 OK\nServer: nginx",
                },
                ensure_ascii=False,
            ),
        },
    }

    compact = compact_finding_for_prompt(finding)

    assert compact["status"] == "ok"
    assert compact["mode"] == "grep"
    assert compact["artifact_hash"] == "sha256:abc123"
    assert compact["returned_line_start"] == 4
    assert "HTTP/1.1 200 OK" in compact["content_excerpt"]
    assert "Server: nginx" in compact["text_preview"]
    assert "\"status\": \"ok\"" not in compact["content_excerpt"]


def test_httpx_missing_requested_url_adds_observation_packet_fallback() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="web_enumeration",
    )
    output = ToolOutput(
        tool_id="httpx_probe",
        command=("httpx",),
        status="success",
        returncode=0,
        stdout='{"url":"http://192.168.78.130/","status-code":200}\n',
        stderr="",
        started_at="start",
        ended_at="end",
        parsed_findings=(
            {
                "type": "httpx_probe",
                "url": "http://192.168.78.130/",
                "matched_at": "http://192.168.78.130/",
                "status_code": 200,
            },
        ),
        summary="httpx completed",
        request_arguments={"urls_or_hosts": ["http://192.168.78.130/", "http://192.168.78.130:8080/"]},
    )

    observation = observe_tool_output(state, output)
    packet = observation.observation_packet

    assert packet["coverage_gaps"]
    gap = packet["coverage_gaps"][0]
    assert gap["type"] == "requested_http_probe_missing"
    assert gap["port"] == 8080
    assert packet["next_exact_tool_calls"][0]["tool_id"] == "curl_http_probe"
    assert packet["next_exact_tool_calls"][0]["arguments"]["url"] == "http://192.168.78.130:8080/"


def test_tool_result_envelope_creates_stable_target_bound_raw_observation(tmp_path: Path) -> None:
    artifact = tmp_path / "nmap.stdout.txt"
    artifact.write_text("443/tcp open https nginx", encoding="utf-8")
    output = ToolOutput(
        tool_id="nmap_service_scan",
        command=("nmap", "-sV", "192.0.2.10"),
        status="success",
        returncode=0,
        stdout="443/tcp open https nginx",
        stderr="",
        started_at="2026-07-28T01:00:00+00:00",
        ended_at="2026-07-28T01:00:01+00:00",
        artifact_paths=(str(artifact),),
        parsed_findings=({"type": "service", "host": "192.0.2.10", "port": 443, "service": "https"},),
        summary="Observed HTTPS on the approved host.",
        request_arguments={"asset_id": "asset-host-1", "target": "192.0.2.10", "ports": "443"},
    )
    observation = ToolObservation(
        tool_id=output.tool_id,
        status=output.status,
        artifact_paths=[str(artifact)],
        request_arguments=dict(output.request_arguments),
    )

    first = build_tool_result_envelope(output, observation, run_id="host-run-1")
    second = build_tool_result_envelope(output, observation, run_id="host-run-1")

    assert len(first.evidence_refs) == 1
    ref = first.evidence_refs[0]
    assert ref.evidence_id == second.evidence_refs[0].evidence_id
    assert ref.evidence_id.startswith("ev_tool_")
    assert ref.stage is EvidenceStage.HOST_PENTEST
    assert ref.evidence_type is EvidenceType.RAW_OUTPUT
    assert ref.target_binding.asset_id == "asset-host-1"
    assert ref.target_binding.ip == "192.0.2.10"
    assert ref.target_binding.run_id == "host-run-1"
    assert ref.artifact_uri == str(artifact)
    assert ref.artifact_hash and ref.artifact_hash.startswith("sha256:")


def test_tool_result_envelope_does_not_turn_run_identity_or_knowledge_into_observation(tmp_path: Path) -> None:
    artifact = tmp_path / "result.json"
    artifact.write_text('{"ok":true}', encoding="utf-8")
    observation = ToolObservation(tool_id="tool_search", status="success", artifact_paths=[str(artifact)])
    run_only = ToolOutput(
        tool_id="tool_search",
        command=("tool-runtime", "tool_search"),
        status="success",
        returncode=0,
        stdout="{}",
        stderr="",
        started_at="2026-07-28T01:00:00+00:00",
        ended_at="2026-07-28T01:00:01+00:00",
        artifact_paths=(str(artifact),),
        summary="Listed tools.",
    )
    knowledge = ToolOutput(
        **{
            **run_only.__dict__,
            "tool_id": "knowledge_search",
            "request_arguments": {"target": "example.test", "query": "nginx"},
        }
    )

    assert not build_tool_result_envelope(run_only, observation, run_id="host-run-1").evidence_refs
    assert not build_tool_result_envelope(knowledge, observation, run_id="host-run-1").evidence_refs


def test_tool_result_envelope_preserves_parser_declared_evidence(tmp_path: Path) -> None:
    artifact = tmp_path / "validated.txt"
    artifact.write_text("target response matched", encoding="utf-8")
    declared = EvidenceReference(
        evidence_id="ev-parser-declared-1",
        stage=EvidenceStage.HOST_PENTEST,
        target_binding=TargetBinding(asset_id="asset-host-1", ip="192.0.2.10", run_id="host-run-1"),
        artifact_uri=str(artifact),
        evidence_type=EvidenceType.RAW_OUTPUT,
    )
    output = ToolOutput(
        tool_id="nuclei_safe_templates",
        command=("nuclei", "-u", "https://192.0.2.10"),
        status="success",
        returncode=0,
        stdout="target response matched",
        stderr="",
        started_at="2026-07-28T01:00:00+00:00",
        ended_at="2026-07-28T01:00:01+00:00",
        artifact_paths=(str(artifact),),
        parsed_findings=(
            {
                "type": "validated_finding",
                "host": "192.0.2.10",
                "evidence_refs": [declared.model_dump(mode="json")],
            },
        ),
        summary="Safe validation completed.",
        request_arguments={"asset_id": "asset-host-1", "target": "192.0.2.10"},
    )
    observation = ToolObservation(
        tool_id=output.tool_id,
        status=output.status,
        artifact_paths=[str(artifact)],
        request_arguments=dict(output.request_arguments),
    )

    envelope = build_tool_result_envelope(output, observation, run_id="host-run-1")

    assert "ev-parser-declared-1" in {ref.evidence_id for ref in envelope.evidence_refs}
    assert any(ref.evidence_id.startswith("ev_tool_") for ref in envelope.evidence_refs)


def test_tool_result_envelope_is_model_facing_and_marks_refreshable_scan_superseded() -> None:
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="safe_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="web_enumeration",
    )
    first = observe_tool_output(
        state,
        ToolOutput(
            tool_id="httpx_probe",
            command=("httpx", "-u", "http://192.168.78.130/"),
            status="success",
            returncode=0,
            stdout='{"url":"http://192.168.78.130/","status-code":200}\n',
            stderr="",
            started_at="2026-07-23T01:00:00+00:00",
            ended_at="2026-07-23T01:00:01+00:00",
            parsed_findings=(
                {
                    "type": "httpx_probe",
                    "url": "http://192.168.78.130/",
                    "host": "192.168.78.130",
                    "status_code": 200,
                },
            ),
            summary="first scan",
            request_arguments={"urls_or_hosts": ["http://192.168.78.130/"]},
        ),
    )

    second = observe_tool_output(
        state,
        ToolOutput(
            tool_id="httpx_probe",
            command=("httpx", "-u", "http://192.168.78.130/"),
            status="success",
            returncode=0,
            stdout='{"url":"http://192.168.78.130/","status-code":302}\n',
            stderr="",
            started_at="2026-07-23T01:10:00+00:00",
            ended_at="2026-07-23T01:10:01+00:00",
            parsed_findings=(
                {
                    "type": "httpx_probe",
                    "url": "http://192.168.78.130/",
                    "host": "192.168.78.130",
                    "status_code": 302,
                },
            ),
            summary="second scan",
            request_arguments={"urls_or_hosts": ["http://192.168.78.130/"]},
        ),
    )

    assert first.tool_result_envelope["freshness"] == "superseded"
    assert first.tool_result_envelope["superseded_by"] == second.tool_result_envelope["envelope_id"]
    assert second.tool_result_envelope["freshness"] == "fresh"
    feedback = tool_output_feedback(
        ToolOutput(
            tool_id="httpx_probe",
            command=("httpx",),
            status="success",
            returncode=0,
            stdout="{}",
            stderr="",
            started_at="start",
            ended_at="end",
            summary="second scan",
        ),
        second,
    )
    assert feedback["tool_result_envelope"]["tool_family"] == "web_surface_probe"
    assert feedback["tool_result_envelope"]["context_policy"]["raw_body_in_prompt"] is False


def test_salient_observation_selection_prefers_phase_relevant_entries() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    state = RunState(
        run_id="test",
        intent=RunIntent(mode="safe_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.observations.extend(
        [
            observe_tool_output(
                state,
                ToolOutput(
                    tool_id="whatweb_fingerprint",
                    command=("whatweb",),
                    status="success",
                    returncode=0,
                    stdout="Microsoft-IIS/10.0",
                    stderr="",
                    started_at="start",
                    ended_at="end",
                    parsed_findings=(),
                    summary="Microsoft-IIS/10.0",
                ),
            ),
            observe_tool_output(
                state,
                ToolOutput(
                    tool_id="searchsploit_lookup",
                    command=("searchsploit",),
                    status="success",
                    returncode=0,
                    stdout="Apache ActiveMQ 5.18.2 | reference",
                    stderr="",
                    started_at="start",
                    ended_at="end",
                    parsed_findings=(
                        {"type": "exploitdb_result", "title": "Apache ActiveMQ 5.18.2", "path": "ref.txt"},
                    ),
                    summary="Apache ActiveMQ 5.18.2 | reference",
                ),
            ),
        ]
    )

    salient = select_salient_observations(state, registry, "validation", max_items=1)

    assert salient[0].tool_id == "searchsploit_lookup"
