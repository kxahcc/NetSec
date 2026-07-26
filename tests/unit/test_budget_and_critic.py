from agent.core.budget import estimate_token_count, fit_context_to_budget
from agent.core.critic import assess_latest_feedback, parse_control_json
from agent.core.run_state import RunIntent, RunState, ServiceFinding, ToolObservation, VulnerabilityHypothesis


def test_context_budget_trims_large_low_value_fields() -> None:
    context = {
        "kind": "three_layer_runtime_context_v1",
        "stable_prefix": {"instructions": ["stable"]},
        "session_recap": {"headline": "recap", "known_state": {}},
        "working_window": {
            "recent_observations": [
                {
                    "summary": "A" * 8000,
                    "parsed_findings": [{"i": i} for i in range(30)],
                }
            ],
            "recent_failures": [],
            "available_tools": [
                {"id": f"tool_{i}", "notes": "B" * 500, "retry_strategies": ["a", "b", "c", "d"]}
                for i in range(20)
            ],
            "state": {"candidates": [], "services": [], "hypotheses": []},
        },
    }

    fitted, report = fit_context_to_budget(context, token_budget=900)

    assert report.estimated_tokens_after < report.estimated_tokens_before
    assert estimate_token_count(fitted) <= report.estimated_tokens_after + 200
    assert fitted["context_budget"]["strategy"] == "three_layer_five_pass_runtime_compaction"
    assert len(fitted["working_window"]["recent_observations"][0]["summary"]) < 1000
    assert len(fitted["working_window"]["available_tools"]) <= 12
    assert len(report.compression_layers) == 5
    assert report.compression_layers[0].layer == "stable_prefix_guard"
    assert report.compression_layers[1].layer == "session_recap_guard"
    assert report.compression_layers[2].layer == "tool_result_distillation"
    assert report.compression_layers[3].layer == "salience_window_compaction"
    assert report.compression_layers[-1].layer == "emergency_tail_trim"


def test_context_budget_hard_caps_after_report_metadata_is_added() -> None:
    context = {
        "kind": "three_layer_runtime_context_v1",
        "stable_prefix": {
            "instructions": ["stable"],
            "available_tools": [
                {"id": f"tool_{index}", "notes": "B" * 500, "retry_strategies": ["a", "b", "c", "d"]}
                for index in range(20)
            ],
        },
        "session_recap": {
            "headline": "recap",
            "known_state": {},
            "recent_signal": {
                "observations": [{"summary": "C" * 4000, "parsed_findings": [{"i": i} for i in range(30)]}],
                "failures": [],
                "notes": ["n" * 1000] * 10,
            },
        },
        "working_window": {
            "recent_observations": [
                {
                    "summary": "A" * 8000,
                    "parsed_findings": [{"i": i} for i in range(30)],
                    "artifact_paths": [str(i) for i in range(10)],
                }
            ],
            "recent_failures": [],
            "available_tools": [
                {"id": f"tool_{index}", "notes": "B" * 500, "retry_strategies": ["a", "b", "c", "d"]}
                for index in range(20)
            ],
            "available_unregistered_tools": [{"command": f"cmd_{index}", "notes": "D" * 500} for index in range(20)],
            "state": {"candidates": [], "services": [], "hypotheses": []},
        },
    }

    fitted, report = fit_context_to_budget(context, token_budget=900)

    assert estimate_token_count(fitted) <= 900
    assert report.estimated_tokens_after <= 900
    assert "hard_budget_cap" in report.trims_applied


def test_critic_assessment_recommends_phase_change_after_discovery() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130"),
        phase="port_discovery",
    )
    state.summary.l1_discovery = True

    assessment = assess_latest_feedback(state, {"status": "success", "failure_category": None})

    assert assessment.status == "phase_ready"
    assert assessment.suggested_action == "phase_change"
    assert assessment.suggested_next_phase == "service_enumeration"


def test_critic_recommends_hypothesis_phase_after_versioned_service_evidence() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130"),
        phase="service_enumeration",
        selected_target="192.168.78.130",
    )
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=61616,
            state="open",
            service="apachemq",
            product="ActiveMQ OpenWire transport",
            version="5.18.2",
        )
    )
    state.observations.append(
        ToolObservation(
            tool_id="nmap_scan",
            status="success",
            summary="full tcp service discovery completed",
            request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
        )
    )

    assessment = assess_latest_feedback(state, {"status": "success", "failure_category": None})

    assert assessment.status == "phase_ready"
    assert assessment.suggested_action == "phase_change"
    assert assessment.suggested_next_phase == "vulnerability_hypothesis"


def test_critic_recommends_impact_phase_after_full_lab_l4_control() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        phase="rce_confirmation",
        selected_target="192.168.78.130",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.summary.l4_control = True
    state.summary.l5_impact = False

    assessment = assess_latest_feedback(state, {"status": "success", "failure_category": None})

    assert assessment.status == "impact_path_required"
    assert assessment.suggested_action == "phase_change"
    assert assessment.suggested_next_phase == "impact_validation"
    assert "before/after target state" in assessment.reason


def test_critic_does_not_interrupt_rce_proof_work_with_stale_credential_gap() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        phase="rce_confirmation",
        selected_target="192.168.78.130",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.services.append(ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http", product="JBoss"))
    state.attack_surface_focus = {"service": "tcp:8080", "cve": "CVE-2021-44228"}
    state.attack_surface_selection_confirmed = True
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=5985, state="open", service="http"),
            ServiceFinding(host="192.168.78.130", port=3389, state="open", service="ms-wbt-server"),
        ]
    )
    state.last_control_action = "continue"
    state.last_control_reason = "RCE proof still needs auth-free command evidence; credentials might be another path later."

    assessment = assess_latest_feedback(state, {"status": "success", "failure_category": None})

    assert assessment.status == "primary_control_path_required"
    assert assessment.status != "credential_candidates_required_before_operator_input"


def test_critic_requires_attack_surface_selection_before_l4_control() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        phase="validation",
        selected_target="192.168.78.130",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.services.append(ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http", product="JBoss"))
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="log4shell",
            target="192.168.78.130",
            service="tcp:8080",
            title="Apache Log4j2 JNDI RCE",
            cve="CVE-2021-44228",
            status="validated",
            evidence=["Log4j/JNDI header sink validated"],
        )
    )
    state.observations.extend(
        [
            ToolObservation(
                tool_id="nmap_scan",
                status="success",
                summary="full tcp service discovery",
                request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
            ),
            ToolObservation(
                tool_id="curl_http_probe",
                status="success",
                summary="HTTP/1.1 200 OK\nServer: JBoss\n\nlog4shell lab ok",
                request_arguments={"url": "http://192.168.78.130:8080/"},
                parsed_findings=[
                    {
                        "type": "http_response",
                        "host": "192.168.78.130",
                        "port": 8080,
                        "headers": {"server": "JBoss"},
                        "body_preview": "log4shell lab ok",
                    }
                ],
            ),
        ]
    )

    assessment = assess_latest_feedback(state, {"status": "success", "failure_category": None})

    assert assessment.status == "attack_surface_selection_required"
    assert assessment.suggested_action == "phase_change"
    assert assessment.suggested_next_phase == "validation"


def test_critic_requires_operator_direction_after_command_primitive() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        phase="rce_confirmation",
        selected_target="192.168.78.130",
        attack_surface_focus={"service": "tcp:8080", "cve": "CVE-2021-44228"},
        attack_surface_selection_confirmed=True,
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.summary.command_primitive = True

    assessment = assess_latest_feedback(state, {"status": "success", "failure_category": None})

    assert assessment.status == "post_primitive_operator_direction_required"
    assert assessment.suggested_next_phase == "rce_confirmation"


def test_critic_proof_loop_stage_accumulates_and_does_not_regress() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        phase="rce_confirmation",
        selected_target="192.168.78.130",
        attack_surface_focus={"service": "tcp:8080", "cve": "CVE-2021-44228"},
        attack_surface_selection_confirmed=True,
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.observations.extend(
        [
            ToolObservation(
                tool_id="kali_bash_status",
                status="success",
                summary="HTTP class server saw GET /Exploit.class",
                parsed_findings=[
                    {
                        "type": "proof_loop_observation",
                        "status": "blocked",
                        "stage_flags": {"payload_fetch_seen": True},
                        "failure_reasons": ["payload_fetch_without_command_callback"],
                        "required_next_steps": ["replace class static initializer with a command/OOB callback payload"],
                    }
                ],
            ),
            ToolObservation(
                tool_id="python_probe_runner",
                status="success",
                summary="Listener ready and trigger sent, but no incoming connections",
                parsed_findings=[
                    {
                        "type": "proof_loop_observation",
                        "status": "blocked",
                        "stage_flags": {"listener_ready": True, "trigger_sent": True},
                        "failure_reasons": ["no_payload_fetch_or_callback"],
                        "required_next_steps": ["inspect listener and retry the selected sink"],
                    }
                ],
            ),
        ]
    )

    assessment = assess_latest_feedback(state, {"status": "success", "failure_category": None})

    assert assessment.status == "proof_loop_stage_followup_required"
    assert "status=payload_fetch_seen" in assessment.reason
    assert "payload_fetch_without_command_callback" in assessment.reason
    assert "command/OOB callback payload" in assessment.reason


def test_critic_prefers_credential_command_proof_over_stale_proof_loop() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        phase="rce_confirmation",
        selected_target="192.168.78.130",
        attack_surface_focus={"service": "winrm", "title": "Windows remote management access"},
        attack_surface_selection_confirmed=True,
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.services.append(ServiceFinding(host="192.168.78.130", port=5985, state="open", service="http"))
    state.observations.extend(
        [
            ToolObservation(
                tool_id="credential_candidate_query",
                status="success",
                summary="Credential candidates for winrm",
                parsed_findings=[
                    {
                        "type": "credential_candidate_result",
                        "service": "winrm",
                        "candidate_count": 2,
                        "credential_ids": ["windows_administrator_admin", "windows_admin_admin"],
                        "candidates": [
                            {"credential_id": "windows_administrator_admin", "service": "winrm"},
                            {"credential_id": "windows_admin_admin", "service": "winrm"},
                        ],
                    }
                ],
            ),
            ToolObservation(
                tool_id="python_probe_runner",
                status="success",
                summary="Generic proof loop still blocked",
                parsed_findings=[
                    {
                        "type": "proof_loop_observation",
                        "status": "blocked",
                        "failure_reasons": ["help"],
                        "required_next_steps": ["continue generic proof loop"],
                    }
                ],
            ),
            ToolObservation(
                tool_id="netexec_protocol_enum",
                status="success",
                summary="WINRM 192.168.78.130 5985 WIN-TARGET-01 Windows Server 2022 Build 20348",
                parsed_findings=[
                    {
                        "type": "windows_enum",
                        "source": "netexec",
                        "protocol": "WINRM",
                        "host": "192.168.78.130",
                        "port": 5985,
                        "hostname": "WIN-TARGET-01",
                        "message": "Windows Server 2022 Build 20348",
                        "raw": "WINRM 192.168.78.130 5985 WIN-TARGET-01 Windows Server 2022 Build 20348",
                    }
                ],
            ),
        ]
    )

    assessment = assess_latest_feedback(state, {"status": "success", "failure_category": None})

    assert assessment.status == "credential_command_proof_required"
    assert "netexec_protocol_enum" in assessment.reason
    assert "windows_administrator_admin" in assessment.reason
    assert "whoami" in assessment.reason
    assert "generic proof-loop blocker" in assessment.reason


def test_critic_requests_bounded_credentials_only_for_terminal_operator_credential_ask() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        phase="rce_confirmation",
        selected_target="192.168.78.130",
    )
    state.services.append(ServiceFinding(host="192.168.78.130", port=5985, state="open", service="http"))
    state.last_control_action = "request_human_gate"
    state.last_control_reason = "Need valid credentials from the operator before continuing WinRM."

    assessment = assess_latest_feedback(state, {"status": "success", "failure_category": None})

    assert assessment.status == "credential_candidates_required_before_operator_input"


def test_critic_control_parser_accepts_only_contract_actions() -> None:
    assert parse_control_json({"content": '{"action":"continue","reason":"ok"}'}) == {
        "action": "continue",
        "reason": "ok",
    }
    assert parse_control_json({"content": 'Sure, here is the result:\n{"action":"continue","reason":"ok again"}\nDone.'}) == {
        "action": "continue",
        "reason": "ok again",
    }
    assert parse_control_json({"content": '```json\n{"action":"continue","reason":"fenced"}\n```'}) == {
        "action": "continue",
        "reason": "fenced",
    }
    evidence_only = parse_control_json(
        {
            "content": '{"evidence_judgements":[{"level":"l4_control","status":"achieved","evidence":["session"]}]}'
        }
    )
    assert evidence_only is not None
    assert evidence_only["action"] == "continue"
    assert evidence_only["evidence_judgements"][0]["level"] == "l4_control"
    assert parse_control_json({"content": '{"action":"run_shell","reason":"bad"}'}) is None
    assert parse_control_json({"content": "not json"}) is None


def test_critic_requests_model_evidence_judgement_for_possible_session_evidence() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        phase="rce_confirmation",
        selected_target="192.168.78.130",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    feedback = {
        "tool_id": "custom_probe_runner",
        "status": "success",
        "summary": "Type: meterpreter windows; Info: Administrator @ WIN-TARGET-01; Tunnel: 192.168.78.129:4444 -> 192.168.78.130:51018",
    }

    assessment = assess_latest_feedback(state, feedback)

    assert assessment.status == "model_evidence_judgement_required"
    assert assessment.suggested_action == "phase_change"
    assert assessment.suggested_next_phase == "rce_confirmation"
    assert "evidence_judgements" in assessment.reason


def test_critic_requires_post_primitive_direction_even_if_l5_already_marked() -> None:
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        phase="rce_confirmation",
        selected_target="192.168.78.130",
        attack_surface_focus={"service": "tcp:8080", "cve": "CVE-2021-44228"},
        attack_surface_selection_confirmed=True,
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.summary.command_primitive = True
    state.summary.l5_impact = True

    assessment = assess_latest_feedback(state, {"status": "success", "failure_category": None})

    assert assessment.status == "post_primitive_operator_direction_required"
