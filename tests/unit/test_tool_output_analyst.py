from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from agent.core.attack_paths import attack_surface_queue
from agent.core.models import ToolOutput
from agent.core.orchestrator import _mandatory_work_order_feedback
from agent.core.observer import observe_tool_output
from agent.core.run_state import RunIntent, RunState, ServiceFinding, ToolObservation, VulnerabilityHypothesis
from agent.core.tool_output_analyst import ToolOutputAnalyst
from agent.core.work_orders import pending_discovery_work_orders


@dataclass
class _FakeLLMResult:
    raw: dict[str, Any]
    message: dict[str, Any]
    tool_calls: tuple[dict[str, Any], ...] = ()
    usage: dict[str, int] | None = None


class _AnalystProvider:
    def __init__(self, content: str) -> None:
        self.content = content
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> _FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "temperature": temperature, "tool_choice": tool_choice})
        return _FakeLLMResult(
            raw={"usage": {"prompt_tokens": 100, "completion_tokens": 50}},
            message={"role": "assistant", "content": self.content},
            usage={"prompt_tokens": 100, "completion_tokens": 50},
        )


def test_tool_output_analyst_converts_log4shell_scanner_positive_to_validation_result() -> None:
    stdout = """
[+] 192.168.78.130:8080 - Log4Shell found via / (header: User-Agent)
[+] 192.168.78.130:8080 - Log4Shell found via / (header: X-Api-Version)
"""
    provider = _AnalystProvider(
        """
{
  "findings": [
    {
      "type": "validation_result",
      "status": "validated_positive",
      "target": "192.168.78.130",
      "service": "tcp:8080",
      "port": 8080,
      "cve": "CVE-2021-44228",
      "title": "Apache Log4j Log4Shell JNDI RCE",
      "summary": "Metasploit scanner reported Log4Shell found via logged headers.",
      "evidence": [
        "Log4Shell found via / (header: User-Agent)",
        "Log4Shell found via / (header: X-Api-Version)"
      ],
      "input_sinks": [
        {"location": "header", "name": "User-Agent"},
        {"location": "header", "name": "X-Api-Version"}
      ],
      "recommended_next_goal": "Start LDAP/HTTP proof loop and trigger the confirmed header sink.",
      "confidence": "high"
    }
  ]
}
"""
    )
    analyst = ToolOutputAnalyst(provider, enabled=True)
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    output = ToolOutput(
        tool_id="metasploit_module_run",
        command=("msfconsole",),
        status="success",
        returncode=0,
        stdout=stdout,
        stderr="",
        started_at="start",
        ended_at="end",
        parsed_findings=({"type": "metasploit_check_result", "status": "unknown", "raw": stdout},),
        request_arguments={
            "module": "auxiliary/scanner/http/log4shell_scanner",
            "target": "192.168.78.130",
            "rport": 8080,
        },
    )

    analysis = analyst.analyze(state, output)

    assert provider.calls
    assert analysis.findings
    finding = analysis.findings[0]
    assert finding["type"] == "validation_result"
    assert finding["source"] == "llm_tool_output_analyst"
    assert finding["cve"] == "CVE-2021-44228"
    assert finding["service"] == "tcp:8080"
    assert finding["input_sinks"][0]["name"] == "User-Agent"


def test_tool_output_analyst_drops_session_action_cve_attribution_without_cve_evidence() -> None:
    provider = _AnalystProvider(
        """
{
  "findings": [
    {
      "type": "metasploit_session",
      "status": "active_session",
      "summary": "Meterpreter session 1 on 192.168.78.130 as win-target-01\\\\administrator",
      "evidence": ["whoami returned win-target-01\\\\administrator"]
    },
    {
      "type": "validation_result",
      "status": "confirmed",
      "target": "192.168.78.130",
      "service": "tcp:61616",
      "port": 61616,
      "cve": "CVE-2023-46604",
      "summary": "Incorrectly inferred ActiveMQ from generic session output.",
      "evidence": ["hostname returned WIN-TARGET-01"]
    }
  ]
}
"""
    )
    analyst = ToolOutputAnalyst(provider, enabled=True)
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    output = ToolOutput(
        tool_id="metasploit_session_action",
        command=("msfconsole",),
        status="success",
        returncode=0,
        stdout="[*] Running 'whoami' on meterpreter session 1 (192.168.78.130)\nwin-target-01\\administrator",
        stderr="",
        started_at="start",
        ended_at="end",
        parsed_findings=(),
        request_arguments={"session_id": "1", "action": "command", "command": "whoami"},
    )

    analysis = analyst.analyze(state, output)

    assert len(analysis.findings) == 1
    assert analysis.findings[0]["type"] == "metasploit_session"
    assert analysis.findings[0]["status"] == "active_session"


def test_tool_output_analyst_analyzes_metasploit_workspace_state_for_session_context() -> None:
    provider = _AnalystProvider(
        """
{
  "findings": [
    {
      "type": "llm_tool_output_analysis",
      "status": "evidence_seen",
      "summary": "Workspace state shows one active session and no jobs.",
      "evidence": ["sessions=1", "jobs=0"],
      "recommended_next_goal": "Inspect the active session before broadening the proof chain.",
      "confidence": "high"
    }
  ]
}
"""
    )
    analyst = ToolOutputAnalyst(provider, enabled=True)
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="impact_validation",
    )
    output = ToolOutput(
        tool_id="metasploit_workspace_state",
        command=("msfconsole", "-x", "workspace -v"),
        status="success",
        returncode=0,
        stdout='{"type":"metasploit_workspace_state","workspace":"netsec-agent","counts":{"hosts":1,"services":2,"vulns":0,"sessions":1,"jobs":0},"sessions":{"1":{"type":"meterpreter"}},"jobs":{}}',
        stderr="",
        started_at="start",
        ended_at="end",
        parsed_findings=(
            {
                "type": "metasploit_workspace_state",
                "workspace": "netsec-agent",
                "counts": {"hosts": 1, "services": 2, "vulns": 0, "sessions": 1, "jobs": 0},
                "sessions": {"1": {"type": "meterpreter"}},
                "jobs": {},
                "raw": "workspace state",
            },
        ),
        request_arguments={"workspace": "netsec-agent"},
    )

    analysis = analyst.analyze(state, output)

    assert provider.calls
    assert analysis.findings
    assert analysis.findings[0]["type"] == "llm_tool_output_analysis"
    assert analysis.findings[0]["source"] == "llm_tool_output_analyst"


def test_observer_uses_llm_analysis_validation_result_as_l3_attack_surface() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    finding = {
        "type": "validation_result",
        "source": "llm_tool_output_analyst",
        "tool_id": "metasploit_module_run",
        "status": "validated_positive",
        "target": "192.168.78.130",
        "host": "192.168.78.130",
        "service": "tcp:8080",
        "port": 8080,
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j Log4Shell JNDI RCE",
        "summary": "Log4Shell found via logged headers.",
        "evidence": ["Log4Shell found via / (header: User-Agent)"],
        "input_sinks": [{"location": "header", "name": "User-Agent"}],
    }

    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_module_run",
            command=("msfconsole",),
            status="success",
            returncode=0,
            stdout="[+] Log4Shell found via / (header: User-Agent)",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=(finding,),
            summary="LLM tool-output analysis: validation_result / validated_positive / CVE-2021-44228 / tcp:8080",
        ),
    )

    assert state.summary.l3_validation is True
    assert any(item.cve == "CVE-2021-44228" and item.service == "tcp:8080" for item in state.hypotheses)
    queue = attack_surface_queue(state, max_items=8)
    assert any(row["cve"] == "CVE-2021-44228" and row["service"] == "tcp:8080" for row in queue)


def test_tool_output_analyst_can_emit_log4shell_l2_hypothesis_from_http_probe() -> None:
    provider = _AnalystProvider(
        """
{
  "findings": [
    {
      "type": "vulnerability_hypothesis",
      "status": "hypothesis",
      "target": "192.168.78.130",
      "service": "tcp:8080",
      "port": 8080,
      "cve": "CVE-2021-44228",
      "title": "Possible Log4Shell exposure on logged Java HTTP service",
      "rationale": "The HTTP body identifies the endpoint as a log4shell lab.",
      "evidence": ["log4shell lab ok"],
      "recommended_next_goal": "Run a Log4Shell/JNDI validation scanner or canary against logged inputs.",
      "confidence": "high"
    }
  ]
}
"""
    )
    analyst = ToolOutputAnalyst(provider, enabled=True)
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    output = ToolOutput(
        tool_id="curl_http_probe",
        command=("curl", "-i", "http://192.168.78.130:8080/"),
        status="success",
        returncode=0,
        stdout="HTTP/1.1 200 OK\nContent-type: text/plain\n\nlog4shell lab ok\npath=/\n",
        stderr="",
        started_at="start",
        ended_at="end",
        parsed_findings=({"type": "http_response", "status": "HTTP/1.1 200 OK"},),
        request_arguments={"url": "http://192.168.78.130:8080/"},
    )

    analysis = analyst.analyze(state, output)

    assert analysis.findings
    assert analysis.findings[0]["type"] == "vulnerability_hypothesis"
    assert analysis.findings[0]["cve"] == "CVE-2021-44228"


def test_tool_output_analyst_downgrades_passive_fingerprint_false_l3() -> None:
    provider = _AnalystProvider(
        """
{
  "findings": [
    {
      "type": "validation_result",
      "status": "validated_positive",
      "target": "192.168.78.130",
      "service": "tcp:8080",
      "port": 8080,
      "title": "Plain Java service fingerprint",
      "summary": "Nmap saw JBoss Enterprise Application Platform.",
      "evidence": ["8080/tcp open http JBoss Enterprise Application Platform"]
    }
  ]
}
"""
    )
    analyst = ToolOutputAnalyst(provider, enabled=True, mode="always")
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    output = ToolOutput(
        tool_id="nmap_service_scan",
        command=("nmap", "-sV"),
        status="success",
        returncode=0,
        stdout="Nmap scan report for 192.168.78.130\n8080/tcp open http JBoss Enterprise Application Platform\nService detection performed.\n",
        stderr="",
        started_at="start",
        ended_at="end",
        parsed_findings=({"type": "service", "port": 8080, "service": "http", "product": "JBoss Enterprise Application Platform"},),
        request_arguments={"target": "192.168.78.130", "ports": "8080"},
    )

    analysis = analyst.analyze(state, output)

    assert analysis.findings
    assert analysis.findings[0]["type"] == "llm_tool_output_analysis"
    assert analysis.findings[0]["status"] == "evidence_seen"
    assert analysis.findings[0]["validation_downgraded"] is True


def test_tool_output_analyst_target_facing_mode_analyzes_plain_service_for_l2() -> None:
    provider = _AnalystProvider(
        """
{
  "findings": [
    {
      "type": "service_l2_judgement",
      "status": "needs_more_fingerprint",
      "target": "192.168.78.130",
      "service": "tcp:8080",
      "port": 8080,
      "rationale": "HTTP service is visible but this passive fingerprint alone is not a vulnerability validation.",
      "evidence": ["8080/tcp open http JBoss Enterprise Application Platform"],
      "recommended_next_goal": "Probe the explicit host:port with curl/whatweb/httpx, then synthesize hypotheses."
    }
  ]
}
"""
    )
    analyst = ToolOutputAnalyst(provider, enabled=True)
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="service_enumeration",
    )
    output = ToolOutput(
        tool_id="nmap_service_scan",
        command=("nmap", "-sV"),
        status="success",
        returncode=0,
        stdout="8080/tcp open http JBoss Enterprise Application Platform\n",
        stderr="",
        started_at="start",
        ended_at="end",
        parsed_findings=({"type": "service", "port": 8080, "service": "http", "product": "JBoss Enterprise Application Platform"},),
        request_arguments={"target": "192.168.78.130", "ports": "8080"},
    )

    analysis = analyst.analyze(state, output)

    assert provider.calls
    assert analysis.findings[0]["type"] == "service_l2_judgement"
    assert analysis.findings[0]["port"] == 8080


def test_unvalidated_cve_hypothesis_keeps_validation_order_without_hard_blocking_other_rce() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http",
            product="JBoss Enterprise Application Platform",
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
                tool_id="curl_http_probe",
                status="success",
                summary="HTTP/1.1 200 OK log4shell lab ok",
                request_arguments={"url": "http://192.168.78.130:8080/"},
                parsed_findings=(
                    {
                        "type": "http_response",
                        "url": "http://192.168.78.130:8080/",
                        "host": "192.168.78.130",
                        "port": 8080,
                        "body_preview": "log4shell lab ok\npath=/",
                        "headers": {"content-type": "text/plain"},
                    },
                ),
            ),
        ]
    )
    state.hypotheses.extend(
        [
            VulnerabilityHypothesis(
                id="CVE-2021-44228",
                target="192.168.78.130",
                service="tcp:8080",
                title="Possible Log4Shell exposure",
                cve="CVE-2021-44228",
                status="hypothesis",
                evidence=["log4shell lab ok"],
            ),
            VulnerabilityHypothesis(
                id="CVE-2023-46604",
                target="192.168.78.130",
                service="tcp:61616",
                title="ActiveMQ RCE",
                cve="CVE-2023-46604",
                status="validated",
                evidence=["ActiveMQ check vulnerable"],
            ),
        ]
    )

    unrelated = _mandatory_work_order_feedback(
        state,
        tool_id="metasploit_exploit",
        arguments={"target": "192.168.78.130", "rport": 61616, "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604"},
    )
    allowed = _mandatory_work_order_feedback(
        state,
        tool_id="metasploit_module_run",
        arguments={"target": "192.168.78.130", "rport": 8080, "module": "auxiliary/scanner/http/log4shell_scanner"},
    )

    orders = pending_discovery_work_orders(state)
    assert any(order.kind == "hypothesis_validation" and order.port == 8080 for order in orders)
    assert unrelated is None
    assert allowed is None


def test_rce_is_blocked_until_broad_discovery_without_attack_surface_focus() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=61616,
            protocol="tcp",
            state="open",
            service="apachemq",
            product="ActiveMQ OpenWire transport",
            version="5.18.2",
            source="nmap",
        )
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="CVE-2023-46604",
            target="192.168.78.130",
            service="tcp:61616",
            title="Apache ActiveMQ OpenWire RCE",
            cve="CVE-2023-46604",
            status="validated",
            evidence=["The target appears to be vulnerable."],
        )
    )

    blocked = _mandatory_work_order_feedback(
        state,
        tool_id="metasploit_exploit",
        arguments={"target": "192.168.78.130", "rport": 61616, "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604"},
    )

    assert blocked is not None
    assert any(order["kind"] == "broad_port_discovery" for order in blocked["pending_work_orders"])


def test_attack_surface_queue_deduplicates_same_target_service_cve() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="CVE-2023-46604",
            target="192.168.78.130",
            service="tcp:61616",
            title="Metasploit check evidence for CVE-2023-46604",
            cve="CVE-2023-46604",
            status="validated",
            evidence=["The target appears to be vulnerable. Apache ActiveMQ 5.18.2"],
        )
    )
    observe_tool_output(
        state,
        ToolOutput(
            tool_id="metasploit_module_run",
            command=("msfconsole",),
            status="success",
            returncode=0,
            stdout="The target appears to be vulnerable. Apache ActiveMQ 5.18.2 CVE-2023-46604",
            stderr="",
            started_at="start",
            ended_at="end",
            parsed_findings=(
                {
                    "type": "metasploit_check_result",
                    "status": "vulnerable",
                    "target": "192.168.78.130",
                    "host": "192.168.78.130",
                    "service": "tcp:61616",
                    "port": 61616,
                    "cve": "CVE-2023-46604",
                    "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
                    "raw": "The target appears to be vulnerable. Apache ActiveMQ 5.18.2",
                },
            ),
            summary="positive check",
        ),
    )

    queue = attack_surface_queue(state, max_items=12)
    same_cve = [row for row in queue if row.get("target") == "192.168.78.130" and row.get("service") == "tcp:61616" and row.get("cve") == "CVE-2023-46604"]
    assert len(same_cve) == 1
