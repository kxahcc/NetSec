from agent.core.models import Scope, ToolCall, ToolSpec
from agent.core.policy import PolicyEngine


def _tool(tool_id: str, risk: str = "medium", min_mode: str = "safe_recon") -> ToolSpec:
    return ToolSpec(
        id=tool_id,
        binary="dummy",
        category="test",
        phases=("test",),
        risk_level=risk,
        timeout_seconds=10,
        min_mode=min_mode,
    )


def test_blocks_target_outside_scope() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_recon")
    decision = policy.evaluate(
        _tool("nmap_service_scan"),
        ToolCall(tool_id="nmap_service_scan", arguments={"target": "192.168.78.2"}),
    )

    assert decision.decision == "block"
    assert "outside allowed scope" in decision.reasons[0]


def test_allows_allowed_target() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_recon")
    decision = policy.evaluate(
        _tool("nmap_service_scan"),
        ToolCall(tool_id="nmap_service_scan", arguments={"target": "192.168.78.130"}),
    )

    assert decision.decision == "allow"


def test_critical_tool_requires_confirmation() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="rce_confirm")
    tool = _tool("metasploit_exploit", risk="critical", min_mode="rce_confirm")
    decision = policy.evaluate(tool, ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"}))

    assert decision.decision == "require_confirmation"


def test_crash_confirm_satisfies_rce_confirm_tools() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="crash_confirm", confirmed=True)
    tool = _tool("metasploit_exploit", risk="critical", min_mode="rce_confirm")
    decision = policy.evaluate(tool, ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"}))

    assert decision.decision == "allow"


def test_rce_confirm_does_not_satisfy_crash_confirm_tools() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="rce_confirm", confirmed=True)
    tool = _tool("crash_probe", risk="critical", min_mode="crash_confirm")
    decision = policy.evaluate(tool, ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"}))

    assert decision.decision == "block"
    assert "requires mode crash_confirm" in decision.reasons[0]


def test_safe_recon_blocks_high_risk_without_confirmation_override() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_recon", confirmed=True)
    tool = _tool("metasploit_check", risk="high", min_mode="standard_verify")
    decision = policy.evaluate(tool, ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"}))

    assert decision.decision == "block"
    assert "confirmation does not override" in decision.reasons[0]


def test_standard_verify_gates_high_risk_then_allows_after_confirmation() -> None:
    tool = _tool("metasploit_check", risk="high", min_mode="standard_verify")
    call = ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"})

    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="standard_verify").evaluate(tool, call)
    allowed = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="standard_verify", confirmed=True).evaluate(tool, call)

    assert gated.decision == "require_confirmation"
    assert allowed.decision == "allow"


def test_full_lab_allows_critical_inside_scope_without_gate() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="full_lab")
    tool = _tool("metasploit_exploit", risk="critical", min_mode="rce_confirm")
    decision = policy.evaluate(tool, ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"}))

    assert decision.decision == "allow"


def test_masscan_rate_is_constrained() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="standard_verify", confirmed=True)
    tool = _tool("masscan_fast_ports", risk="high", min_mode="standard_verify")
    decision = policy.evaluate(
        tool,
        ToolCall(
            tool_id=tool.id,
            arguments={"target": "192.168.78.130", "ports": ["80"], "rate_limit": 50000},
        ),
    )

    assert decision.decision == "modify"
    assert decision.modified_arguments["rate_limit"] == 1000


def test_scope_allows_authorized_subnet_when_enabled() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.0/24",), allow_subnet_targets=True), mode="safe_recon")
    decision = policy.evaluate(
        _tool("nmap_ping_sweep", risk="low"),
        ToolCall(tool_id="nmap_ping_sweep", arguments={"target": "192.168.78.0/28"}),
    )

    assert decision.decision == "allow"


def test_scope_blocks_cidr_without_subnet_authorization() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.0/24",), allow_subnet_targets=False), mode="safe_recon")
    decision = policy.evaluate(
        _tool("nmap_ping_sweep", risk="low"),
        ToolCall(tool_id="nmap_ping_sweep", arguments={"target": "192.168.78.0/28"}),
    )

    assert decision.decision == "block"


def test_nmap_scan_targeted_scripts_are_dynamic_high_risk() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_recon", confirmed=True)
    tool = _tool("nmap_scan", risk="medium", min_mode="safe_recon")
    decision = policy.evaluate(
        tool,
        ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130", "scan_profile": "targeted_scripts"}),
    )

    assert decision.decision == "block"
    assert "requires standard_verify" in decision.reasons[0]


def test_metasploit_module_run_exploit_requires_rce_mode() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="standard_verify", confirmed=True)
    tool = _tool("metasploit_module_run", risk="high", min_mode="standard_verify")
    decision = policy.evaluate(
        tool,
        ToolCall(
            tool_id=tool.id,
            arguments={
                "module": "exploit/multi/misc/example",
                "target": "192.168.78.130",
                "run_action": "run",
            },
        ),
    )

    assert decision.decision == "block"
    assert "requires rce_confirm" in decision.reasons[0]


def test_metasploit_console_rpc_exploit_allowed_in_full_lab_and_gated_in_rce() -> None:
    tool = _tool("metasploit_console_rpc", risk="high", min_mode="standard_verify")
    call = ToolCall(
        tool_id=tool.id,
        arguments={"commands": ["use exploit/multi/misc/example", "set RHOSTS 192.168.78.130", "exploit -j"]},
    )

    blocked = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="standard_verify", confirmed=True).evaluate(tool, call)
    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="rce_confirm").evaluate(tool, call)
    allowed = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="full_lab").evaluate(tool, call)

    assert blocked.decision == "block"
    assert "requires rce_confirm" in blocked.reasons[0]
    assert gated.decision == "require_confirmation"
    assert allowed.decision == "allow"


def test_target_shell_remote_execution_requires_rce_mode() -> None:
    tool = ToolSpec(
        id="target_shell_command",
        binary="internal",
        category="target_command",
        phases=("validation", "rce_confirmation"),
        risk_level="high",
        timeout_seconds=60,
        direct_execution_from_mode="standard_verify",
    )
    call = ToolCall(
        tool_id=tool.id,
        arguments={
            "target": "192.168.78.130",
            "command": "netexec winrm 192.168.78.130 -u admin -p secret -x whoami",
        },
    )

    blocked = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="standard_verify", confirmed=True).evaluate(tool, call)
    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="rce_confirm").evaluate(tool, call)
    allowed = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="rce_confirm", confirmed=True).evaluate(tool, call)
    full_lab = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="full_lab").evaluate(tool, call)

    assert blocked.decision == "block"
    assert "requires rce_confirm" in blocked.reasons[0]
    assert gated.decision == "require_confirmation"
    assert allowed.decision == "allow"
    assert full_lab.decision == "allow"


def test_local_shell_remote_execution_uses_same_mode_gate_semantics() -> None:
    tool = ToolSpec(
        id="local_shell_command",
        binary="internal",
        category="local_kali",
        phases=("rce_confirmation",),
        risk_level="medium",
        timeout_seconds=60,
        requires_policy_decision=True,
    )
    call = ToolCall(
        tool_id=tool.id,
        arguments={
            "command": "python3 -m pip install pywinrm && netexec winrm 192.168.78.130 -u admin -p secret -x whoami",
        },
    )

    blocked = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="standard_verify", confirmed=True).evaluate(tool, call)
    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="rce_confirm").evaluate(tool, call)
    allowed = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="rce_confirm", confirmed=True).evaluate(tool, call)
    full_lab = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="full_lab").evaluate(tool, call)

    assert blocked.decision == "block"
    assert "requires rce_confirm" in blocked.reasons[0]
    assert gated.decision == "require_confirmation"
    assert allowed.decision == "allow"
    assert full_lab.decision == "allow"


def test_crash_confirm_satisfies_rce_but_rce_confirm_does_not_satisfy_impact() -> None:
    rce_tool = ToolSpec(
        id="local_shell_command",
        binary="internal",
        category="local_kali",
        phases=("rce_confirmation",),
        risk_level="medium",
        timeout_seconds=60,
        requires_policy_decision=True,
    )
    rce_call = ToolCall(
        tool_id=rce_tool.id,
        arguments={"command": "netexec winrm 192.168.78.130 -u admin -p secret -x whoami"},
    )
    impact_call = ToolCall(
        tool_id=rce_tool.id,
        arguments={"command": "netexec winrm 192.168.78.130 -u admin -p secret -x \"shutdown /r /t 0\""},
    )

    assert PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="crash_confirm", confirmed=True).evaluate(rce_tool, rce_call).decision == "allow"
    impact_in_rce = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="rce_confirm", confirmed=True).evaluate(rce_tool, impact_call)
    assert impact_in_rce.decision == "block"
    assert "requires crash_confirm" in impact_in_rce.reasons[0]


def test_target_shell_impact_requires_crash_mode() -> None:
    tool = ToolSpec(
        id="target_shell_command",
        binary="internal",
        category="target_command",
        phases=("impact_validation",),
        risk_level="high",
        timeout_seconds=60,
        direct_execution_from_mode="standard_verify",
    )
    call = ToolCall(
        tool_id=tool.id,
        arguments={
            "target": "192.168.78.130",
            "command": "netexec winrm 192.168.78.130 -u admin -p secret -x \"powershell stop-service spooler\"",
        },
    )

    blocked = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="rce_confirm", confirmed=True).evaluate(tool, call)
    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="crash_confirm").evaluate(tool, call)
    allowed = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="crash_confirm", confirmed=True).evaluate(tool, call)
    full_lab = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="full_lab").evaluate(tool, call)

    assert blocked.decision == "block"
    assert "requires crash_confirm" in blocked.reasons[0]
    assert gated.decision == "require_confirmation"
    assert allowed.decision == "allow"
    assert full_lab.decision == "allow"
