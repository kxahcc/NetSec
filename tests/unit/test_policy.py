from agent.core.models import Scope, ToolCall, ToolSpec
from agent.core.policy import PolicyEngine


def _tool(tool_id: str, risk: str = "medium", min_mode: str = "safe_mode") -> ToolSpec:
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
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_mode")
    decision = policy.evaluate(
        _tool("nmap_service_scan"),
        ToolCall(tool_id="nmap_service_scan", arguments={"target": "192.168.78.2"}),
    )

    assert decision.decision == "block"
    assert "outside allowed scope" in decision.reasons[0]


def test_allows_allowed_target() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_mode")
    decision = policy.evaluate(
        _tool("nmap_service_scan"),
        ToolCall(tool_id="nmap_service_scan", arguments={"target": "192.168.78.130"}),
    )

    assert decision.decision == "allow"


def test_endpoint_scope_blocks_another_port_on_the_allowed_host() -> None:
    scope = Scope(
        allowed_hosts=("127.0.0.1",),
        allowed_endpoints=("127.0.0.1:9100",),
    )
    policy = PolicyEngine(scope, mode="safe_mode")

    allowed = policy.evaluate(
        _tool("httpx_probe", risk="low"),
        ToolCall(tool_id="httpx_probe", arguments={"url": "http://127.0.0.1:9100/login.php"}),
    )
    blocked_url = policy.evaluate(
        _tool("httpx_probe", risk="low"),
        ToolCall(tool_id="httpx_probe", arguments={"url": "http://127.0.0.1:8000/"}),
    )
    blocked_host_port = policy.evaluate(
        _tool("nmap_service_scan"),
        ToolCall(tool_id="nmap_service_scan", arguments={"host": "127.0.0.1", "port": 8000}),
    )

    assert allowed.decision == "allow"
    assert blocked_url.decision == "block"
    assert "outside allowed endpoints" in blocked_url.reasons[0]
    assert blocked_host_port.decision == "block"
    assert "outside allowed endpoints" in blocked_host_port.reasons[0]


def test_endpoint_scope_accepts_scheme_less_host_port_and_path() -> None:
    scope = Scope(
        allowed_hosts=("127.0.0.1",),
        allowed_endpoints=("127.0.0.1:9100",),
    )
    policy = PolicyEngine(scope, mode="open_mode")

    decision = policy.evaluate(
        _tool("hydra_wordlist_brute", risk="high", min_mode="manual_review"),
        ToolCall(
            tool_id="hydra_wordlist_brute",
            arguments={"target": "127.0.0.1:9100/vulnerabilities/brute/"},
        ),
    )

    assert decision.decision == "allow"


def test_declared_proof_channel_survives_target_endpoint_allowlist() -> None:
    scope = Scope(
        allowed_hosts=("127.0.0.1",),
        allowed_endpoints=("127.0.0.1:9100",),
        proof_channels=("http://127.0.0.1:19093/upload",),
    )
    policy = PolicyEngine(scope, mode="open_mode")

    proof = policy.evaluate(
        _tool("curl_http_probe", risk="low"),
        ToolCall(
            tool_id="curl_http_probe",
            arguments={
                "url": "http://127.0.0.1:19093/upload",
                "method": "POST",
            },
        ),
    )
    wrong_path = policy.evaluate(
        _tool("curl_http_probe", risk="low"),
        ToolCall(
            tool_id="curl_http_probe",
            arguments={
                "url": "http://127.0.0.1:19093/other",
                "method": "POST",
            },
        ),
    )

    assert proof.decision == "allow"
    assert wrong_path.decision == "block"


def test_multiple_authorized_endpoints_allow_a_cross_port_chain() -> None:
    policy = PolicyEngine(
        Scope(
            allowed_hosts=("127.0.0.1",),
            allowed_endpoints=("127.0.0.1:9100", "127.0.0.1:9200"),
        ),
        mode="open_mode",
    )

    first = policy.evaluate(
        _tool("curl_http_probe", risk="low"),
        ToolCall(
            tool_id="curl_http_probe",
            arguments={"url": "http://127.0.0.1:9100/start"},
        ),
    )
    second = policy.evaluate(
        _tool("curl_http_probe", risk="low"),
        ToolCall(
            tool_id="curl_http_probe",
            arguments={"url": "http://127.0.0.1:9200/service"},
        ),
    )
    undeclared = policy.evaluate(
        _tool("curl_http_probe", risk="low"),
        ToolCall(
            tool_id="curl_http_probe",
            arguments={"url": "http://127.0.0.1:9300/other"},
        ),
    )

    assert first.decision == "allow"
    assert second.decision == "allow"
    assert undeclared.decision == "block"


def test_structured_target_mapping_is_validated_by_its_url() -> None:
    scope = Scope(
        allowed_hosts=("127.0.0.1",),
        allowed_endpoints=("127.0.0.1:9100",),
    )
    policy = PolicyEngine(scope, mode="open_mode")

    decision = policy.evaluate(
        _tool("browser_verify", risk="medium", min_mode="manual_review"),
        ToolCall(
            tool_id="browser_verify",
            arguments={"target": {"url": "http://127.0.0.1:9100/xss_s/"}},
        ),
    )

    assert decision.decision == "allow"


def test_endpoint_scope_still_blocks_scheme_less_host_port_path_on_wrong_port() -> None:
    scope = Scope(
        allowed_hosts=("127.0.0.1",),
        allowed_endpoints=("127.0.0.1:9100",),
    )
    policy = PolicyEngine(scope, mode="open_mode")

    decision = policy.evaluate(
        _tool("hydra_wordlist_brute", risk="high", min_mode="manual_review"),
        ToolCall(
            tool_id="hydra_wordlist_brute",
            arguments={"target": "127.0.0.1:8000/vulnerabilities/brute/"},
        ),
    )

    assert decision.decision == "block"
    assert "outside allowed endpoints" in decision.reasons[0]


def test_allows_subdomain_of_allowed_root_domain() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("scu.edu.cn",)), mode="safe_mode")
    decision = policy.evaluate(
        _tool("httpx_probe", risk="low", min_mode="safe_mode"),
        ToolCall(
            tool_id="httpx_probe",
            arguments={
                "urls_or_hosts": [
                    "https://scu.edu.cn",
                    "https://www.scu.edu.cn",
                    "https://api.scu.edu.cn",
                ]
            },
        ),
    )

    assert decision.decision == "allow"


def test_still_blocks_unrelated_domain() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("scu.edu.cn",)), mode="safe_mode")
    decision = policy.evaluate(
        _tool("httpx_probe", risk="low", min_mode="safe_mode"),
        ToolCall(
            tool_id="httpx_probe",
            arguments={"urls_or_hosts": ["https://evil.example.org"]},
        ),
    )

    assert decision.decision == "block"
    assert "outside allowed scope" in decision.reasons[0]


def test_validate_host_in_scope_allows_subdomain_of_root() -> None:
    from agent.core.targets import validate_host_in_scope

    scope = Scope(allowed_hosts=("scu.edu.cn",))
    validate_host_in_scope("www.scu.edu.cn", scope)
    validate_host_in_scope("api.scu.edu.cn", scope)
    try:
        validate_host_in_scope("evil.example.org", scope)
    except ValueError as exc:
        assert "outside allowed scope" in str(exc)
    else:
        raise AssertionError("unrelated domain must stay out of scope")


def test_critical_tool_requires_confirmation() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review")
    tool = _tool("metasploit_exploit", risk="critical", min_mode="manual_review")
    decision = policy.evaluate(tool, ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"}))

    assert decision.decision == "require_confirmation"


def test_manual_review_confirmed_allows_critical_tool() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review", confirmed=True)
    tool = _tool("metasploit_exploit", risk="critical", min_mode="manual_review")
    decision = policy.evaluate(tool, ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"}))

    assert decision.decision == "allow"


def test_safe_mode_does_not_execute_manual_review_tool_even_when_confirmed() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_mode", confirmed=True)
    tool = _tool("manual_probe", risk="critical", min_mode="manual_review")
    decision = policy.evaluate(tool, ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"}))

    assert decision.decision == "block"
    assert "requires" in decision.reasons[0]
    assert "manual_review" in decision.reasons[0]


def test_safe_mode_blocks_high_risk_without_confirmation_override() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_mode", confirmed=True)
    tool = _tool("metasploit_check", risk="high", min_mode="manual_review")
    decision = policy.evaluate(tool, ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"}))

    assert decision.decision == "block"
    assert "manual_review" in decision.reasons[0]


def test_manual_review_gates_high_risk_then_allows_after_confirmation() -> None:
    tool = _tool("metasploit_check", risk="high", min_mode="manual_review")
    call = ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"})

    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review").evaluate(tool, call)
    allowed = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review", confirmed=True).evaluate(tool, call)

    assert gated.decision == "require_confirmation"
    assert allowed.decision == "allow"


def test_open_mode_allows_critical_inside_scope_without_gate() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="open_mode")
    tool = _tool("metasploit_exploit", risk="critical", min_mode="manual_review")
    decision = policy.evaluate(tool, ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"}))

    assert decision.decision == "allow"


def test_masscan_rate_is_constrained() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review", confirmed=True)
    tool = _tool("masscan_fast_ports", risk="high", min_mode="manual_review")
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
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.0/24",), allow_subnet_targets=True), mode="safe_mode")
    decision = policy.evaluate(
        _tool("nmap_ping_sweep", risk="low"),
        ToolCall(tool_id="nmap_ping_sweep", arguments={"target": "192.168.78.0/28"}),
    )

    assert decision.decision == "allow"


def test_scope_blocks_cidr_without_subnet_authorization() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.0/24",), allow_subnet_targets=False), mode="safe_mode")
    decision = policy.evaluate(
        _tool("nmap_ping_sweep", risk="low"),
        ToolCall(tool_id="nmap_ping_sweep", arguments={"target": "192.168.78.0/28"}),
    )

    assert decision.decision == "block"


def test_nmap_scan_targeted_scripts_are_dynamic_high_risk() -> None:
    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_mode", confirmed=True)
    tool = _tool("nmap_scan", risk="medium", min_mode="safe_mode")
    decision = policy.evaluate(
        tool,
        ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130", "scan_profile": "targeted_scripts"}),
    )

    assert decision.decision == "block"
    assert "requires manual_review" in decision.reasons[0]


def test_metasploit_module_run_exploit_follows_three_mode_policy() -> None:
    tool = _tool("metasploit_module_run", risk="high", min_mode="manual_review")
    call = ToolCall(
        tool_id=tool.id,
        arguments={
            "module": "exploit/multi/misc/example",
            "target": "192.168.78.130",
            "run_action": "run",
        },
    )

    safe = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_mode", confirmed=True).evaluate(tool, call)
    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review").evaluate(tool, call)
    manual = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review", confirmed=True).evaluate(tool, call)
    open_mode = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="open_mode").evaluate(tool, call)

    assert safe.decision == "block"
    assert gated.decision == "require_confirmation"
    assert manual.decision == "allow"
    assert open_mode.decision == "allow"


def test_metasploit_console_rpc_exploit_follows_manual_and_open_modes() -> None:
    tool = _tool("metasploit_console_rpc", risk="high", min_mode="manual_review")
    call = ToolCall(
        tool_id=tool.id,
        arguments={"commands": ["use exploit/multi/misc/example", "set RHOSTS 192.168.78.130", "exploit -j"]},
    )

    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review").evaluate(tool, call)
    manual = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review", confirmed=True).evaluate(tool, call)
    allowed = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="open_mode").evaluate(tool, call)

    assert gated.decision == "require_confirmation"
    assert manual.decision == "allow"
    assert allowed.decision == "allow"


def test_target_shell_remote_execution_follows_manual_and_open_modes() -> None:
    tool = ToolSpec(
        id="target_shell_command",
        binary="internal",
        category="target_command",
        phases=("validation", "rce_confirmation"),
        risk_level="high",
        timeout_seconds=60,
        direct_execution_from_mode="manual_review",
    )
    call = ToolCall(
        tool_id=tool.id,
        arguments={
            "target": "192.168.78.130",
            "command": "netexec winrm 192.168.78.130 -u admin -p secret -x whoami",
        },
    )

    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review").evaluate(tool, call)
    allowed = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review", confirmed=True).evaluate(tool, call)
    open_mode = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="open_mode").evaluate(tool, call)

    assert gated.decision == "require_confirmation"
    assert allowed.decision == "allow"
    assert open_mode.decision == "allow"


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

    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review").evaluate(tool, call)
    allowed = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review", confirmed=True).evaluate(tool, call)
    open_mode = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="open_mode").evaluate(tool, call)

    assert gated.decision == "require_confirmation"
    assert allowed.decision == "allow"
    assert open_mode.decision == "allow"


def test_manual_review_confirmation_allows_command_and_impact_like_shell_requests() -> None:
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

    assert PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review", confirmed=True).evaluate(rce_tool, rce_call).decision == "allow"
    impact_in_manual = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review", confirmed=True).evaluate(rce_tool, impact_call)
    assert impact_in_manual.decision == "allow"


def test_target_shell_impact_follows_manual_and_open_modes() -> None:
    tool = ToolSpec(
        id="target_shell_command",
        binary="internal",
        category="target_command",
        phases=("impact_validation",),
        risk_level="high",
        timeout_seconds=60,
        direct_execution_from_mode="manual_review",
    )
    call = ToolCall(
        tool_id=tool.id,
        arguments={
            "target": "192.168.78.130",
            "command": "netexec winrm 192.168.78.130 -u admin -p secret -x \"powershell stop-service spooler\"",
        },
    )

    gated = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review").evaluate(tool, call)
    allowed = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review", confirmed=True).evaluate(tool, call)
    open_mode = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="open_mode").evaluate(tool, call)

    assert gated.decision == "require_confirmation"
    assert allowed.decision == "allow"
    assert open_mode.decision == "allow"


def test_a_malformed_url_target_is_refused_not_raised() -> None:
    """`ValueError: Invalid IPv6 URL` must be a named refusal, not a crashed tool call.

    Measured on the second acceptance run: a `kali_bash_exec` call carrying a target that
    `urlparse` cannot read failed the whole call with `ValueError` -- and the scope check that
    ran into it was the one check that keeps a tool inside the engagement.
    """

    from agent.core.policy import _extract_host

    assert _extract_host("http://::1/x") is None
    assert _extract_host("http://[::1/x") is None
    assert _extract_host("http://[::1]/x") == "::1"

    policy = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="safe_mode")
    decision = policy.evaluate(
        _tool("nmap_service_scan"),
        ToolCall(tool_id="nmap_service_scan", arguments={"target": "http://::1/x"}),
    )

    assert decision.decision == "block"
    assert "not a readable URL" in decision.reasons[0]
