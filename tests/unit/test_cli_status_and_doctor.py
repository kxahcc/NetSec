from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.cli import (
    _interactive_attack_surface_selector,
    _interactive_control_strategy_selector,
    _interactive_impact_goal_selector,
    _interactive_l4_command_selector,
    _interactive_selector,
    main,
)
from agent.core.config import load_app_config
from agent.core.orchestrator import RunOrchestrator
from agent.core.run_state import RunIntent, RunState, ServiceFinding, ToolObservation, VulnerabilityHypothesis
from agent.reports.writer import write_run_reports
from agent.storage.session import SessionStore
from agent.ui import wizard
from agent.ui.rich_console import print_live_event


class _FakeProvider:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def chat(self, messages, tools=None, temperature=0.2, tool_choice="auto"):
        self.calls.append({"messages": messages, "tools": tools})
        if len(self.calls) == 1:
            return type(
                "R",
                (),
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "nmap_service_scan",
                                    "arguments": (
                                        '{"target":"192.168.78.130","ports":["80"],'
                                        '"service_detection":true,"reason":"scan"}'
                                    ),
                                },
                            }
                        ],
                    },
                    "tool_calls": (
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "nmap_service_scan",
                                "arguments": (
                                    '{"target":"192.168.78.130","ports":["80"],'
                                    '"service_detection":true,"reason":"scan"}'
                                ),
                            },
                        },
                    ),
                },
            )()
        return type(
            "R",
            (),
            {"message": {"role": "assistant", "content": '{"action":"report","reason":"done"}'}, "tool_calls": ()},
        )()


class _ControlToolProvider:
    def chat(self, messages, tools=None, temperature=0.2, tool_choice="auto"):
        return type(
            "R",
            (),
            {
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "gate-1",
                            "type": "function",
                            "function": {
                                "name": "request_human_gate",
                                "arguments": (
                                    '{"tool_id":"metasploit_check","target":"192.168.78.130",'
                                    '"risk_level":"high","reason":"Need explicit approval"}'
                                ),
                            },
                        }
                    ],
                },
                "tool_calls": (
                    {
                        "id": "gate-1",
                        "type": "function",
                        "function": {
                            "name": "request_human_gate",
                            "arguments": (
                                '{"tool_id":"metasploit_check","target":"192.168.78.130",'
                                '"risk_level":"high","reason":"Need explicit approval"}'
                            ),
                        },
                    },
                ),
            },
        )()


def test_wizard_language_can_force_ascii(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETSEC_AGENT_LANG", "ascii")

    assert wizard._lang() == "ascii"
    assert wizard._text("中文", "ASCII") == "ASCII"


def test_wizard_language_can_force_chinese(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETSEC_AGENT_LANG", "zh")

    assert wizard._lang() == "zh"
    assert wizard._text("中文", "ASCII") == "中文"


def test_start_wizard_resume_checkpoints_keep_branch_points(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "run-branch", "run-branch")
    intent = RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130")
    branch_path = store.write_checkpoint(
        {
            "event": "attack_surface_selection_branch",
            "phase": "rce_confirmation",
            "step_index": 10,
            "run_state": {"run_id": "run-branch", "intent": intent.__dict__},
        }
    )
    for index in range(11, 22):
        store.write_checkpoint(
            {
                "event": f"tool:noop-{index}",
                "phase": "rce_confirmation",
                "step_index": index,
                "run_state": {"run_id": "run-branch", "intent": intent.__dict__},
            }
        )

    checkpoints = wizard._resume_checkpoint_summaries(store)
    ids = [str(item.get("checkpoint_id") or "") for item in checkpoints]
    events = [str(item.get("event") or "") for item in checkpoints]

    assert branch_path.stem in ids
    assert "attack_surface_selection_branch" in events
    assert ids[-1] == "checkpoint-0012"
    assert len(checkpoints) > 5


def test_start_wizard_enables_runtime_operator_branches_without_preselection_prompts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    monkeypatch.setenv("NETSEC_AGENT_LANG", "ascii")
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    prompts: list[str] = []
    responses = iter(
        [
            "",  # action new
            "",  # provider keep
            "",  # model
            "",  # base_url
            "",  # api_path
            "",  # auth_env
            "",  # mcp client mode in_process
            "5",  # mode full_lab
            "",  # target mode direct
            "",  # target default
            "",  # confirm scope yes
            "n",  # dry run
            "",  # msf adapter
            "",  # msf host
            "",  # msf port
            "",  # msf user
            "",  # msf pass
            "",  # msf workspace
            "1",  # max steps
            "n",  # live
            "n",  # rich
        ]
    )

    def fake_input(prompt: str = "") -> str:
        prompts.append(prompt)
        return next(responses)

    monkeypatch.setattr("builtins.input", fake_input)

    options = wizard.run_start_wizard(load_app_config(str(config)))
    out = capsys.readouterr().out
    prompt_text = "\n".join(prompts)

    assert options.mode == "full_lab"
    assert options.interactive_attack_surface is True
    assert options.attack_surface_focus is None
    assert options.interactive_control_strategy is True
    assert options.control_strategy is None
    assert options.interactive_impact_goal is True
    assert options.impact_goal is None
    assert "matching runtime branch" in out
    assert "Preselected attack surface" not in prompt_text
    assert "Preselected control strategy" not in prompt_text
    assert "Preselected impact goal" not in prompt_text
    assert "After L3" not in prompt_text
    assert "After L4" not in prompt_text


def test_start_wizard_authorized_scope_confirmation_shows_effective_scope(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    monkeypatch.setenv("NETSEC_AGENT_LANG", "ascii")
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    responses = iter(
        [
            "",  # action new
            "",  # provider keep
            "",  # model
            "",  # base_url
            "",  # api_path
            "",  # auth_env
            "",  # mcp client mode in_process
            "5",  # mode full_lab
            "3",  # authorized scope target mode
            "10.134.87.0/24",  # authorized CIDR
            "",  # no preselected target
            "",  # confirm scope yes
            "n",  # dry run
            "",  # msf adapter
            "",  # msf host
            "",  # msf port
            "",  # msf user
            "",  # msf pass
            "",  # msf workspace
            "1",  # max steps
            "n",  # live
            "n",  # rich
        ]
    )
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(responses))

    options = wizard.run_start_wizard(load_app_config(str(config)))
    out = capsys.readouterr().out

    assert options.authorized_scope == "10.134.87.0/24"
    assert "authorized_scope=10.134.87.0/24" in out
    assert "effective_allowed_hosts=['192.168.78.130', '10.134.87.0/24']" in out


def test_empty_target_selector_tells_operator_to_enter_authorized_ip(
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    monkeypatch.setattr("builtins.input", lambda _prompt="": "10.134.87.142")

    selected = _interactive_selector([])
    out = capsys.readouterr().out

    assert selected == "10.134.87.142"
    assert "No target candidates were parsed" in out
    assert "enter an IP inside the authorized scope" in out


def test_attack_surface_selector_reprompts_until_valid_choice(
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    responses = iter(["", "CVE-2023-46604"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(responses))

    selected = _interactive_attack_surface_selector(
        [
            {
                "service": "tcp:8080",
                "cve": "CVE-2023-46604",
                "title": "Apache ActiveMQ CVE candidate",
            }
        ]
    )
    out = capsys.readouterr().out

    assert selected == "CVE-2023-46604"
    assert "Attack surface selection is required." in out


def test_control_strategy_selector_reprompts_until_valid_choice(
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    responses = iter(["", "2"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(responses))

    selected = _interactive_control_strategy_selector(
        [
            {"id": "feedback_session_first", "label": "Pursue feedback L4"},
            {"id": "command_primitive_then_impact", "label": "Go directly to L5"},
        ]
    )
    out = capsys.readouterr().out

    assert selected == "2"
    assert "Post-primitive direction selection is required." in out


def test_l4_and_impact_selectors_block_on_blank_input(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    responses = iter(["", "whoami", "", "custom: open calc.exe"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(responses))

    l4_selected = _interactive_l4_command_selector([{"id": "operator_l4_command", "label": "Operator L4 command"}])
    impact_selected = _interactive_impact_goal_selector(
        [{"id": "custom_operator_objective", "label": "Custom operator objective"}]
    )
    out = capsys.readouterr().out

    assert l4_selected == "whoami"
    assert impact_selected == "custom: open calc.exe"
    assert "L4 command selection is required." in out
    assert "Impact goal selection is required." in out


class _MetasploitCheckProvider:
    def __init__(self) -> None:
        self.calls = 0

    def chat(self, messages, tools=None, temperature=0.2, tool_choice="auto"):
        self.calls += 1
        if self.calls == 1:
            return type(
                "R",
                (),
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "check-1",
                                "type": "function",
                                "function": {
                                    "name": "metasploit_check",
                                    "arguments": (
                                        '{"target":"192.168.78.130","module":"auxiliary/scanner/http/title",'
                                        '"rhosts":"192.168.78.130","rport":80,"reason":"standard verify check"}'
                                    ),
                                },
                            }
                        ],
                    },
                    "tool_calls": (
                        {
                            "id": "check-1",
                            "type": "function",
                            "function": {
                                "name": "metasploit_check",
                                "arguments": (
                                    '{"target":"192.168.78.130","module":"auxiliary/scanner/http/title",'
                                    '"rhosts":"192.168.78.130","rport":80,"reason":"standard verify check"}'
                                ),
                            },
                        },
                    ),
                },
            )()
        return type(
            "R",
            (),
            {"message": {"role": "assistant", "content": '{"action":"report","reason":"done"}'}, "tool_calls": ()},
        )()


def test_runs_status_and_verify_and_doctor(tmp_path: Path, monkeypatch) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = _FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )
    state = orchestrator.run(target="192.168.78.130", max_steps=1)
    run_id = state.run_id

    assert main(["--config", str(config), "runs", "status", run_id]) == 0
    assert main(["--config", str(config), "runs", "verify", run_id]) == 0
    assert main(["--config", str(config), "runs", "bundle", run_id]) == 0
    assert (tmp_path / "runs" / f"{run_id}.zip").exists()
    assert main(["--config", str(config), "--tools", "configs/tools.example.yaml", "doctor", "--json"]) in {0, 2}


def test_doctor_treats_internal_tools_as_built_in(tmp_path: Path, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )

    assert main(["--config", str(config), "--tools", "configs/tools.example.yaml", "doctor", "--json"]) in {0, 2}
    payload = json.loads(capsys.readouterr().out)
    rows = {row["id"]: row for row in payload["tools"]}
    for tool_id in {
        "skill_search",
        "skill_load",
        "tool_inventory_query",
        "tool_registration_propose",
        "tool_registration_enable",
        "local_shell_command",
        "kali_bash_exec",
        "kali_bash_status",
        "kali_bash_kill",
        "local_file_read",
        "local_file_list",
        "local_file_write_artifact",
    }:
        assert rows[tool_id]["available"] is True
        assert rows[tool_id]["kind"] == "internal"
        assert rows[tool_id]["path"] == "<agent-internal>"


def test_start_wizard_launches_run_with_selected_options(tmp_path: Path, monkeypatch, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )

    def fake_build_provider(_config):
        return _FakeProvider()

    responses = iter(
        [
            "",  # action new
            "",  # provider keep
            "",  # model
            "",  # base_url
            "",  # api_path
            "",  # auth_env
            "",  # mcp client mode in_process
            "",  # mode safe_recon
            "",  # target mode direct
            "",  # target default
            "",  # confirm scope yes
            "n",  # execute
            "n",  # confirmed
            "y",  # interactive gates
            "",  # msf adapter
            "",  # msf host
            "",  # msf port
            "",  # msf user
            "",  # msf pass
            "",  # msf workspace
            "1",  # max steps
            "n",  # live
            "n",  # rich
        ]
    )
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(responses))
    monkeypatch.setattr("agent.cli.build_provider", fake_build_provider)
    monkeypatch.setattr("agent.core.orchestrator.build_provider", fake_build_provider)

    assert main(["--config", str(config), "start"]) == 0
    out = capsys.readouterr().out
    assert "NetSec Agent" in out
    assert "Run directory" in out


def test_start_wizard_selected_mode_reaches_orchestrator(tmp_path: Path, monkeypatch) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )

    responses = iter(
        [
            "1",  # action new
            "3",  # provider keep
            "",  # model
            "",  # base_url
            "",  # api_path
            "",  # auth_env
            "",  # mcp client mode in_process
            "2",  # mode standard_verify
            "1",  # target mode direct
            "",  # target default
            "y",  # confirm scope
            "n",  # execute
            "y",  # interactive gates
            "",  # msf adapter
            "",  # msf host
            "",  # msf port
            "",  # msf user
            "",  # msf pass
            "",  # msf workspace
            "1",  # max steps
            "n",  # live
            "n",  # rich
        ]
    )
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(responses))
    monkeypatch.setattr("agent.cli.build_provider", lambda _config: _FakeProvider())
    monkeypatch.setattr("agent.core.orchestrator.build_provider", lambda _config: _FakeProvider())

    assert main(["--config", str(config), "start"]) == 0
    run_states = list((tmp_path / "runs").glob("*/run-state.json"))
    assert len(run_states) == 1
    state = RunState.from_dict(json.loads(run_states[0].read_text(encoding="utf-8")))
    assert state.intent.mode == "standard_verify"


def test_ask_once_routes_control_tool_call_without_registry_lookup(tmp_path: Path, monkeypatch, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )

    monkeypatch.setattr("agent.cli.build_provider", lambda _config: _ControlToolProvider())

    code = main(["--config", str(config), "ask-once", "--phase", "validation", "--goal", "gate test"])
    captured = capsys.readouterr()
    out = captured.out
    err = captured.err

    assert code == 2
    assert "handled_as_control" in out
    assert "request_human_gate" in out
    assert "Unknown tool_id" not in out + err


def test_interactive_gate_can_confirm_when_mode_allows(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: rce_confirm
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    calls = []

    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        confirmed=False,
        planner="deepseek",
        provider=_FakeProvider(),
        confirmation_callback=lambda payload: calls.append(payload) or True,
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="rce_confirm", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.observations.append(
        ToolObservation(
            tool_id="nmap_scan",
            status="success",
            summary="full tcp service discovery completed",
            request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
        )
    )
    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "metasploit_exploit",
        {
            "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
            "target": "192.168.78.130",
            "reason": "confirm interactive gate behavior",
            "action": "exploit_only",
        },
    )

    assert calls
    assert calls[0]["tool_id"] == "metasploit_exploit"
    assert output.status == "dry_run"
    assert state.gates
    assert state.gates[0].confirmed is True
    assert state.summary.l4_control is False


def test_standard_verify_gate_confirmation_continues_tool_execution(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: standard_verify
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    gates: list[dict[str, object]] = []

    def confirm(payload: dict[str, object]) -> bool:
        gates.append(payload)
        return True

    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        confirmed=False,
        planner="deepseek",
        provider=_MetasploitCheckProvider(),
        confirmation_callback=confirm,
    )
    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    assert gates
    assert gates[0]["tool_id"] == "metasploit_check"
    assert state.gates
    assert state.gates[0].confirmed is True
    assert any(observation.tool_id == "metasploit_check" for observation in state.observations)
    transcript = "\n".join(json.dumps(item, ensure_ascii=False) for item in orchestrator.session.load_transcript())
    assert "human_gate_confirmed" in transcript
    assert "mcp_tools_call" in transcript


def test_report_includes_outcome_skills_gates_and_resume_guidance(tmp_path: Path) -> None:
    state = RunState(
        run_id="run-report",
        intent=RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.summary.l1_discovery = True
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="model-hypothesis-1",
            target="192.168.78.130",
            service="activemq",
            title="ActiveMQ validation candidate",
            severity="high",
        )
    )
    state.loaded_skills.append({"name": "activemq-safe-recon", "source_run_id": "old-run", "score": 9})
    write_run_reports(tmp_path, state)

    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "## Outcome Assessment" in report
    assert "## Loaded Skills" in report
    assert "activemq-safe-recon" in report
    assert "## Human Gates" in report
    assert "## Resume Guidance" in report


def test_findings_report_artifacts_include_cves_and_management_weakness(tmp_path: Path) -> None:
    state = RunState(
        run_id="run-findings",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="report",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http", product="Log4Shell Lab"),
            ServiceFinding(host="192.168.78.130", port=61616, state="open", service="apachemq", product="ActiveMQ OpenWire transport", version="5.18.2"),
            ServiceFinding(host="192.168.78.130", port=8161, state="open", service="http", product="Jetty", banner="ActiveMQRealm"),
        ]
    )
    state.hypotheses.extend(
        [
            VulnerabilityHypothesis(
                id="CVE-2021-44228",
                target="192.168.78.130",
                service="tcp:8080",
                title="Log4Shell lab marker detected",
                cve="CVE-2021-44228",
                status="hypothesis",
                evidence=["HTTP 200 body: log4shell lab ok"],
            ),
            VulnerabilityHypothesis(
                id="CVE-2023-46604",
                target="192.168.78.130",
                service="tcp:61616",
                title="Apache ActiveMQ OpenWire RCE candidate",
                cve="CVE-2023-46604",
                status="validation_ready",
                evidence=["ActiveMQ OpenWire transport 5.18.2"],
            ),
            VulnerabilityHypothesis(
                id="activemq-default-admin",
                target="192.168.78.130",
                service="http:8161",
                title="Apache ActiveMQ default admin credentials enabled",
                status="validation_evidence_seen",
                evidence=["HTTP/1.1 200 OK after authenticated request with credential_id http_admin_admin"],
            ),
        ]
    )
    state.observations.append(
        ToolObservation(
            tool_id="curl_http_probe",
            status="success",
            summary="Authenticated ActiveMQ console request succeeded",
            parsed_findings=[
                {
                    "type": "service_l2_judgement",
                    "target": "192.168.78.130",
                    "port": 8161,
                    "service": "http:8161",
                    "status": "validation_evidence_seen",
                    "summary": "Apache ActiveMQ default admin credentials enabled",
                    "evidence": ["HTTP/1.1 200 OK after authenticated request with credential_id http_admin_admin"],
                }
            ],
            artifact_paths=["artifacts/runs/run-findings/evidence/000001.curl.stdout.txt"],
        )
    )

    write_run_reports(tmp_path, state)

    findings_input = json.loads((tmp_path / "findings-report-input.json").read_text(encoding="utf-8"))
    findings_report = (tmp_path / "findings-report.md").read_text(encoding="utf-8")
    findings_prompt = (tmp_path / "findings-report-prompt.md").read_text(encoding="utf-8")

    titles = {item["title"] for item in findings_input["findings"]}
    assert "Log4Shell lab marker detected" in titles
    assert "Apache ActiveMQ OpenWire RCE candidate" in titles
    assert "Apache ActiveMQ default admin credentials enabled" in titles
    assert any(item["category"] == "Weak Credentials / Management Access" for item in findings_input["findings"])
    assert "CVE-2021-44228" in findings_report
    assert "CVE-2023-46604" in findings_report
    assert "default admin credentials" in findings_report
    assert "Use the JSON in `findings-report-input.json`" in findings_prompt


def test_standard_verify_report_explains_l4_mode_boundary(tmp_path: Path) -> None:
    state = RunState(
        run_id="run-standard-boundary",
        intent=RunIntent(mode="standard_verify", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="report",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.summary.l4_control = False

    write_run_reports(tmp_path, state)

    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "current mode is a validation boundary" in report
    assert "--mode rce_confirm" in report
    assert "--mode full_lab" in report


def test_full_lab_report_uses_full_chain_language(tmp_path: Path) -> None:
    state = RunState(
        run_id="run-full-lab",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="report",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.summary.l4_control = False

    write_run_reports(tmp_path, state)

    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "`full_lab` would allow registered control/session actions" in report
    assert "safe_recon may have blocked validation tools" not in report
    assert "--mode full_lab" in report


def test_report_marks_service_candidate_l2_when_hypotheses_are_missing(tmp_path: Path) -> None:
    state = RunState(
        run_id="run-candidate-l2",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="report",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.services.append(ServiceFinding(host="192.168.78.130", port=8161, state="open", service="http", product="Jetty"))

    write_run_reports(tmp_path, state)

    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "L2 candidate interpretation reached" in report


def test_runs_status_reports_provider_metadata(tmp_path: Path, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = _FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )
    state = orchestrator.run(target="192.168.78.130", max_steps=1)
    run_id = state.run_id

    assert main(["--config", str(config), "runs", "status", run_id]) == 0
    out = capsys.readouterr().out
    assert "Provider: deepseek_official" in out
    assert "Model: deepseek-v4-pro" in out
    assert "metadata snapshot" in out
    assert "Latest Turn:" in out
    assert "Latest Checkpoint:" in out
    assert "Latest Context Budget:" in out
    assert "Latest Tool Feedback:" in out


def test_runs_replay_renders_summary(tmp_path: Path, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = _FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )
    state = orchestrator.run(target="192.168.78.130", max_steps=1)
    run_id = state.run_id

    assert main(["--config", str(config), "runs", "replay", run_id]) == 0
    out = capsys.readouterr().out
    assert "NetSec Agent Session Replay" in out
    assert "Runtime Context" in out
    assert "Session Recap" in out
    assert "Recent Turns" in out


def test_runs_trace_renders_compact_operator_trace(tmp_path: Path, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = _FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )
    state = orchestrator.run(target="192.168.78.130", max_steps=1)

    assert main(["--config", str(config), "runs", "trace", state.run_id]) == 0
    out = capsys.readouterr().out
    assert "NetSec Agent Session Trace" in out
    assert "Recent Turns" in out
    assert "Context Budget" in out


def test_runs_watch_renders_latest_snapshot(tmp_path: Path, capsys, monkeypatch) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = _FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )
    state = orchestrator.run(target="192.168.78.130", max_steps=1)

    calls = {"count": 0}

    def fake_sleep(_seconds):
        calls["count"] += 1
        raise KeyboardInterrupt()

    monkeypatch.setattr("time.sleep", fake_sleep)

    assert main(["--config", str(config), "runs", "watch", state.run_id, "--interval", "0.2"]) == 0
    out = capsys.readouterr().out
    assert "NetSec Agent Session Trace" in out
    assert "NetSec Agent Run Status" in out
    assert calls["count"] >= 1


def test_runs_trace_includes_latest_turn_and_checkpoint_details(tmp_path: Path, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = _FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )
    state = orchestrator.run(target="192.168.78.130", max_steps=1)

    assert main(["--config", str(config), "runs", "trace", state.run_id]) == 0
    out = capsys.readouterr().out
    assert "Latest turn detail" in out or "Latest Turn Detail" in out
    assert "Latest checkpoint" in out
    assert "Resume ready" in out
    assert "Recent Tool Feedback" in out or "Latest Tool Feedback" in out


def test_runs_metasploit_prints_persisted_state(tmp_path: Path, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=_FakeProvider(),
    )
    state = orchestrator.run(target="192.168.78.130", max_steps=1)
    orchestrator.session.write_metasploit_state(
        {
            "kind": "rpc_result",
            "tool_id": "metasploit_check",
            "workspace": "netsec-agent",
            "status": "success",
        }
    )

    assert main(["--config", str(config), "runs", "metasploit", state.run_id]) == 0
    out = capsys.readouterr().out
    assert '"kind": "rpc_result"' in out
    assert '"tool_id": "metasploit_check"' in out


def test_runs_recap_renders_latest_runtime_memory(tmp_path: Path, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = _FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )
    state = orchestrator.run(target="192.168.78.130", max_steps=1)

    assert main(["--config", str(config), "runs", "recap", state.run_id]) == 0
    out = capsys.readouterr().out
    assert "NetSec Agent Session Recap" in out
    assert "Headline:" in out


def test_run_live_prints_agent_event_stream(tmp_path: Path, monkeypatch, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )

    def fake_build_provider(_config):
        return _FakeProvider()

    monkeypatch.setattr("agent.cli.build_provider", fake_build_provider)
    monkeypatch.setattr("agent.core.orchestrator.build_provider", fake_build_provider)

    assert (
        main(
            [
                "--config",
                str(config),
                "run",
                "--target",
                "192.168.78.130",
                "--max-steps",
                "1",
                "--live",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "NetSec Agent run" in out
    assert "[agent] llm turn=" in out
    assert "event=" in out
    assert "[agent] policy nmap_service_scan" in out
    assert "[agent] run completed" in out


def test_runs_context_outputs_three_layer_runtime_context(tmp_path: Path, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=_FakeProvider(),
    )
    state = orchestrator.run(target="192.168.78.130", max_steps=1)

    assert main(["--config", str(config), "runs", "context", state.run_id]) == 0
    out = capsys.readouterr().out
    assert '"kind": "three_layer_runtime_context_v1"' in out
    assert '"stable_prefix"' in out
    assert '"session_recap"' in out
    assert '"working_window"' in out


def test_tui_command_handles_missing_textual(tmp_path: Path, monkeypatch, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )

    def fake_run_textual_browser(*_args, **_kwargs):
        from agent.ui.textual_app import TextualUnavailable

        raise TextualUnavailable("Textual is not installed. Install it with: python -m pip install textual")

    monkeypatch.setattr("agent.cli.run_textual_browser", fake_run_textual_browser)

    assert main(["--config", str(config), "tui"]) == 2
    err = capsys.readouterr().err
    assert "Textual is not installed" in err


def test_workbench_command_handles_missing_textual(tmp_path: Path, monkeypatch, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )

    def fake_run_textual_workbench(*_args, **_kwargs):
        from agent.ui.workbench import TextualUnavailable

        raise TextualUnavailable("Textual is not installed. Install it with: python -m pip install textual")

    monkeypatch.setattr("agent.cli.run_textual_workbench", fake_run_textual_workbench)

    assert main(["--config", str(config), "workbench"]) == 2
    err = capsys.readouterr().err
    assert "Textual is not installed" in err


def test_workbench_command_dispatches_to_textual_workbench(tmp_path: Path, monkeypatch) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    called: dict[str, object] = {}

    def fake_run_textual_workbench(config_path, tools_path, output_root, run_id=None):
        called["config_path"] = config_path
        called["tools_path"] = tools_path
        called["output_root"] = output_root
        called["run_id"] = run_id

    monkeypatch.setattr("agent.cli.run_textual_workbench", fake_run_textual_workbench)

    assert main(["--config", str(config), "workbench", "--run-id", "run-1"]) == 0
    assert called["config_path"] == str(config)
    assert str(called["tools_path"]).endswith("configs/tools.example.yaml")
    assert str(called["output_root"]).endswith("runs")
    assert called["run_id"] == "run-1"


def test_workbench_module_exposes_target_selection_state() -> None:
    from agent.ui.workbench import TargetSelectionRequest, _resolve_target_candidate_choice, _current_skill_recommendations, _top_recommended_skill_name

    request = TargetSelectionRequest(request_id="req-1", candidates=[{"host": "192.168.78.130", "score": 10}])
    assert request.request_id == "req-1"
    assert request.candidates[0]["host"] == "192.168.78.130"
    assert _resolve_target_candidate_choice("1", request.candidates) == "192.168.78.130"
    assert _resolve_target_candidate_choice("192.168.78.130", request.candidates) == "192.168.78.130"
    recommendations = _current_skill_recommendations(
        RunState(
            run_id="run-1",
            intent=RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130"),
            recommended_skills=[
                {"name": "top-skill", "score": 10, "source_run_id": "run-a"},
                {"name": "other-skill", "score": 5, "source_run_id": "run-b"},
            ],
        ),
        {"recommended_skills": [{"name": "session-skill", "score": 12, "source_run_id": "run-c"}]},
    )
    assert _top_recommended_skill_name(recommendations) == "session-skill"


def test_workbench_keyboard_and_recommendation_helpers() -> None:
    from agent.ui.workbench import _current_skill_recommendations, _top_recommended_skill_name

    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130"),
        recommended_skills=[
            {"name": "alpha", "score": 1, "source_run_id": "run-a"},
            {"name": "beta", "score": 7, "source_run_id": "run-b"},
        ],
    )
    session_index = {"recommended_skills": [{"name": "gamma", "score": 3, "source_run_id": "run-c"}]}
    recommendations = _current_skill_recommendations(state, session_index)
    assert recommendations[0]["name"] == "beta"
    assert _top_recommended_skill_name(recommendations) == "beta"


def test_workbench_recommendation_merge_prefers_highest_score_per_skill() -> None:
    from agent.ui.workbench import _current_skill_recommendations

    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130"),
        recommended_skills=[
            {"name": "shared", "score": 4, "source_run_id": "run-a"},
            {"name": "state-only", "score": 2, "source_run_id": "run-b"},
        ],
    )
    session_index = {
        "recommended_skills": [
            {"name": "shared", "score": 9, "source_run_id": "run-c"},
            {"name": "session-only", "score": 6, "source_run_id": "run-d"},
        ]
    }
    recommendations = _current_skill_recommendations(state, session_index)
    assert recommendations[0]["name"] == "shared"
    assert recommendations[0]["score"] == 9
    assert {item["name"] for item in recommendations} == {"shared", "state-only", "session-only"}


def test_context_and_recap_use_structured_skill_recommendations() -> None:
    from agent.core.context import build_runtime_context
    from agent.core.recap import build_session_recap
    from agent.core.tool_registry import ToolRegistry
    from agent.core.models import Scope

    state = RunState(
        run_id="run-ctx",
        intent=RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        recommended_skills=[
            {
                "name": "activemq-safe-recon",
                "score": 9,
                "source_run_id": "run-a",
                "mode": "safe_recon",
                "summary": "Reusable ActiveMQ discovery skill",
                "guidance_preview": "Use low-risk HTTP and service enumeration first.",
                "recommendation_reasons": ["phase:web_enumeration"],
            }
        ],
    )
    registry = ToolRegistry.from_file("configs/tools.example.yaml")
    context = build_runtime_context(state, Scope(("192.168.78.130",)), registry)
    recap = build_session_recap(state)

    assert context["working_window"]["state"]["recommended_skills"][0]["name"] == "activemq-safe-recon"
    assert context["working_window"]["state"]["recommended_skills"][0]["guidance_preview"]
    assert recap["known_state"]["recommended_skills"][0]["name"] == "activemq-safe-recon"
    assert recap["known_state"]["recommended_skills"][0]["recommendation_reasons"] == ["phase:web_enumeration"]


def test_workbench_candidate_choice_resolution_handles_multiple_candidates() -> None:
    from agent.ui.workbench import _resolve_checkpoint_choice, _resolve_skill_choice, _resolve_target_candidate_choice

    candidates = [
        {"host": "192.168.78.130", "hostname": "WIN-TARGET-01", "score": 95},
        {"host": "192.168.78.131", "hostname": "WIN-TARGET-02", "score": 80},
    ]

    assert _resolve_target_candidate_choice("2", candidates) == "192.168.78.131"
    assert _resolve_target_candidate_choice("WIN-TARGET-01", candidates) == "192.168.78.130"
    with pytest.raises(ValueError, match="candidate index out of range"):
        _resolve_target_candidate_choice("3", candidates)

    skills = [
        {"name": "activemq-safe-recon", "path": "skills/activemq-safe-recon"},
        {"name": "winrm-enum", "path": "skills/winrm-enum"},
    ]
    assert _resolve_skill_choice("1", skills) == "activemq-safe-recon"
    assert _resolve_skill_choice("winrm-enum", skills) == "winrm-enum"
    with pytest.raises(ValueError, match="skill index out of range"):
        _resolve_skill_choice("3", skills)

    checkpoints = [
        {"checkpoint_id": "checkpoint-0001", "checkpoint_path": "/tmp/checkpoint-0001.json"},
        {"checkpoint_id": "checkpoint-0002", "checkpoint_path": "/tmp/checkpoint-0002.json"},
    ]
    assert _resolve_checkpoint_choice("1", checkpoints) == "checkpoint-0001"
    assert _resolve_checkpoint_choice("latest.json", checkpoints) == "checkpoint-0002"
    assert _resolve_checkpoint_choice("/tmp/checkpoint-0001.json", checkpoints) == "checkpoint-0001"
    with pytest.raises(ValueError, match="checkpoint index out of range"):
        _resolve_checkpoint_choice("3", checkpoints)


def test_workbench_skill_recommendation_falls_back_to_session_index() -> None:
    from agent.ui.workbench import _current_skill_recommendations, _top_recommended_skill_name

    recommendations = _current_skill_recommendations(
        None,
        {
            "recommended_skills": [
                {"name": "session-top", "score": 11, "source_run_id": "run-x"},
                {"name": "session-other", "score": 6, "source_run_id": "run-y"},
            ]
        },
    )
    assert recommendations[0]["name"] == "session-top"
    assert _top_recommended_skill_name(recommendations) == "session-top"


def test_workbench_export_skill_button_path_is_available(tmp_path: Path, monkeypatch) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    run_dir = tmp_path / "runs" / "run-1"
    run_dir.mkdir(parents=True)
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="report",
    )
    write_run_reports(run_dir, state)

    called: dict[str, object] = {}

    def fake_export_run_skill(*, run_dir, run_id, output_dir, name=None, include_raw=False):
        called["run_dir"] = run_dir
        called["run_id"] = run_id
        called["output_dir"] = output_dir
        called["name"] = name
        called["include_raw"] = include_raw
        skill_dir = Path(output_dir) / "exported-skill"
        skill_dir.mkdir(parents=True, exist_ok=True)
        return skill_dir

    monkeypatch.setattr("agent.ui.workbench.export_run_skill", fake_export_run_skill)
    from agent.ui.workbench import _skills_root

    assert _skills_root(Path(tmp_path / "runs")).name == "skills"
    assert called == {}


def test_tools_inventory_and_skills_commands(tmp_path: Path, capsys) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )

    assert main(["--config", str(config), "tools", "inventory", "--json"]) == 0
    out = capsys.readouterr().out
    assert '"known_tool_count"' in out
    assert '"registered_tool_ids"' in out

    assert main(["--config", str(config), "tools", "skills", "--skills-root", str(tmp_path / "skills")]) == 0
    out = capsys.readouterr().out
    assert "No skills found." in out


def test_live_event_printer_covers_workbench_relevant_events(capsys) -> None:
    assert print_live_event("target_selected", {"target": "192.168.78.130"}) is True
    assert print_live_event(
        "llm_step_started",
        {
            "budget_turn_count": 21,
            "total_llm_turn_count": 41,
            "max_llm_turns": 32,
            "step_index": 82,
            "phase": "rce_confirmation",
            "remaining_steps": 11,
        },
    ) is True
    assert print_live_event("checkpoint_written", {"event": "tool:nmap_service_scan", "phase": "service_enumeration", "step_index": 3}) is True
    assert print_live_event("llm_control", {"action": "continue", "phase": "port_discovery", "reason": "keep going"}) is True
    assert print_live_event("critic_completed", {"action": "phase_change", "assessment": {"status": "phase_ready"}}) is True
    assert print_live_event("run_completed", {"run_id": "run-1", "phase": "report"}) is True
    out = capsys.readouterr().out
    assert "target selected" in out
    assert "turn=21/32" in out
    assert "total=41" in out
    assert "checkpoint" in out
    assert "control" in out
    assert "critic" in out
    assert "run completed" in out
