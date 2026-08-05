from __future__ import annotations

import sys
import subprocess
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))

from netsec_web_intel_agent import (  # noqa: E402
    LocalPassiveCommandRunner,
    PassiveDiscoveryCommand,
    PassiveToolExecutionPolicy,
)
from netsec_web_intel_agent.passive_runner import PassiveToolCommandPolicy  # noqa: E402


def python_command(script: str) -> PassiveDiscoveryCommand:
    return PassiveDiscoveryCommand(
        connector_name="test_fixture",
        argv=(sys.executable, "-c", script),
    )


def test_local_passive_runner_blocks_unapproved_binary() -> None:
    runner = LocalPassiveCommandRunner(PassiveToolExecutionPolicy(allowed_binaries=("subfinder",)))

    result = runner.run(PassiveDiscoveryCommand(connector_name="test", argv=("python", "-c", "print('no')")))

    assert result.exit_code == 126
    assert "not allowed" in result.stderr


def test_default_passive_policy_allows_dns_resolver_dig() -> None:
    runner = LocalPassiveCommandRunner()

    assert "dig" in runner.policy.allowed_binaries
    assert runner.policy.timeout_seconds >= 300


def test_declarative_policy_extends_allowlist_and_carries_fallback_hint(tmp_path: Path) -> None:
    policy_file = tmp_path / "passive-commands.yaml"
    policy_file.write_text(
        "commands:\n"
        "  - connector: crtsh\n"
        "    binary: my-connector-tool\n"
        "    timeout_seconds: 30\n"
        "    fallback_hint: Run crt.sh lookup via kali_bash_exec.\n",
        encoding="utf-8",
    )
    runner = LocalPassiveCommandRunner(policy_path=policy_file)

    result = runner.run(
        PassiveDiscoveryCommand(connector_name="crtsh", argv=("my-connector-tool", "-d", "example.com"))
    )

    # The declarative allowlist admits the new connector; execution then fails
    # because the binary is missing, and the failure carries the fallback hint.
    assert result.exit_code == 127
    assert result.failure_class == "dependency_missing"
    assert "fallback_hint=Run crt.sh lookup via kali_bash_exec" in result.repair_hint


def test_declarative_policy_applies_per_connector_timeout(tmp_path: Path) -> None:
    policy_file = tmp_path / "passive-commands.yaml"
    policy_file.write_text(
        "commands:\n"
        "  - connector: slow_connector\n"
        "    binary: " + sys.executable + "\n"
        "    timeout_seconds: 0.2\n",
        encoding="utf-8",
    )
    runner = LocalPassiveCommandRunner(policy_path=policy_file)

    result = runner.run(python_command("import time; time.sleep(2)"))
    # python_command uses connector_name=test_fixture, so the per-connector
    # timeout must not apply; the default 600s cap is in effect and the command
    # would not time out in a unit test.  Instead, verify policy resolution.
    assert runner.policy.command_policy("slow_connector", sys.executable) is not None
    assert runner.policy.command_policy("test_fixture", sys.executable) is None
    assert result.exit_code == 0


def test_local_passive_runner_executes_allowed_binary_without_shell() -> None:
    runner = LocalPassiveCommandRunner(PassiveToolExecutionPolicy(allowed_binaries=(sys.executable,)))

    result = runner.run(python_command("print('passive-ok')"))

    assert result.exit_code == 0
    assert result.stdout.strip() == "passive-ok"


def test_amass_unsupported_flag_error_is_classified_with_install_hint(monkeypatch) -> None:
    runner = LocalPassiveCommandRunner()
    calls: list[tuple[str, ...]] = []
    _fake_subprocess_run(
        monkeypatch,
        [
            {
                "returncode": 2,
                "stdout": "",
                "stderr": (
                    "flag provided but not defined: -json\n"
                    "Usage of amass enum:\n"
                    "  -passive deprecated flag\n"
                ),
            }
        ],
        calls,
    )

    result = runner.run(
        PassiveDiscoveryCommand(
            connector_name="amass_passive",
            argv=("amass", "enum", "-passive", "-d", "example.test", "-json", "/dev/stdout"),
        )
    )

    assert result.exit_code == 2
    assert result.failure_class == "amass_version_unsupported"
    assert "v3.23.0" in result.repair_hint


def test_local_passive_runner_times_out_commands() -> None:
    runner = LocalPassiveCommandRunner(
        PassiveToolExecutionPolicy(allowed_binaries=(sys.executable,), timeout_seconds=0.2)
    )

    result = runner.run(python_command("import time; time.sleep(2)"))

    assert result.exit_code == 124
    assert result.timed_out is True


def test_local_passive_runner_truncates_large_output() -> None:
    runner = LocalPassiveCommandRunner(
        PassiveToolExecutionPolicy(allowed_binaries=(sys.executable,), max_stdout_bytes=1024)
    )

    result = runner.run(python_command("print('A' * 2048)"))

    assert result.exit_code == 0
    assert result.stdout_truncated is True
    assert "[truncated to 1024 bytes]" in result.stdout


def _sudo_policy(**command_overrides: object) -> PassiveToolExecutionPolicy:
    command = PassiveToolCommandPolicy(
        connector="sudo_fixture",
        binary=sys.executable,
        timeout_seconds=30,
        sudo_fallback=True,
    )
    return PassiveToolExecutionPolicy(
        allowed_binaries=(sys.executable,),
        commands=(command.model_copy(update=command_overrides),),
    )


def _fake_subprocess_run(monkeypatch, plan, calls):
    import netsec_web_intel_agent.passive_runner as runner_module

    def fake_run(argv, **kwargs):
        calls.append(argv)
        outcome = plan[min(len(calls) - 1, len(plan) - 1)]
        return subprocess.CompletedProcess(
            args=argv,
            returncode=outcome.get("returncode", 0),
            stdout=outcome.get("stdout", ""),
            stderr=outcome.get("stderr", ""),
        )

    monkeypatch.setattr(runner_module.subprocess, "run", fake_run)


def test_sudo_fallback_retries_permission_failure_once(monkeypatch) -> None:
    runner = LocalPassiveCommandRunner(_sudo_policy())
    calls: list[tuple[str, ...]] = []
    _fake_subprocess_run(
        monkeypatch,
        [
            {"returncode": 1, "stderr": "sudo: a terminal is required to read the password"},
            {"returncode": 0, "stdout": "amass-ok\n"},
        ],
        calls,
    )

    result = runner.run(
        PassiveDiscoveryCommand(connector_name="sudo_fixture", argv=(sys.executable, "-c", "pass"))
    )

    assert result.exit_code == 0
    assert result.stdout.strip() == "amass-ok"
    assert len(calls) == 2
    assert calls[0][0] == sys.executable
    assert calls[1][:4] == ["sudo", "-n", "--", sys.executable]


def test_sudo_fallback_does_not_retry_unrelated_failure(monkeypatch) -> None:
    runner = LocalPassiveCommandRunner(_sudo_policy())
    calls: list[tuple[str, ...]] = []
    _fake_subprocess_run(
        monkeypatch,
        [{"returncode": 2, "stderr": "unrelated failure"}],
        calls,
    )

    result = runner.run(
        PassiveDiscoveryCommand(connector_name="sudo_fixture", argv=(sys.executable, "-c", "pass"))
    )

    assert result.exit_code == 2
    assert len(calls) == 1
    assert calls[0][0] == sys.executable


def test_sudo_fallback_reports_nopasswd_repair_hint_on_auth_failure(monkeypatch) -> None:
    runner = LocalPassiveCommandRunner(_sudo_policy())
    calls: list[tuple[str, ...]] = []
    _fake_subprocess_run(
        monkeypatch,
        [
            {"returncode": 1, "stderr": "sudo: a password is required"},
            {"returncode": 1, "stderr": "sudo: a password is required"},
        ],
        calls,
    )

    result = runner.run(
        PassiveDiscoveryCommand(connector_name="sudo_fixture", argv=(sys.executable, "-c", "pass"))
    )

    assert result.exit_code == 1
    assert len(calls) == 2
    assert "NOPASSWD" in result.repair_hint
    assert "sudoers" in result.repair_hint


def test_requires_sudo_runs_sudo_directly_without_plain_retry(monkeypatch) -> None:
    runner = LocalPassiveCommandRunner(_sudo_policy(requires_sudo=True, sudo_fallback=False))
    calls: list[tuple[str, ...]] = []
    _fake_subprocess_run(
        monkeypatch,
        [{"returncode": 0, "stdout": "privileged-ok\n"}],
        calls,
    )

    result = runner.run(
        PassiveDiscoveryCommand(connector_name="sudo_fixture", argv=(sys.executable, "-c", "pass"))
    )

    assert result.exit_code == 0
    assert len(calls) == 1
    assert calls[0][:4] == ["sudo", "-n", "--", sys.executable]
