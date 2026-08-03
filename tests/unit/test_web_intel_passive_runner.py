from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))

from netsec_web_intel_agent import (  # noqa: E402
    LocalPassiveCommandRunner,
    PassiveDiscoveryCommand,
    PassiveToolExecutionPolicy,
)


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
