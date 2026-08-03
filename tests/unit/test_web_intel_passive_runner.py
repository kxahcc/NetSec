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
