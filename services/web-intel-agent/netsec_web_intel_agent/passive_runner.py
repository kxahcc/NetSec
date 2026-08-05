from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .passive_discovery import PassiveDiscoveryCommand, PassiveDiscoveryCommandResult


_AMASS_UNSUPPORTED_MISMATCH_MARKERS = (
    "flag provided but not defined: -json",
    "unknown flag: -json",
    "subcommand provided but not defined",
    "unknown command",
    "usage: amass",
    "usage of amass",
    "amass [assoc|engine|enum|subs|track|viz]",
)


def _looks_like_amass_unsupported_mismatch(*texts: str) -> bool:
    """Detect amass v4/v5 help/usage output that a v3-only adapter cannot consume.

    Amass v4 and v5 removed the ``-json`` output flag, so the v3 command
    (``amass enum -passive -d <domain> -json /dev/stdout``) fails on them with
    usage/flag text instead of JSONL.  The runner classifies this explicitly
    so the repair hint tells operators to install v3.23.0 rather than
    repeatedly reporting generic tool misuse.
    """

    lowered = " ".join(text or "" for text in texts).lower()
    return any(marker in lowered for marker in _AMASS_UNSUPPORTED_MISMATCH_MARKERS)


_AMASS_UNSUPPORTED_REPAIR_HINT = (
    "amass v4/v5 removed the -json output flag and no longer export standalone "
    "JSONL results; install OWASP Amass v3.23.0 "
    "(go install github.com/owasp-amass/amass/v3/cmd/amass@v3.23.0 and place the "
    "binary on PATH) or rely on subfinder_passive as the primary passive source."
)


class PassiveToolCommandPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    connector: str = Field(min_length=1)
    binary: str = Field(min_length=1)
    timeout_seconds: float | None = Field(default=None, gt=0)
    fallback_hint: str = ""
    # Run the command through `sudo -n --` directly (requires a NOPASSWD
    # sudoers entry for the exact binary).
    requires_sudo: bool = False
    # When a plain run fails with a permission error, retry once through
    # `sudo -n --`; without NOPASSWD the retry fails fast and the repair hint
    # explains how to configure it.
    sudo_fallback: bool = False


class PassiveToolExecutionPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    # dig is used by the deterministic DNS resolution pass to resolve
    # discovered hostnames into A/AAAA/CNAME assets and relationships.
    allowed_binaries: tuple[str, ...] = ("subfinder", "amass", "dig")
    timeout_seconds: float = Field(default=600.0, gt=0)
    max_stdout_bytes: int = Field(default=2_000_000, ge=1024)
    max_stderr_bytes: int = Field(default=200_000, ge=1024)
    commands: tuple[PassiveToolCommandPolicy, ...] = Field(default_factory=tuple)

    @classmethod
    def from_yaml(cls, path: str | Path) -> "PassiveToolExecutionPolicy":
        """Load a declarative passive-command policy.

        The YAML extends (never shrinks) the hardened defaults: new connectors
        can be added without touching code, while every command still runs
        without a shell and stays bounded by timeout/output limits.
        """

        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        commands = tuple(
            PassiveToolCommandPolicy.model_validate(item)
            for item in (data.get("commands") or ())
            if isinstance(item, dict)
        )
        base = cls()
        return cls(
            allowed_binaries=tuple(
                dict.fromkeys((*base.allowed_binaries, *(cmd.binary for cmd in commands)))
            ),
            timeout_seconds=base.timeout_seconds,
            max_stdout_bytes=base.max_stdout_bytes,
            max_stderr_bytes=base.max_stderr_bytes,
            commands=commands,
        )

    def command_policy(
        self,
        connector_name: str,
        binary: str,
    ) -> PassiveToolCommandPolicy | None:
        for command in self.commands:
            if command.connector == connector_name and Path(command.binary).name == Path(binary).name:
                return command
        return None


class PassiveToolAvailability(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    binary: str
    available: bool
    resolved_path: str | None = None


class LocalPassiveCommandRunner:
    """Local subprocess runner for passive OSINT tools.

    The runner never invokes a shell, enforces a binary allowlist, applies a timeout,
    and truncates captured output before it enters the Agent state.
    """

    def __init__(
        self,
        policy: PassiveToolExecutionPolicy | None = None,
        *,
        policy_path: str | Path | None = None,
    ) -> None:
        if policy is not None:
            self.policy = policy
        elif policy_path is not None:
            self.policy = PassiveToolExecutionPolicy.from_yaml(policy_path)
        else:
            default_path = Path("configs/passive-commands.yaml")
            if default_path.is_file():
                self.policy = PassiveToolExecutionPolicy.from_yaml(default_path)
            else:
                self.policy = PassiveToolExecutionPolicy()

    def run(self, command: PassiveDiscoveryCommand) -> PassiveDiscoveryCommandResult:
        if not command.passive_only:
            return PassiveDiscoveryCommandResult(
                command=command,
                exit_code=126,
                stderr="command is not marked passive_only",
                failure_class="passive_only_required",
                repair_hint=(
                    "Mark the command passive_only or move it to the LLM-driven "
                    "policy-governed shell (kali_bash_exec/target_shell_command)."
                ),
            )
        command_policy = self.policy.command_policy(command.connector_name, command.argv[0])
        if not self._is_allowed(command.argv[0]):
            return PassiveDiscoveryCommandResult(
                command=command,
                exit_code=126,
                stderr=f"binary {command.argv[0]!r} is not allowed for passive discovery",
                failure_class="binary_not_allowed",
                repair_hint=(
                    f"binary {command.argv[0]!r} is outside the deterministic passive "
                    f"allowlist; add it to configs/passive-commands.yaml under connector "
                    f"{command.connector_name!r} after review, or "
                    "let the Supervisor run the equivalent command via kali_bash_exec "
                    "inside the authorized scope."
                    + (f" [fallback_hint={command_policy.fallback_hint}]" if command_policy and command_policy.fallback_hint else "")
                ),
            )
        timeout_seconds = (
            command_policy.timeout_seconds
            if command_policy is not None and command_policy.timeout_seconds is not None
            else self.policy.timeout_seconds
        )
        use_sudo = bool(command_policy and command_policy.requires_sudo)
        result = self._run_argv(
            command,
            argv=_sudo_argv(command.argv, use_sudo=use_sudo),
            timeout_seconds=timeout_seconds,
            policy_hint=(
                f"[fallback_hint={command_policy.fallback_hint}]"
                if command_policy and command_policy.fallback_hint
                else ""
            ),
        )
        if command.connector_name == "amass_passive" and _looks_like_amass_unsupported_mismatch(
            result.stdout, result.stderr
        ):
            result = result.model_copy(
                update={
                    "failure_class": "amass_version_unsupported",
                    "repair_hint": _AMASS_UNSUPPORTED_REPAIR_HINT,
                }
            )
        if (
            result.exit_code != 0
            and command_policy is not None
            and command_policy.sudo_fallback
            and not use_sudo
            and _looks_like_permission_failure(result)
        ):
            result = self._run_argv(
                command,
                argv=_sudo_argv(command.argv, use_sudo=True),
                timeout_seconds=timeout_seconds,
                policy_hint=(
                    f"[fallback_hint={command_policy.fallback_hint}]"
                    if command_policy.fallback_hint
                    else ""
                ),
            )
            if result.exit_code != 0 and _looks_like_sudo_auth_failure(result):
                result = result.model_copy(
                    update={
                        "repair_hint": (
                            "The command also failed through `sudo -n` because no password-less "
                            "sudo entry is configured. Add a NOPASSWD sudoers rule for the exact "
                            "binary (see the deployment guide), or let the Supervisor run it "
                            "manually via kali_bash_exec after granting access. "
                            + result.repair_hint
                        )
                    }
                )
        return result

    def _run_argv(
        self,
        command: PassiveDiscoveryCommand,
        *,
        argv: tuple[str, ...],
        timeout_seconds: float,
        policy_hint: str,
    ) -> PassiveDiscoveryCommandResult:
        try:
            completed = subprocess.run(
                list(argv),
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
        except FileNotFoundError:
            return PassiveDiscoveryCommandResult(
                command=command,
                exit_code=127,
                stderr=f"binary {argv[0]!r} was not found",
                failure_class="dependency_missing",
                repair_hint=(
                    f"binary {argv[0]!r} is not installed; install it or use an "
                    "available fallback connector, or let the Supervisor run the "
                    "equivalent via kali_bash_exec."
                    + policy_hint
                ),
            )
        except subprocess.TimeoutExpired as exc:
            stdout = _coerce_output(exc.stdout)
            stderr = _coerce_output(exc.stderr)
            return PassiveDiscoveryCommandResult(
                command=command,
                exit_code=124,
                stdout=_truncate_text(stdout, self.policy.max_stdout_bytes),
                stderr=_truncate_text(stderr or "command timed out", self.policy.max_stderr_bytes),
                timed_out=True,
                stdout_truncated=_is_truncated(stdout, self.policy.max_stdout_bytes),
                stderr_truncated=_is_truncated(stderr or "command timed out", self.policy.max_stderr_bytes),
                failure_class="command_timed_out",
                repair_hint=(
                    f"{argv[0]!r} exceeded {timeout_seconds:.0f}s; "
                    "raise the passive timeout or let the Supervisor run it in the "
                    "background via kali_bash_exec and poll with kali_bash_status."
                    + policy_hint
                ),
            )
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        return PassiveDiscoveryCommandResult(
            command=command,
            exit_code=completed.returncode,
            stdout=_truncate_text(stdout, self.policy.max_stdout_bytes),
            stderr=_truncate_text(stderr, self.policy.max_stderr_bytes),
            stdout_truncated=_is_truncated(stdout, self.policy.max_stdout_bytes),
            stderr_truncated=_is_truncated(stderr, self.policy.max_stderr_bytes),
        )

    def inspect_tools(self) -> tuple[PassiveToolAvailability, ...]:
        binaries = tuple(
            dict.fromkeys((*self.policy.allowed_binaries, *(cmd.binary for cmd in self.policy.commands)))
        )
        return tuple(
            PassiveToolAvailability(
                binary=binary,
                available=(resolved := shutil.which(binary)) is not None,
                resolved_path=resolved,
            )
            for binary in binaries
        )

    def _is_allowed(self, binary: str) -> bool:
        requested = {binary, Path(binary).name}
        allowed = set(self.policy.allowed_binaries) | {
            command.binary for command in self.policy.commands
        }
        return bool(requested & allowed)


def _truncate_text(value: str, max_bytes: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value
    truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return f"{truncated}\n[truncated to {max_bytes} bytes]"


def _is_truncated(value: str, max_bytes: int) -> bool:
    return len(value.encode("utf-8")) > max_bytes


def _coerce_output(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _sudo_argv(argv: tuple[str, ...], *, use_sudo: bool) -> tuple[str, ...]:
    if not use_sudo or not argv:
        return argv
    return ("sudo", "-n", "--", *argv)


def _looks_like_permission_failure(result: PassiveDiscoveryCommandResult) -> bool:
    stderr = (result.stderr or "").lower()
    return bool(
        result.exit_code != 0
        and any(
            marker in stderr
            for marker in (
                "permission denied",
                "operation not permitted",
                "password required",
                "a terminal is required",
                "a password is required",
                "sudo: ",
            )
        )
    )


def _looks_like_sudo_auth_failure(result: PassiveDiscoveryCommandResult) -> bool:
    stderr = (result.stderr or "").lower()
    return bool(
        result.exit_code != 0
        and any(
            marker in stderr
            for marker in (
                "a terminal is required",
                "no askpass program",
                "a password is required",
                "incorrect password",
                "no password was provided",
            )
        )
    )
