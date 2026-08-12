from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from typing import Any


SANDBOX_MODE_ENV = "NETSEC_TOOL_SANDBOX"
DEFAULT_SANDBOX_IMAGE = "debian:stable-slim"
SANDBOXABLE_TOOL_IDS = frozenset(
    {"local_shell_command", "target_shell_command", "python_probe_runner", "kali_bash_exec"}
)


@dataclass(frozen=True)
class SandboxPlan:
    mode: str
    argv: tuple[str, ...]
    warnings: tuple[str, ...] = ()


def sandbox_mode() -> str:
    # Opt-in: unset means local execution (logical gates only). Operators who
    # want the OS boundary set NETSEC_TOOL_SANDBOX=docker|auto.
    return os.environ.get(SANDBOX_MODE_ENV, "off").strip().lower()


def docker_available() -> bool:
    return shutil.which("docker") is not None


def should_sandbox(tool: Any) -> bool:
    risk = str(getattr(tool, "risk_level", "") or "").lower()
    return risk in {"high", "critical"} or bool(getattr(tool, "requires_policy_decision", False)) or bool(
        getattr(tool, "requires_human_gate", False)
    )


def resolve_sandbox_plan(
    tool: Any,
    argv: list[str],
    *,
    workdir: str | None = None,
) -> SandboxPlan:
    """Resolve an OS-level execution boundary for high-risk tools (G47).

    With ``NETSEC_TOOL_SANDBOX=auto|docker`` and a local Docker daemon, the
    command runs inside a container with ``--network none``, a read-only
    rootfs and a tmpfs ``/tmp``; the working directory is mounted read-write
    so evidence artifacts still land in the run directory. Without a backend,
    the tool runs locally with a recorded warning (logical gates remain).
    """

    if str(getattr(tool, "id", "")) not in SANDBOXABLE_TOOL_IDS:
        return SandboxPlan("local", tuple(argv))
    if not should_sandbox(tool):
        return SandboxPlan("local", tuple(argv))
    mode = sandbox_mode()
    if mode in {"auto", "docker"} and docker_available():
        work = workdir or os.getcwd()
        docker_argv = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp",
            "-w",
            "/work",
            "-v",
            f"{work}:/work",
            DEFAULT_SANDBOX_IMAGE,
            *argv,
        ]
        return SandboxPlan(
            "docker",
            tuple(docker_argv),
            (
                "Sandboxed with Docker (network none, read-only rootfs, tmpfs /tmp); "
                "the working directory is mounted so evidence artifacts persist.",
            ),
        )
    return SandboxPlan(
        "local",
        tuple(argv),
        (
            f"OS-level sandbox requested but no backend is available "
            f"(NETSEC_TOOL_SANDBOX={mode or 'auto'}); running locally with logical gates only.",
        ),
    )
