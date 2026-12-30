"""Task-scoped execution boundaries for portable Runtime V3 headless Runs."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from agent.providers.providers import LocalProcessRunner
from agent.runtime import PolicyEngine, ScopeEnvelope
from agent.runtime.task_context_projection import task_scope_values
from netsec_runtime_v3_contracts import TaskSpec


def configure_process_runner(
    process_runner: Any,
    *,
    allowlist: Iterable[object] | None = (),
    api_key_env: object = "",
    env_values: Mapping[str, str] | None = None,
) -> Any:
    raw = (allowlist,) if isinstance(allowlist, str) else (allowlist or ())
    names = tuple(
        dict.fromkeys(
            str(item).strip()
            for item in raw
            if str(item).strip()
        )
    )
    if not names:
        return process_runner
    protected_key = str(api_key_env or "").strip()
    if protected_key and protected_key in names:
        raise ValueError("tool_env_allowlist must not include the provider api_key_env")
    if process_runner is None:
        return LocalProcessRunner(
            env_allowlist=names,
            env_values=env_values,
        )
    if isinstance(process_runner, LocalProcessRunner):
        return LocalProcessRunner(
            timeout_seconds=process_runner.timeout_seconds,
            output_limit=process_runner.output_limit,
            env_allowlist=names,
            env_values=env_values,
        )
    raise ValueError("tool_env_allowlist is only supported for local process execution")


def build_policy(task: TaskSpec, workspace: Path) -> PolicyEngine:
    return PolicyEngine(
        scope=ScopeEnvelope(
            task_scope_values(task, "scope_targets", fallback=task.target)
        ),
        resource_scopes=task.resource_scope_targets,
        workspace=workspace,
    )
