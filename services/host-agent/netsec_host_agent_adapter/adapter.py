from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import PentestHandoff, require_handoff_target_approved


class V1RunInvocation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    handoff_id: str = Field(min_length=1)
    target: str = Field(min_length=1)
    mode: str = Field(min_length=1)
    run_namespace: str = Field(min_length=1)
    evidence_namespace: str = Field(min_length=1)
    command: tuple[str, ...]
    handoff_context: dict[str, Any]
    agent_context_file: str | None = None
    agent_context_fingerprint: str | None = None


def select_v1_direct_target(handoff: PentestHandoff) -> str:
    target = handoff.target
    if target.ip:
        return target.ip
    if target.host:
        return target.host
    if target.url:
        parsed = urlparse(target.url)
        if parsed.hostname:
            return parsed.hostname
        return target.url
    raise ValueError("PentestHandoff target must include ip, host, or url")


def build_v1_run_invocation(
    handoff: PentestHandoff,
    *,
    config_path: str = "configs/runtime.example.yaml",
    tools_path: str = "configs/tools.example.yaml",
    execute: bool = False,
    confirmed: bool = False,
    max_steps: int | None = None,
    planner: str = "deepseek",
    provider: str | None = None,
    backend: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_path: str | None = None,
    auth_env: str | None = None,
    agent_context_file: str | None = None,
    agent_context_fingerprint: str | None = None,
    live: bool = False,
    rich: bool = False,
) -> V1RunInvocation:
    require_handoff_target_approved(handoff)
    target = select_v1_direct_target(handoff)
    command = [
        "python",
        "-m",
        "agent",
        "--config",
        config_path,
        "--tools",
        tools_path,
        "run",
        "--target",
        target,
        "--mode",
        handoff.risk_mode.value,
        "--planner",
        planner,
    ]
    if provider:
        command.extend(["--provider", provider])
    if backend:
        command.extend(["--backend", backend])
    if model:
        command.extend(["--model", model])
    if base_url:
        command.extend(["--base-url", base_url])
    if api_path:
        command.extend(["--api-path", api_path])
    if auth_env:
        command.extend(["--auth-env", auth_env])
    if execute:
        command.append("--execute")
    if confirmed:
        command.append("--confirmed")
    if max_steps is not None:
        command.extend(["--max-steps", str(max_steps)])
    focus = _attack_surface_focus(handoff)
    if focus:
        command.extend(["--attack-surface-focus", focus])
    if agent_context_file:
        command.extend(["--agent-context-file", agent_context_file])
    if live:
        command.append("--live")
    if rich:
        command.append("--rich")

    resolved_agent_context_file = _extract_option(command, "--agent-context-file") or agent_context_file
    return V1RunInvocation(
        handoff_id=handoff.handoff_id,
        target=target,
        mode=handoff.risk_mode.value,
        run_namespace=handoff.run_isolation.run_namespace,
        evidence_namespace=handoff.run_isolation.evidence_namespace,
        command=tuple(command),
        handoff_context={
            "schema_version": handoff.schema_version,
            "handoff_id": handoff.handoff_id,
            "source_package_id": handoff.source_package_id,
            "approved_asset_ids": list(handoff.approved_asset_ids),
            "scope_snapshot_id": handoff.scope_snapshot.snapshot_id,
            "target": handoff.target.model_dump(mode="json"),
            "service_findings": list(handoff.service_findings),
            "hypotheses": [item.model_dump(mode="json") for item in handoff.hypotheses],
            "evidence_refs": [item.model_dump(mode="json") for item in handoff.evidence_refs],
            "skill_refs": list(handoff.skill_refs),
            "run_isolation": handoff.run_isolation.model_dump(mode="json"),
            "agent_context": {
                "file": resolved_agent_context_file or "",
                "fingerprint": agent_context_fingerprint or "",
                "schema_version": "netsec.agent_context/1" if resolved_agent_context_file else "",
            },
        },
        agent_context_file=resolved_agent_context_file,
        agent_context_fingerprint=agent_context_fingerprint,
    )


def build_v1_resume_invocation(
    handoff: PentestHandoff,
    *,
    checkpoint: str | None = None,
    base_command: tuple[str, ...] = (),
    config_path: str = "configs/runtime.example.yaml",
    tools_path: str = "configs/tools.example.yaml",
    max_steps: int | None = None,
    planner: str = "deepseek",
    provider: str | None = None,
    backend: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_path: str | None = None,
    auth_env: str | None = None,
    agent_context_file: str | None = None,
    agent_context_fingerprint: str | None = None,
    live: bool = False,
    rich: bool = False,
) -> V1RunInvocation:
    """Build a V1 `agent runs resume` command while preserving prepared-run context.

    When `base_command` comes from an existing V2 Host run, the adapter rewrites the
    original `agent run --target ...` command into `agent runs resume <run_id>` and
    keeps compatible model/runtime flags. This keeps Web-configured providers and
    operator choices intact across recovery preparation.
    """

    require_handoff_target_approved(handoff)
    target = select_v1_direct_target(handoff)
    run_id = handoff.run_isolation.run_namespace
    command = _resume_command_from_base(base_command, run_id=run_id, checkpoint=checkpoint)
    if not command:
        command = _default_resume_command(
            run_id=run_id,
            checkpoint=checkpoint,
            config_path=config_path,
            tools_path=tools_path,
            mode=handoff.risk_mode.value,
            planner=planner,
            provider=provider,
            backend=backend,
            model=model,
            base_url=base_url,
            api_path=api_path,
            auth_env=auth_env,
            agent_context_file=agent_context_file,
            max_steps=max_steps,
            live=live,
            rich=rich,
        )

    resolved_agent_context_file = _extract_option(command, "--agent-context-file") or agent_context_file
    return V1RunInvocation(
        handoff_id=handoff.handoff_id,
        target=target,
        mode=handoff.risk_mode.value,
        run_namespace=run_id,
        evidence_namespace=handoff.run_isolation.evidence_namespace,
        command=tuple(command),
        handoff_context={
            "schema_version": handoff.schema_version,
            "handoff_id": handoff.handoff_id,
            "source_package_id": handoff.source_package_id,
            "approved_asset_ids": list(handoff.approved_asset_ids),
            "scope_snapshot_id": handoff.scope_snapshot.snapshot_id,
            "target": handoff.target.model_dump(mode="json"),
            "resume": {
                "run_id": run_id,
                "checkpoint": checkpoint or "latest",
            },
            "service_findings": list(handoff.service_findings),
            "hypotheses": [item.model_dump(mode="json") for item in handoff.hypotheses],
            "evidence_refs": [item.model_dump(mode="json") for item in handoff.evidence_refs],
            "skill_refs": list(handoff.skill_refs),
            "run_isolation": handoff.run_isolation.model_dump(mode="json"),
            "agent_context": {
                "file": resolved_agent_context_file or "",
                "fingerprint": agent_context_fingerprint or "",
                "schema_version": "netsec.agent_context/1" if resolved_agent_context_file else "",
            },
        },
        agent_context_file=resolved_agent_context_file,
        agent_context_fingerprint=agent_context_fingerprint,
    )


def _attack_surface_focus(handoff: PentestHandoff) -> str | None:
    if not handoff.hypotheses:
        return None
    first = handoff.hypotheses[0]
    parts = [handoff.target.service or "", f"tcp:{handoff.target.port}" if handoff.target.port else "", first.category, first.title]
    compact = " / ".join(part for part in parts if part)
    return compact[:240] or None


def _resume_command_from_base(
    base_command: tuple[str, ...],
    *,
    run_id: str,
    checkpoint: str | None,
) -> list[str]:
    command = [part for part in base_command if str(part).strip()]
    if not command:
        return []

    if "runs" in command and "resume" in command:
        runs_index = command.index("runs")
        resume_index = command.index("resume", runs_index + 1)
        prefix = command[:runs_index]
        suffix_start = min(len(command), resume_index + 2)
        suffix = _remove_resume_checkpoint(command[suffix_start:])
        return _insert_checkpoint([*prefix, "runs", "resume", run_id], checkpoint) + suffix

    if "run" not in command:
        return []

    run_index = command.index("run")
    prefix = command[:run_index]
    suffix = _strip_run_only_args(command[run_index + 1 :])
    return _insert_checkpoint([*prefix, "runs", "resume", run_id], checkpoint) + suffix


def _default_resume_command(
    *,
    run_id: str,
    checkpoint: str | None,
    config_path: str,
    tools_path: str,
    mode: str,
    planner: str,
    provider: str | None,
    backend: str | None,
    model: str | None,
    base_url: str | None,
    api_path: str | None,
    auth_env: str | None,
    agent_context_file: str | None,
    max_steps: int | None,
    live: bool,
    rich: bool,
) -> list[str]:
    command = [
        "python",
        "-m",
        "agent",
        "--config",
        config_path,
        "--tools",
        tools_path,
        "runs",
        "resume",
        run_id,
    ]
    _insert_checkpoint(command, checkpoint)
    command.extend(["--mode", mode, "--planner", planner])
    if provider:
        command.extend(["--provider", provider])
    if backend:
        command.extend(["--backend", backend])
    if model:
        command.extend(["--model", model])
    if base_url:
        command.extend(["--base-url", base_url])
    if api_path:
        command.extend(["--api-path", api_path])
    if auth_env:
        command.extend(["--auth-env", auth_env])
    if agent_context_file:
        command.extend(["--agent-context-file", agent_context_file])
    if max_steps is not None:
        command.extend(["--max-steps", str(max_steps)])
    if live:
        command.append("--live")
    if rich:
        command.append("--rich")
    return command


def _insert_checkpoint(command: list[str], checkpoint: str | None) -> list[str]:
    if checkpoint:
        command.extend(["--checkpoint", checkpoint])
    return command


def _strip_run_only_args(args: list[str]) -> list[str]:
    one_value_options = {"--target", "--manifest", "--authorized-scope", "--selected-target"}
    flag_options = {"--ask-model", "--interactive-target"}
    stripped: list[str] = []
    index = 0
    while index < len(args):
        item = args[index]
        if item in one_value_options:
            index += 2
            continue
        if item in flag_options:
            index += 1
            continue
        stripped.append(item)
        index += 1
    return stripped


def _extract_option(command: Sequence[str], option: str) -> str | None:
    for index, item in enumerate(command):
        if item == option and index + 1 < len(command):
            return command[index + 1]
    return None


def _remove_resume_checkpoint(args: list[str]) -> list[str]:
    stripped: list[str] = []
    index = 0
    while index < len(args):
        item = args[index]
        if item == "--checkpoint":
            index += 2
            continue
        stripped.append(item)
        index += 1
    return stripped
