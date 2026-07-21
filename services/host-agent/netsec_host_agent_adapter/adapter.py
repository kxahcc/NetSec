from __future__ import annotations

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
    config_path: str = "configs/lab.example.yaml",
    tools_path: str = "configs/tools.example.yaml",
    execute: bool = False,
    confirmed: bool = False,
    max_steps: int | None = None,
    planner: str = "deepseek",
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_path: str | None = None,
    auth_env: str | None = None,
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
    if live:
        command.append("--live")
    if rich:
        command.append("--rich")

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
        },
    )


def _attack_surface_focus(handoff: PentestHandoff) -> str | None:
    if not handoff.hypotheses:
        return None
    first = handoff.hypotheses[0]
    parts = [handoff.target.service or "", f"tcp:{handoff.target.port}" if handoff.target.port else "", first.category, first.title]
    compact = " / ".join(part for part in parts if part)
    return compact[:240] or None
