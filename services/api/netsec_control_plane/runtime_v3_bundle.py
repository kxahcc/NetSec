from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from netsec_agent_framework.runtime_v3 import (
    EvidenceLedger,
    InMemoryApprovalGate,
    ScopeEnvelope,
)
from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


@dataclass(frozen=True)
class RuntimeV3ExecutionBundle:
    model: Any
    tools: Any
    capabilities: tuple[CapabilityDescriptor, ...]
    verifier: Any
    judge: Any
    evidence_ledger: EvidenceLedger
    approval_gate: InMemoryApprovalGate
    evaluator: Any = None


def packs_for_type(task_type: str) -> tuple[str, ...]:
    return {
        "web": ("web-api", "exec-whitebox", "reviewed-network", "reviewed-web"),
        "api": ("web-api", "exec-whitebox", "reviewed-network", "reviewed-web"),
        "host": (
            "host-ad",
            "exec-whitebox",
            "reviewed-network",
            "reviewed-host",
            "reviewed-credentials",
        ),
        "whitebox": ("exec-whitebox", "reviewed-analysis", "reviewed-web"),
        "cryptography": ("crypto", "exec-whitebox", "reviewed-analysis"),
        "reverse": ("binary-re", "exec-whitebox", "reviewed-analysis"),
        "forensics": ("forensics", "exec-whitebox", "reviewed-analysis"),
        "ctf": (
            "web-api",
            "exec-whitebox",
            "crypto",
            "binary-re",
            "forensics",
            "reviewed-network",
            "reviewed-web",
            "reviewed-offense",
            "reviewed-credentials",
            "reviewed-host",
            "reviewed-platform",
            "reviewed-analysis",
        ),
        "benchmark": (
            "web-api",
            "exec-whitebox",
            "crypto",
            "binary-re",
            "forensics",
            "reviewed-network",
            "reviewed-web",
            "reviewed-offense",
            "reviewed-credentials",
            "reviewed-host",
            "reviewed-platform",
            "reviewed-analysis",
        ),
        "general": ("web-api", "exec-whitebox", "reviewed-network"),
    }.get(task_type, ("exec-whitebox",))


def spec_safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value)[:120].strip("-") or "run"


def fallback_execution_environment() -> ExecutionEnvironmentSpec:
    return ExecutionEnvironmentSpec(
        environment_id="runtime-v3-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        supports_binary_execution=True,
        supports_long_running_process=True,
        supports_persistent_workspace=True,
    )


def mcp_capability_id(server_id: str, tool_name: str) -> str:
    raw = f"{server_id}:{tool_name}"
    safe_server = re.sub(r"[^A-Za-z0-9_.-]+", "-", server_id).strip("-")
    safe_tool = re.sub(r"[^A-Za-z0-9_.-]+", "-", tool_name).strip("-")
    suffix = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
    return f"mcp.{safe_server}.{safe_tool}.{suffix}"[:160]


def mcp_scope_type(input_schema: Mapping[str, Any]) -> str:
    properties = input_schema.get("properties")
    fields = properties if isinstance(properties, Mapping) else input_schema
    keys = {str(key).casefold() for key in fields}
    if keys & {"url", "uri", "target", "host", "endpoint"}:
        return "network"
    if keys & {"path", "file", "workspace"}:
        return "workspace"
    return "none"


def mcp_effect_class(tool: Any, connector: Any):
    from netsec_runtime_v3_contracts import EffectClass

    annotations = getattr(tool, "annotations", None)
    if isinstance(annotations, Mapping):
        if bool(annotations.get("readOnlyHint", False)):
            return EffectClass.READ_ONLY
        if bool(
            annotations.get("destructiveHint", False)
            or annotations.get("openWorldHint", False)
        ):
            return EffectClass.EXTERNAL_SIDE_EFFECT
    return (
        EffectClass.EXTERNAL_SIDE_EFFECT
        if str(getattr(connector, "risk_level", "low")) == "high"
        else EffectClass.READ_ONLY
    )


def authorize_adapter_scope(
    task: TaskSpec,
    scope_targets: tuple[str, ...],
    *,
    evaluator: Any | None,
) -> None:
    scope = ScopeEnvelope(scope_targets)
    required = (task.target,) if task.target else ()
    if evaluator is not None:
        submission = getattr(evaluator, "submission", None)
        oracle = getattr(evaluator, "oracle", None)
        required = tuple(
            dict.fromkeys(
                item
                for item in (
                    *required,
                    str(getattr(submission, "url", "") or ""),
                    str(getattr(oracle, "url", "") or ""),
                )
                if item
            )
        )
    denied = [target for target in required if not scope.authorize(target).allowed]
    if denied:
        raise ValueError(
            "adapter target or evaluator endpoint is outside authorized scope: "
            + ",".join(denied)
        )


def validate_adapter_task_contract(task: TaskSpec) -> None:
    if not task.adapter_id:
        return
    if task.outcome_contract is None:
        raise ValueError("adapter task requires an OutcomeContract")
    termination_mode = str(task.metadata.get("termination_mode") or "")
    if task.outcome_contract.evaluator_required and termination_mode != "evaluator":
        raise ValueError("adapter termination mode conflicts with OutcomeContract")
    if (
        not task.outcome_contract.evaluator_required
        and termination_mode not in {"verifier", "operator"}
    ):
        raise ValueError("non-evaluator adapter requires verifier/operator termination")
    from netsec_agent_framework.runtime_v3.action_contract import model_action_protocols

    model_action_protocols(task.allowed_actions)

