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
    delegation_port: Any = None


def default_capability_packs() -> tuple[str, ...]:
    from .runtime_v3_environment import load_runtime_capability_defaults

    return load_runtime_capability_defaults()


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
        network_policy="operator_trusted",
        filesystem_policy="run_workspace",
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
    # Missing MCP annotations are unknown, not read-only. Treating unknown
    # tools as read-only let medium/low-risk connectors bypass approval,
    # mutation tracking and cleanup. Only an explicit readOnlyHint may downgrade
    # an MCP call to read-only.
    del connector
    return EffectClass.EXTERNAL_SIDE_EFFECT


def authorize_adapter_scope(
    task: TaskSpec,
    scope_targets: tuple[str, ...],
    *,
    evaluator: Any | None,
) -> None:
    scope = ScopeEnvelope(scope_targets)
    required = (task.target,) if task.target else ()
    denied = [target for target in required if not scope.authorize(target).allowed]
    if denied:
        raise ValueError(
            "adapter target is outside authorized engagement scope: "
            + ",".join(denied)
        )
    if evaluator is None:
        return
    evaluator_scope = ScopeEnvelope(
        tuple(str(item) for item in getattr(evaluator, "scope_targets", ()) if item)
    )
    submission = getattr(evaluator, "submission", None)
    oracle = getattr(evaluator, "oracle", None)
    evaluator_targets = tuple(
        item
        for item in (
            str(getattr(submission, "url", "") or ""),
            str(getattr(oracle, "url", "") or ""),
        )
        if item
    )
    denied_control = [
        target
        for target in evaluator_targets
        if not evaluator_scope.authorize(target).allowed
    ]
    if denied_control:
        raise ValueError(
            "adapter evaluator endpoint is outside its declared control scope: "
            + ",".join(denied_control)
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
    from netsec_agent_framework.runtime_v3.action_contract import (
        validate_action_registry,
    )

    validate_action_registry()

