from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from agent.runtime import (
    EvidenceLedger,
    InMemoryApprovalGate,
    ScopeEnvelope,
)
from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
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
    execution_budget: Any = None
    workspace_sync: Any = None
    workspace_live_sync: Any = None


def default_capability_packs() -> tuple[str, ...]:
    from .runtime_v3_defaults import load_runtime_capability_defaults

    return load_runtime_capability_defaults()


def spec_safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value)[:120].strip("-") or "run"


def mcp_capability_id(server_id: str, tool_name: str) -> str:
    raw = f"{server_id}:{tool_name}"
    safe_server = re.sub(r"[^A-Za-z0-9_.-]+", "-", server_id).strip("-")
    safe_tool = re.sub(r"[^A-Za-z0-9_.-]+", "-", tool_name).strip("-")
    suffix = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
    return f"mcp.{safe_server}.{safe_tool}.{suffix}"[:160]


def mcp_scope_type(input_schema: Mapping[str, Any]) -> str:
    keys = set(_mcp_input_fields(input_schema))
    if keys & {"url", "uri", "target", "host", "endpoint"}:
        return "network"
    if keys & {"path", "file", "workspace"}:
        return "workspace"
    return "none"


def _mcp_input_fields(input_schema: Mapping[str, Any]) -> dict[str, str]:
    properties = input_schema.get("properties")
    fields = properties if isinstance(properties, Mapping) else input_schema
    return {
        str(key).casefold(): str(key)
        for key in fields
        if isinstance(key, str) and key
    }


def mcp_target_argument(input_schema: Mapping[str, Any]) -> str:
    """Bind one unambiguous top-level target field for MCP Scope checks."""

    fields = _mcp_input_fields(input_schema)
    network = bool(fields.keys() & {"target", "url", "uri", "endpoint", "host"})
    workspace = bool(fields.keys() & {"path", "file", "workspace"})
    if network == workspace:
        return ""
    ordered_keys = (
        ("target", "url", "uri", "endpoint", "host")
        if network
        else ("path", "file", "workspace")
    )
    names = [fields[key] for key in ordered_keys if key in fields]
    required_raw = input_schema.get("required")
    required = {
        str(item).casefold()
        for item in required_raw
        if isinstance(item, str)
    } if isinstance(required_raw, (list, tuple)) else set()
    required_names = [name for name in names if name.casefold() in required]
    if len(required_names) == 1:
        return required_names[0]
    if required_names:
        return ""
    return names[0] if len(names) == 1 else ""


def mcp_effect_class(tool: Any, connector: Any):
    from netsec_runtime_v3_contracts import EffectClass

    annotations = getattr(tool, "annotations", None)
    if isinstance(annotations, Mapping):
        if (
            annotations.get("readOnlyHint") is True
            and annotations.get("destructiveHint") is not True
        ):
            return EffectClass.READ_ONLY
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
            "adapter target is outside authorized project scope: "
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
    from agent.kernel.action_contract import (
        validate_action_registry,
    )

    validate_action_registry()

