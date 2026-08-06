from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Any

from agent.core.models import ToolSpec
from agent.core.tool_discovery import compact_tool_inventory
from agent.core.tool_registry import ToolRegistry, is_internal_binary
from agent.core.v2_context import summarize_v2_agent_context
from agent.integrations.mcp import (
    mcp_bootstrap_tools,
    mcp_prompt_descriptors,
    mcp_resource_descriptors,
)


HOST_TOOL_RUNTIME_MANIFEST_SCHEMA = "netsec.host_tool_runtime_manifest/1"


@dataclass(frozen=True)
class HostToolRuntimeManifestConfig:
    phase: str | None = None
    mode: str = ""
    max_tools: int = 24
    include_resources: bool = True
    include_prompts: bool = True
    include_inventory: bool = True
    reason: str = "host tool-runtime manifest build"


@dataclass(frozen=True)
class HostToolRuntimeManifest:
    schema_version: str
    runtime_model: str
    phase: str
    mode: str
    manifest_hash: str
    boundary_policy: dict[str, Any]
    client: dict[str, Any]
    v2_context: dict[str, Any]
    bootstrap_tools: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    registered_native_tools: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    resources: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    prompts: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    native_inventory: dict[str, Any] = field(default_factory=dict)
    llm_usage_contract: tuple[str, ...] = field(default_factory=tuple)
    repair_contract: tuple[str, ...] = field(default_factory=tuple)
    warnings: tuple[str, ...] = field(default_factory=tuple)
    metrics: dict[str, int | str | bool] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "runtime_model": self.runtime_model,
            "phase": self.phase,
            "mode": self.mode,
            "manifest_hash": self.manifest_hash,
            "boundary_policy": self.boundary_policy,
            "client": self.client,
            "v2_context": self.v2_context,
            "bootstrap_tools": list(self.bootstrap_tools),
            "registered_native_tools": list(self.registered_native_tools),
            "resources": list(self.resources),
            "prompts": list(self.prompts),
            "native_inventory": self.native_inventory,
            "llm_usage_contract": list(self.llm_usage_contract),
            "repair_contract": list(self.repair_contract),
            "warnings": list(self.warnings),
            "metrics": self.metrics,
        }


def build_host_tool_runtime_manifest(
    *,
    registry: ToolRegistry,
    config_path: str | Path,
    tools_path: str | Path,
    config: HostToolRuntimeManifestConfig | None = None,
    client_snapshot: dict[str, Any] | None = None,
    v2_agent_context: dict[str, Any] | None = None,
) -> HostToolRuntimeManifest:
    """Build the compact Host-runtime tool manifest shown to the LLM/operator.

    The manifest is intentionally not an execution path. It is a stable,
    auditable description of the Tool Runtime envelope for a Host run: bootstrap
    function tools, native registered adapters, optional external MCP summary
    from the V2 context, deferred resources/prompts, and repair guidance.
    """

    manifest_config = config or HostToolRuntimeManifestConfig()
    phase = str(manifest_config.phase or "")
    max_tools = max(1, int(manifest_config.max_tools or 24))
    bootstrap = tuple(_bootstrap_summary(tool) for tool in mcp_bootstrap_tools())
    native_tools = tuple(
        _registered_tool_summary(tool, phase=phase)
        for tool in registry.list(phase=phase or None, include_hidden=False)[:max_tools]
    )
    resources = (
        tuple(_resource_summary(item) for item in mcp_resource_descriptors(config_path=config_path, tools_path=tools_path))
        if manifest_config.include_resources
        else ()
    )
    prompts = (
        tuple(_prompt_summary(item) for item in mcp_prompt_descriptors(config_path=config_path, tools_path=tools_path))
        if manifest_config.include_prompts
        else ()
    )
    native_inventory = compact_tool_inventory(registry) if manifest_config.include_inventory else {}
    v2_context_summary = _v2_context_manifest_summary(v2_agent_context)
    warnings = _manifest_warnings(native_tools=native_tools, v2_context=v2_context_summary, inventory=native_inventory)
    metrics = {
        "bootstrap_tool_count": len(bootstrap),
        "registered_native_tool_count": len(native_tools),
        "missing_native_tool_count": sum(1 for item in native_tools if item.get("availability") == "missing"),
        "gated_native_tool_count": sum(1 for item in native_tools if item.get("requires_human_gate") or item.get("requires_policy_decision")),
        "resource_count": len(resources),
        "prompt_count": len(prompts),
        "available_unregistered_count": len(native_inventory.get("available_unregistered", ()) or ()),
        "external_mcp_tool_count": int(v2_context_summary.get("external_mcp_tool_count") or 0),
        "has_v2_context": bool(v2_context_summary.get("context_fingerprint")),
        "manifest_reason": manifest_config.reason,
    }
    body = {
        "schema_version": HOST_TOOL_RUNTIME_MANIFEST_SCHEMA,
        "runtime_model": "builtin_function_tools_plus_native_kali_adapters_with_optional_external_mcp_clients",
        "phase": phase,
        "mode": manifest_config.mode,
        "boundary_policy": _boundary_policy(),
        "client": dict(client_snapshot or {}),
        "v2_context": v2_context_summary,
        "bootstrap_tools": list(bootstrap),
        "registered_native_tools": list(native_tools),
        "resources": list(resources),
        "prompts": list(prompts),
        "native_inventory": native_inventory,
        "llm_usage_contract": list(_llm_usage_contract()),
        "repair_contract": list(_repair_contract()),
        "warnings": list(warnings),
        "metrics": metrics,
    }
    manifest_hash = _stable_hash(body)
    return HostToolRuntimeManifest(
        schema_version=HOST_TOOL_RUNTIME_MANIFEST_SCHEMA,
        runtime_model="builtin_function_tools_plus_native_kali_adapters_with_optional_external_mcp_clients",
        phase=phase,
        mode=manifest_config.mode,
        manifest_hash=manifest_hash,
        boundary_policy=_boundary_policy(),
        client=dict(client_snapshot or {}),
        v2_context=v2_context_summary,
        bootstrap_tools=bootstrap,
        registered_native_tools=native_tools,
        resources=resources,
        prompts=prompts,
        native_inventory=native_inventory,
        llm_usage_contract=_llm_usage_contract(),
        repair_contract=_repair_contract(),
        warnings=warnings,
        metrics=metrics,
    )


def _bootstrap_summary(tool: dict[str, Any]) -> dict[str, Any]:
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
    annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
    return {
        "tool_id": str(tool.get("name") or ""),
        "title": str(tool.get("title") or tool.get("name") or ""),
        "description": _clip(tool.get("description"), 260),
        "category": str(annotations.get("category") or "tool_runtime_bootstrap"),
        "risk_level": str(annotations.get("riskLevel") or "low"),
        "input_keys": tuple(sorted(str(key) for key in _properties(schema).keys())),
        "required": tuple(str(item) for item in schema.get("required", ()) or ()),
        "callable": True,
    }


def _registered_tool_summary(tool: ToolSpec, *, phase: str) -> dict[str, Any]:
    availability, resolved_path = _tool_availability(tool)
    return {
        "tool_id": tool.id,
        "binary": tool.binary,
        "category": tool.category,
        "tool_interface": "native_adapter",
        "execution_owner": "host_runtime",
        "transport": "in_process" if is_internal_binary(tool.binary) else "local_subprocess",
        "phases": tuple(tool.phases),
        "phase_match": bool(not phase or phase in tool.phases),
        "risk_level": tool.risk_level,
        "availability": availability,
        "resolved_path": resolved_path,
        "requires_human_gate": tool.requires_human_gate,
        "requires_policy_decision": tool.requires_policy_decision,
        "requires_review": tool.requires_review,
        "input_keys": tuple(sorted(tool.input_schema.keys())),
        "output_parser": tool.output_parser or "",
        "retry_strategies": tuple(tool.retry_strategies),
        "notes": _clip(tool.notes, 320),
        "repair_hint": "" if availability != "missing" else f"Install or register binary {tool.binary!r}, then refresh Tool Runtime readiness.",
        "usage_hint": _usage_hint(tool),
    }


def _tool_availability(tool: ToolSpec) -> tuple[str, str]:
    if is_internal_binary(tool.binary):
        return "internal", ""
    resolved = shutil.which(tool.binary)
    return ("available", resolved) if resolved else ("missing", "")


def _resource_summary(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "uri": str(item.get("uri") or ""),
        "name": str(item.get("name") or ""),
        "description": _clip(item.get("description"), 240),
        "deferred_loading": True,
    }


def _prompt_summary(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": str(item.get("name") or ""),
        "description": _clip(item.get("description"), 260),
        "deferred_loading": True,
    }


def _v2_context_manifest_summary(payload: dict[str, Any] | None) -> dict[str, Any]:
    summary = summarize_v2_agent_context(payload) if payload else None
    if not summary:
        return {
            "context_fingerprint": "",
            "engagement_id": "",
            "agent_role": "",
            "current_phase": "",
            "tool_catalog_present": False,
            "external_mcp_tool_count": 0,
            "top_callable_tools": (),
            "missing_tools": (),
            "gated_tools": (),
        }
    tool_catalog = summary.get("tool_catalog") if isinstance(summary.get("tool_catalog"), dict) else {}
    context_plan = summary.get("context_plan") if isinstance(summary.get("context_plan"), dict) else {}
    tool_preflight = context_plan.get("tool_preflight") if isinstance(context_plan.get("tool_preflight"), dict) else {}
    return {
        "context_fingerprint": str(summary.get("context_fingerprint") or ""),
        "engagement_id": str(summary.get("engagement_id") or ""),
        "agent_role": str(summary.get("agent_role") or ""),
        "current_phase": str(summary.get("current_phase") or ""),
        "tool_catalog_present": bool(tool_catalog),
        "discovery_strategy": _clip(tool_catalog.get("discovery_strategy"), 420),
        "top_callable_tools": tuple(str(item) for item in tool_catalog.get("top_callable_tools", ()) or ()),
        "missing_tools": tuple(str(item) for item in tool_catalog.get("missing_tools", ()) or ()),
        "external_mcp_tool_count": len(tool_preflight.get("external_mcp_tool_ids", ()) or ()),
        "external_mcp_tool_ids": tuple(str(item) for item in tool_preflight.get("external_mcp_tool_ids", ()) or ()),
        "gated_tools": tuple(str(item) for item in tool_preflight.get("gated_tool_ids", ()) or ()),
        "missing_required_tools": tuple(str(item) for item in tool_preflight.get("missing_required_tool_ids", ()) or ()),
    }


def _manifest_warnings(
    *,
    native_tools: tuple[dict[str, Any], ...],
    v2_context: dict[str, Any],
    inventory: dict[str, Any],
) -> tuple[str, ...]:
    warnings: list[str] = []
    missing = [str(item.get("tool_id") or "") for item in native_tools if item.get("availability") == "missing"]
    if missing:
        warnings.append("Some phase-visible native tools are missing locally: " + ", ".join(missing[:8]))
    missing_required = [str(item) for item in v2_context.get("missing_required_tools", ()) or ()]
    if missing_required:
        warnings.append("V2 context preflight expects missing tools to be repaired or substituted: " + ", ".join(missing_required[:8]))
    if v2_context.get("external_mcp_tool_count"):
        warnings.append("External MCP tools are connector extensions; prefer native Tool Runtime for local Kali tools.")
    available_unregistered = inventory.get("available_unregistered") if isinstance(inventory, dict) else []
    if available_unregistered:
        warnings.append("Installed but unregistered tools require adapter/parser/policy metadata before direct LLM exposure.")
    return tuple(_dedupe(warnings))


def _boundary_policy() -> dict[str, Any]:
    return {
        "native_tool_runtime": (
            "Kali shell, file operations, web search/Knowledge, scanner adapters, Metasploit, listeners, "
            "helper artifacts, Skill loading, and Evidence/session resources are first-party native capabilities."
        ),
        "bootstrap_tools": (
            "The model should discover capabilities through tool_search, inspect exact schemas via tool_detail, "
            "read deferred resources/prompts on demand, then execute through tool_call."
        ),
        "external_mcp": (
            "MCP is an operator-provided external connector channel. A server and its tool schemas must be configured, "
            "probed and cataloged; the parent MCP server must then be approved, enabled, and role/phase scoped before the LLM may call them."
        ),
        "execution_policy": (
            "The manifest is descriptive context. Actual execution still goes through ScopeGuard, PolicyEngine, "
            "risk mode, Human Gate, parser, evidence, and session recording."
        ),
    }


def _llm_usage_contract() -> tuple[str, ...]:
    return (
        "Use bootstrap tools before guessing exact tool schemas or inventing tool ids.",
        "Treat available_unregistered tools as reasoning hints until an adapter/parser/policy entry exists.",
        "Keep high-risk or proof-changing actions as proposals until the matching gate and evidence objective are explicit.",
        "Use resource_read/prompt_get for large runtime views instead of requesting raw logs in the main prompt.",
    )


def _repair_contract() -> tuple[str, ...]:
    return (
        "If a tool is missing, classify the failure as local_environment and propose install/config repair.",
        "If arguments fail, load tool_detail and retry with changed parameters, timeout, target, or evidence goal.",
        "If output is ambiguous, request current evidence/readback/callback/session proof before advancing state.",
        "If an external MCP tool is needed, probe/import/review the connector instead of treating it as a native Kali adapter.",
    )


def _usage_hint(tool: ToolSpec) -> str:
    if tool.requires_human_gate:
        return "Human Gate required before execution; use only after explicit operator approval and evidence objective."
    if tool.requires_policy_decision:
        return "PolicyEngine preflight required; expect allow/modify/block based on scope, risk mode, and arguments."
    if is_internal_binary(tool.binary):
        return "First-party internal Tool Runtime adapter."
    return "Registered native adapter; install binary and keep output as target-bound evidence."


def _properties(schema: dict[str, Any]) -> dict[str, Any]:
    properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    return dict(properties)


def _stable_hash(payload: dict[str, Any]) -> str:
    import json

    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode(
        "utf-8"
    )
    return sha256(encoded).hexdigest()


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"


def _dedupe(values: list[str] | tuple[str, ...]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in values:
        item = str(raw or "").strip()
        if not item or item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result
