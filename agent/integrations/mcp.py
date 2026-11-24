from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from jsonpath_ng.ext import parse as parse_jsonpath

from agent.core.config import apply_runtime_environment, load_app_config
from agent.core.executor import ToolExecutor
from agent.core.models import Decision, PolicyDecision, Scope, ToolCall, ToolOutput
from agent.core.policy import PolicyEngine
from agent.core.prompt_slimming import compact_findings_for_prompt
from agent.core.redaction import redact_text
from agent.core.tool_arguments import normalize_tool_arguments
from agent.core.tool_discovery import discover_known_tools, registration_templates_for_available_tools
from agent.core.tool_call import provider_tool_function_name, tool_call_from_json
from agent.core.provider_tool_schema import provider_tool_definitions
from agent.core.tool_call import normalize_dynamic_tool_call_arguments
from agent.core.tool_registry import ToolRegistry
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore
from agent.core.skills import load_skill_memory
from agent.core.knowledge import knowledge_registry_for_roots, search_knowledge
from netsec_knowledge_service import KnowledgeOnlineSearchGateway, KnowledgeOnlineSearchRequest
from netsec_v2_contracts import resource_uri_documentation, supported_uri_hint


MCP_PROTOCOL_VERSION = "2025-06-18"
BOOTSTRAP_TOOL_ID_ORDER = ("tool_search", "tool_detail", "resource_read", "prompt_get", "online_search", "tool_call")
BOOTSTRAP_TOOL_IDS = set(BOOTSTRAP_TOOL_ID_ORDER)
NATIVE_KNOWLEDGE_TOOL_IDS = {
    "knowledge_search",
    "knowledge_get_chunk",
    "knowledge_get_section",
    "knowledge_graph_expand",
    "knowledge_verify_citation",
    "knowledge_get_document_metadata",
}
MAX_STRUCTURED_OUTPUT_TEXT_CHARS = 1200


def registry_to_mcp_tools(
    registry: ToolRegistry,
    *,
    phase: str | None = None,
    include_bootstrap: bool = False,
    index_only: bool = False,
) -> list[dict[str, Any]]:
    """Return Tool Runtime descriptors from the internal registry.

    The wire shape remains MCP-compatible so bridge diagnostics and external
    clients can reuse it, but V2 treats these as native Tool Runtime
    capabilities by default.
    """

    tools: list[dict[str, Any]] = list(mcp_bootstrap_tools()) if include_bootstrap else []
    registry_tools = _registry_index_tools(registry, phase=phase) if index_only else registry.to_deepseek_tools(phase=phase)
    for item in registry_tools:
        function = item.get("function") if isinstance(item.get("function"), dict) else {}
        name = str(function.get("name") or "")
        if not name:
            continue
        tools.append(
            {
                "name": name,
                "title": _title_from_tool_id(name),
                "description": str(function.get("description") or ""),
                "inputSchema": function.get("parameters") or {"type": "object", "properties": {}},
                "annotations": _tool_annotations(registry, name),
            }
        )
    return tools


def resource_read_descriptor() -> dict[str, Any]:
    """The ``resource_read`` bootstrap descriptor (schema included).

    Separate from the catalog so the *address space* it advertises can be pinned
    against the listener that has to serve it, instead of being asserted by
    reading the descriptor out of a rendered tool list.
    """

    return {
        "name": "resource_read",
        "title": "Read Tool Runtime Resource",
        # The model used to guess URIs that do not exist (netsec://context,
        # netsec://evidence, netsec://artifacts/) because the description only
        # said "netsec:// URI".  A tool that hides its own address space costs
        # turns; the supported routes now come from the contract module, the
        # schema names the three forms, and a wrong URI answers with the list.
        # The prose stays short by contract (the orchestrator pins <120 chars for
        # the bootstrap descriptions); the address space lives in the schema's
        # ``uri`` property, one ``tool_detail`` call away.
        "description": (
            "Read a runtime resource by netsec:// URI or path. "
            "Call tool_detail('resource_read') for the supported set."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "uri": {"type": "string", "description": resource_uri_documentation()},
                "mode": {
                    "type": "string",
                    "enum": ["head", "tail", "range", "grep", "jsonpath", "full"],
                    "description": "Focused read mode. Use grep/jsonpath/range instead of full for large artifacts.",
                },
                "query": {"type": "string", "description": "Grep substring/regex:... or simple JSON path such as $.result.stdout."},
                "start_line": {"type": "integer", "description": "1-based start line for range mode."},
                "line_count": {"type": "integer", "description": "Maximum lines for head/tail/range mode."},
                "max_chars": {"type": "integer", "description": "Maximum returned characters."},
                "reason": {"type": "string", "description": "Why this resource is needed now."},
            },
            "required": ["uri", "reason"],
            "additionalProperties": True,
        },
        "annotations": _bootstrap_annotations("resource_read"),
    }


def mcp_bootstrap_tools() -> list[dict[str, Any]]:
    return [
        {
            "name": "tool_search",
            "title": "Search Kali Tool Capabilities",
            "description": "Search registered Kali tool capabilities. Does not execute target actions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Capability, binary, service, phase, or task to search for."},
                    "phase": {"type": "string", "description": "Optional current phase filter."},
                    "category": {"type": "string", "description": "Optional tool category filter."},
                    "risk_level": {"type": "string", "description": "Optional risk level filter."},
                    "limit": {"type": "integer", "description": "Maximum results to return."},
                    "reason": {"type": "string", "description": "Why this search helps the current plan."},
                },
                "required": ["query", "reason"],
                "additionalProperties": True,
            },
            "annotations": _bootstrap_annotations("tool_search"),
        },
        {
            "name": "tool_detail",
            "title": "Load Kali Tool Detail",
            "description": "Load detailed schema, notes, policy, parser, and retry guidance for one tool.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_id": {"type": "string", "description": "Registered tool id to inspect."},
                    "reason": {"type": "string", "description": "Why this detail is needed now."},
                },
                "required": ["tool_id", "reason"],
                "additionalProperties": True,
            },
            "annotations": _bootstrap_annotations("tool_detail"),
        },
        resource_read_descriptor(),
        {
            "name": "prompt_get",
            "title": "Load Tool Runtime Prompt",
            # Same reason as resource_read: the model asked for a prompt name
            # that does not exist ("netsec-node-output-contract").  The registry
            # holds exactly these names.
            "description": (
                "Load a Tool Runtime prompt by name. "
                "Call tool_detail('prompt_get') for the available names."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Prompt name, e.g. netsec-tool-service-brief."},
                    "reason": {"type": "string", "description": "Why this prompt is needed now."},
                },
                "required": ["name", "reason"],
                "additionalProperties": True,
            },
            "annotations": _bootstrap_annotations("prompt_get"),
        },
        {
            "name": "online_search",
            "title": "Search or Fetch Web Context",
            "description": "Search or fetch public Web pages by direct HTTP; returns cited untrusted context and can save it to Knowledge.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Free-text query or one or more explicit HTTP(S) URLs."},
                    "max_results": {"type": "integer", "description": "Maximum results, from 1 to 10."},
                    "persist_results": {"type": "boolean", "description": "Persist cited results as untrusted Knowledge sources."},
                    "ttl_seconds": {"type": "integer", "description": "Freshness lifetime for persisted results."},
                    "reason": {"type": "string", "description": "Why current Agent reasoning needs this network context."},
                },
                "required": ["query", "reason"],
                "additionalProperties": True,
            },
            "annotations": _bootstrap_annotations("online_search"),
        },
        {
            "name": "tool_call",
            "title": "Call Registered Kali Tool",
            "description": "Call a registered native Kali/tool adapter by tool_id. Policy and evidence still apply.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_id": {"type": "string", "description": "Registered tool id to execute."},
                    "arguments": {"type": "object", "description": "Arguments for the selected tool."},
                    "reason": {"type": "string", "description": "Why this registered tool call is useful now."},
                },
                "required": ["tool_id", "arguments", "reason"],
                "additionalProperties": True,
            },
            "annotations": {
                **_bootstrap_annotations("tool_call"),
                "destructiveHint": True,
                "riskLevel": "dynamic",
            },
        },
    ]


def mcp_bootstrap_model_tools() -> list[dict[str, Any]]:
    return mcp_tools_to_deepseek_tools(mcp_bootstrap_tools())


def native_tool_runtime_model_tools(*, include_knowledge: bool = False) -> list[dict[str, Any]]:
    """Return the built-in Tool Runtime function-calling tools for the LLM.

    V2 treats tool_search/tool_detail/resource_read/tool_call as native Agent
    product tools, similar to Codex-style built-ins.  The underlying descriptor
    remains MCP-compatible for external connector reuse, but callers should use
    this name when exposing NetSec-owned Kali/tool adapters to the model.
    """

    tools = [*mcp_bootstrap_tools(), *(native_knowledge_tools() if include_knowledge else ())]
    return mcp_tools_to_deepseek_tools(tools)


def native_knowledge_tools() -> list[dict[str, Any]]:
    """Provider-safe function names for the six canonical ``knowledge.*`` capabilities."""

    read_annotations = {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
        "riskLevel": "knowledge_read",
    }
    return [
        {
            "name": "knowledge_search",
            "title": "Search Knowledge",
            "description": "Hybrid BM25, pgvector and graph retrieval. Returns cited knowledge context, never target evidence.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Current information need."},
                    "query_variants": {"type": "array", "items": {"type": "string"}, "maxItems": 4},
                    "rewrite_mode": {"type": "string", "enum": ["auto", "always", "never"]},
                    "max_results": {"type": "integer", "minimum": 1, "maximum": 25},
                    "include_untrusted": {"type": "boolean"},
                    "include_expired": {"type": "boolean"},
                    "reason": {"type": "string", "description": "Why retrieval is useful for the current decision."},
                },
                "required": ["query", "reason"],
                "additionalProperties": True,
            },
            "annotations": read_annotations,
        },
        {
            "name": "knowledge_get_chunk",
            "title": "Read Knowledge Chunk",
            "description": "Read one exact cited chunk after validating its source and active lifecycle.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": {"type": "string"},
                    "version": {"type": "string"},
                    "chunk_id": {"type": "string"},
                    "max_chars": {"type": "integer", "minimum": 1, "maximum": 200000},
                    "reason": {"type": "string"},
                },
                "required": ["source_id", "version", "chunk_id", "reason"],
                "additionalProperties": False,
            },
            "annotations": read_annotations,
        },
        {
            "name": "knowledge_get_section",
            "title": "Read Knowledge Section",
            "description": "Reconstruct one parent section from ordered child chunks under a character/token budget.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": {"type": "string"},
                    "version": {"type": "string"},
                    "parent_section_id": {"type": "string"},
                    "max_chars": {"type": "integer", "minimum": 1, "maximum": 200000},
                    "reason": {"type": "string"},
                },
                "required": ["source_id", "version", "parent_section_id", "reason"],
                "additionalProperties": False,
            },
            "annotations": read_annotations,
        },
        {
            "name": "knowledge_graph_expand",
            "title": "Expand Knowledge Graph",
            "description": "Expand one or two typed relation hops from cited entities with chunk provenance.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entity_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 20},
                    "entity_names": {"type": "array", "items": {"type": "string"}, "maxItems": 20},
                    "relation_types": {"type": "array", "items": {"type": "string"}, "maxItems": 20},
                    "source_id": {"type": "string"},
                    "max_hops": {"type": "integer", "minimum": 1, "maximum": 2},
                    "max_results": {"type": "integer", "minimum": 1, "maximum": 200},
                    "reason": {"type": "string"},
                },
                "required": ["reason"],
                "additionalProperties": False,
            },
            "annotations": read_annotations,
        },
        {
            "name": "knowledge_verify_citation",
            "title": "Verify Knowledge Citation",
            "description": "Verify source version, chunk hash, lifecycle and active generation before relying on a citation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": {"type": "string"},
                    "version": {"type": "string"},
                    "chunk_id": {"type": "string"},
                    "content_sha256": {"type": "string"},
                    "text_sha256": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["source_id", "version", "chunk_id", "content_sha256", "text_sha256", "reason"],
                "additionalProperties": False,
            },
            "annotations": read_annotations,
        },
        {
            "name": "knowledge_get_document_metadata",
            "title": "Read Knowledge Document Metadata",
            "description": "Read safe document version, parser, generation, trust, TTL and replica state without secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": {"type": "string"},
                    "version": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["source_id", "reason"],
                "additionalProperties": False,
            },
            "annotations": read_annotations,
        },
    ]


def call_registered_tool(
    *,
    config_path: str | Path,
    tools_path: str | Path,
    tool_id: str,
    arguments: dict[str, Any],
    execute: bool = False,
    confirmed: bool = False,
    registry: ToolRegistry | None = None,
    store: EvidenceStore | None = None,
    session_store: SessionStore | None = None,
    scope: Scope | None = None,
    mode: str | None = None,
    require_human_gate_for: tuple[str, ...] | None = None,
    stage: str | None = None,
    cancellation: Any | None = None,
) -> dict[str, Any]:
    """Execute a registry tool through the native Tool Runtime service path."""

    config = load_app_config(config_path)
    apply_runtime_environment(config)
    registry = registry or ToolRegistry.from_file(tools_path)
    tool_id = registry.resolve(tool_id)
    if tool_id.startswith("v2_") and tool_id[3:] in BOOTSTRAP_TOOL_IDS:
        tool_id = tool_id[3:]
    if tool_id in BOOTSTRAP_TOOL_IDS:
        return call_bootstrap_tool(
            config_path=config_path,
            tools_path=tools_path,
            tool_id=tool_id,
            arguments=arguments,
            execute=execute,
            confirmed=confirmed,
            registry=registry,
            store=store,
            session_store=session_store,
            scope=scope,
            mode=mode,
            require_human_gate_for=require_human_gate_for,
        )
    store = store or EvidenceStore(config.run.output_dir)
    if not registry.has(tool_id):
        return _unknown_tool_result(
            tool_id=tool_id,
            arguments=arguments,
            store=store,
            session_store=session_store,
            registry=registry,
        )
    tool = registry.get(tool_id)
    if not tool.visible_to_llm:
        return _hidden_tool_result(
            tool_id=tool_id,
            arguments=arguments,
            store=store,
            session_store=session_store,
        )
    normalized_arguments = normalize_tool_arguments(tool, arguments)
    policy = PolicyEngine(
        scope=scope or config.scope,
        mode=mode or config.run.mode,
        require_human_gate_for=require_human_gate_for or config.run.require_human_gate_for,
        confirmed=confirmed,
        stage=stage,
    )
    tool_call = tool_call_from_json(tool_id, normalized_arguments)
    decision = policy.evaluate(tool, tool_call)
    store.record_policy_decision(decision)
    output = ToolExecutor(
        store,
        dry_run=not execute,
        session_store=session_store,
        registry=registry,
        cancellation=cancellation,
    ).execute(tool, decision)
    for finding in output.parsed_findings:
        if not isinstance(finding, dict) or finding.get("type") != "tool_registration_result":
            continue
        spec = finding.get("tool_spec")
        if isinstance(spec, dict) and finding.get("enabled") and not registry.has(str(spec.get("id") or "")):
            registered = registry.register_from_mapping(spec)
            if session_store is not None:
                session_store.write_snapshot("tools.json", registry.list(include_hidden=True))
                session_store.record_event(
                    "tool_runtime_tool_registration_enabled",
                    {
                        "tool_id": registered.id,
                        "binary": registered.binary,
                        "category": registered.category,
                        "risk_level": registered.risk_level,
                    },
                )
            store.record_event(
                "tool_runtime_tool_registration_enabled",
                {
                    "tool_id": registered.id,
                    "binary": registered.binary,
                    "category": registered.category,
                    "risk_level": registered.risk_level,
                },
            )
    return {
        "mcp": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "method": "tools/call",
            "server": "netsec-agent",
        },
        "content": [
            {
                "type": "text",
                "text": output.summary or output.stderr or output.stdout or output.status,
            }
        ],
        "structuredContent": {
            "tool": {
                "id": tool.id,
                "category": tool.category,
                "risk_level": tool.risk_level,
                "requires_human_gate": tool.requires_human_gate,
            },
            "policy_decision": {
                "decision": decision.decision.value,
                "reasons": list(decision.reasons),
                "arguments": decision.modified_arguments or decision.tool_call.arguments,
            },
            "output": asdict(output),
            "run_dir": str(store.run_dir),
        },
        "isError": output.status
        not in {
            "success",
            "dry_run",
            "not_implemented",
        }
        or decision.decision == Decision.BLOCK,
    }


def _unknown_tool_result(
    *,
    tool_id: str,
    arguments: dict[str, Any],
    store: EvidenceStore,
    session_store: SessionStore | None,
    registry: ToolRegistry,
) -> dict[str, Any]:
    started_at = _now()
    payload = _unknown_tool_payload(tool_id, registry)
    stdout = json.dumps(payload, ensure_ascii=False, indent=2)
    artifact_path = store.write_tool_artifact(f"unknown_tool_{_safe_artifact_name(tool_id)}", "stdout", stdout, suffix="json")
    output = ToolOutput(
        tool_id=tool_id,
        command=("tool-runtime", "tool_call", tool_id),
        status="invalid_arguments",
        returncode=1,
        stdout=stdout,
        stderr=str(payload["error"]),
        started_at=started_at,
        ended_at=_now(),
        artifact_paths=(str(artifact_path),),
        parsed_findings=(payload,),
        summary=str(payload["summary"]),
        request_arguments=_redacted_mapping(arguments),
    )
    decision = PolicyDecision(
        Decision.BLOCK,
        (str(payload["error"]),),
        ToolCall(tool_id, dict(arguments), reason=str(arguments.get("reason") or "model selected unknown tool")),
    )
    store.record_policy_decision(decision)
    store.record_tool_output(output)
    if session_store is not None:
        session_store.record_event(
            "tool_runtime_unknown_tool_call",
            {
                "tool_id": tool_id,
                "status": output.status,
                "suggested_bootstrap_tools": payload["suggested_bootstrap_tools"],
                "conceptual_context_id": bool(payload.get("conceptual_context_id")),
            },
        )
    return {
        "mcp": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "method": "tools/call",
            "server": "netsec-agent",
        },
        "content": [{"type": "text", "text": output.summary}],
        "structuredContent": {
            "tool": {
                "id": tool_id,
                "category": "unknown",
                "risk_level": "unknown",
                "requires_human_gate": False,
            },
            "policy_decision": {
                "decision": decision.decision.value,
                "reasons": list(decision.reasons),
                "arguments": dict(arguments),
            },
            "output": _structured_output_payload(output),
            "run_dir": str(store.run_dir),
        },
        "isError": True,
    }


def _hidden_tool_result(
    *,
    tool_id: str,
    arguments: dict[str, Any],
    store: EvidenceStore,
    session_store: SessionStore | None,
) -> dict[str, Any]:
    started_at = _now()
    payload = {
        "type": "hidden_tool_call",
        "tool_id": tool_id,
        "status": "blocked",
        "error": "This tool is hidden from model-facing Tool Runtime calls and reserved for operator-reviewed baseline use.",
        "guidance": (
            "Use visible generic capabilities instead: tool_search/tool_detail, local_file_write_artifact, "
            "python_probe_runner, kali_bash_exec/status/kill, target_shell_command, curl_http_probe, "
            "or framework-specific visible tools. Write or run a reviewed PoC through those generic paths."
        ),
        "argument_keys": sorted(str(key) for key in (arguments or {}).keys()),
    }
    stdout = json.dumps(payload, ensure_ascii=False, indent=2)
    artifact_path = store.write_tool_artifact(f"hidden_tool_{_safe_artifact_name(tool_id)}", "stdout", stdout, suffix="json")
    output = ToolOutput(
        tool_id=tool_id,
        command=("tool-runtime", "tool_call", tool_id),
        status="blocked",
        returncode=None,
        stdout=stdout,
        stderr=str(payload["error"]),
        started_at=started_at,
        ended_at=_now(),
        artifact_paths=(str(artifact_path),),
        parsed_findings=(payload,),
        summary=str(payload["error"]),
        request_arguments=_redacted_mapping(arguments),
    )
    store.record_tool_output(output)
    if session_store is not None:
        session_store.record_event("hidden_tool_call_blocked", payload)
    return {
        "mcp": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "method": "tools/call",
            "server": "netsec-agent",
        },
        "content": [{"type": "text", "text": output.summary}],
        "structuredContent": {
            "tool": {
                "id": tool_id,
                "hidden": True,
                "visible_to_llm": False,
            },
            "policy_decision": {
                "decision": Decision.BLOCK.value,
                "reasons": ("hidden_operator_only_tool",),
                "arguments": _redacted_mapping(arguments),
            },
            "output": _structured_output_payload(output),
            "run_dir": str(store.run_dir),
        },
        "isError": True,
    }


def call_bootstrap_tool(
    *,
    config_path: str | Path,
    tools_path: str | Path,
    tool_id: str,
    arguments: dict[str, Any],
    execute: bool = False,
    confirmed: bool = False,
    registry: ToolRegistry | None = None,
    store: EvidenceStore | None = None,
    session_store: SessionStore | None = None,
    scope: Scope | None = None,
    mode: str | None = None,
    require_human_gate_for: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    config = load_app_config(config_path)
    registry = registry or ToolRegistry.from_file(tools_path)
    store = store or EvidenceStore(config.run.output_dir)
    started_at = _now()
    status = "success"
    stderr = ""
    nested_result: dict[str, Any] | None = None
    payload: dict[str, Any]
    try:
        if tool_id == "tool_search":
            payload = {
                "type": "tool_search_result",
                "query": str(arguments.get("query") or ""),
                "results": search_registered_tools(
                    registry,
                    query=str(arguments.get("query") or ""),
                    phase=str(arguments.get("phase") or ""),
                    category=str(arguments.get("category") or ""),
                    risk_level=str(arguments.get("risk_level") or ""),
                    limit=_bounded_int(arguments.get("limit"), default=8, minimum=1, maximum=30),
                ),
            }
        elif tool_id == "tool_detail":
            detail = tool_detail(registry, str(arguments.get("tool_id") or ""))
            if detail is None:
                raise ValueError(f"Unknown registered tool_id: {arguments.get('tool_id')}")
            payload = {"type": "tool_detail_result", "tool": detail}
        elif tool_id == "resource_read":
            uri = str(arguments.get("uri") or "")
            content = mcp_resource_content(
                uri,
                config_path=config_path,
                tools_path=tools_path,
                registry=registry,
                mode=str(arguments.get("mode") or "head"),
                query=str(arguments.get("query") or ""),
                start_line=_bounded_int(arguments.get("start_line"), default=1, minimum=1, maximum=1_000_000),
                line_count=_bounded_int(arguments.get("line_count"), default=80, minimum=1, maximum=2000),
                max_chars=_bounded_int(arguments.get("max_chars"), default=8000, minimum=1, maximum=200000),
            )
            if content is None:
                # an unknown URI answers with the address space instead of a
                # dead end (the tool description promises that).
                raise ValueError(
                    "Unknown resource uri: "
                    + uri
                    + "\n"
                    + "\n".join(supported_uri_hint())
                )
            payload = {"type": "resource_read_result", "resource": content}
        elif tool_id == "prompt_get":
            name = str(arguments.get("name") or "")
            content = mcp_prompt_content(name, config_path=config_path, tools_path=tools_path, registry=registry)
            if content is None:
                raise ValueError(f"Unknown prompt name: {name}")
            payload = {"type": "prompt_get_result", "prompt": content}
        elif tool_id == "online_search":
            query = str(arguments.get("query") or "").strip()
            if not query:
                raise ValueError("online_search requires query with free text or one or more explicit HTTP(S) URLs.")
            search_request = KnowledgeOnlineSearchRequest(
                actor_id="agent",
                query=query,
                max_results=_bounded_int(arguments.get("max_results"), default=5, minimum=1, maximum=10),
                timeout_seconds=_bounded_int(arguments.get("timeout_seconds"), default=12, minimum=2, maximum=60),
                ttl_seconds=_bounded_int(arguments.get("ttl_seconds"), default=604800, minimum=300, maximum=31_536_000),
                persist_results=bool(arguments.get("persist_results", False)),
                tags=tuple(str(item) for item in arguments.get("tags") or ()),
                reason=str(arguments.get("reason") or "Agent requested cited network context"),
            )
            search_response = KnowledgeOnlineSearchGateway().search(search_request)
            payload = {
                "type": "online_search_result",
                "search": search_response.model_dump(mode="json"),
                "local_runtime_note": (
                    "This local Tool Runtime path returns cited direct-HTTP results. "
                    "When executed inside the V2 control plane Agent Worker, the same tool routes through "
                    "Knowledge network-context:fetch and can persist results into the active Knowledge catalog."
                ),
            }
            if not search_response.results:
                status = "failed"
                stderr = "; ".join(search_response.warnings) or "direct_http_returned_no_results"
        elif tool_id == "tool_call":
            nested_tool_id, nested_arguments, reason = normalize_dynamic_tool_call_arguments(arguments)
            if not nested_tool_id:
                raise ValueError("tool_call requires nested tool_id/tool/name/id and arguments object or JSON string.")
            if nested_tool_id in BOOTSTRAP_TOOL_IDS:
                raise ValueError("tool_call cannot call bootstrap tools recursively.")
            nested_result = call_registered_tool(
                config_path=config_path,
                tools_path=tools_path,
                tool_id=nested_tool_id,
                arguments={**nested_arguments, "reason": reason or "dynamic native tool_call"},
                execute=execute,
                confirmed=confirmed,
                registry=registry,
                store=store,
                session_store=session_store,
                scope=scope,
                mode=mode,
                require_human_gate_for=require_human_gate_for,
            )
            nested_structured = nested_result.get("structuredContent", {})
            payload = {
                "type": "tool_call_result",
                "tool_id": nested_tool_id,
                "result": _compact_nested_tool_result(nested_structured),
            }
            status = "failed" if nested_result.get("isError") else "success"
        else:
            raise ValueError(f"Unsupported bootstrap tool: {tool_id}")
    except Exception as exc:  # noqa: BLE001 - bootstrap tools return structured errors.
        status = "failed"
        stderr = str(exc)
        payload = {"type": f"{tool_id}_error", "error": stderr}
    stdout = json.dumps(payload, ensure_ascii=False, indent=2)
    artifact_path = store.write_tool_artifact(tool_id, "stdout", stdout, suffix="json")
    output = ToolOutput(
        tool_id=tool_id,
        command=tuple(_bootstrap_command(tool_id, arguments)),
        status=status,
        returncode=0 if status == "success" else 1,
        stdout=stdout,
        stderr=stderr,
        started_at=started_at,
        ended_at=_now(),
        artifact_paths=(str(artifact_path),),
        parsed_findings=(payload,),
        summary=_bootstrap_summary(tool_id, payload, status=status),
        request_arguments=_redacted_mapping(arguments),
    )
    store.record_tool_output(output)
    decision = _bootstrap_decision(tool_id, arguments)
    if session_store is not None:
        session_store.record_event(
            "tool_runtime_bootstrap_tool_call",
            {
                "tool_id": tool_id,
                "status": status,
                "nested_tool_id": str(arguments.get("tool_id") or "") if tool_id == "tool_call" else "",
                "artifact_paths": list(output.artifact_paths),
            },
        )
    return {
        "mcp": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "method": "tools/call",
            "server": "netsec-agent",
            "bootstrap": True,
        },
        "content": [{"type": "text", "text": output.summary}],
        "structuredContent": {
            "tool": {
                "id": tool_id,
                "category": "tool_runtime_bootstrap",
                "risk_level": "dynamic" if tool_id == "tool_call" else "low",
                "requires_human_gate": False,
            },
            "policy_decision": {
                "decision": decision.decision.value,
                "reasons": list(decision.reasons),
                "arguments": dict(arguments),
            },
            "output": _structured_output_payload(output),
            "run_dir": str(store.run_dir),
            "nested_result": nested_result or {},
        },
        "isError": status != "success",
    }


def mcp_tools_to_deepseek_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert Tool Runtime/MCP-compatible descriptors to DeepSeek/OpenAI-style function tools."""

    return provider_tool_definitions(tools)


def search_registered_tools(
    registry: ToolRegistry,
    *,
    query: str,
    phase: str = "",
    category: str = "",
    risk_level: str = "",
    limit: int = 8,
) -> list[dict[str, Any]]:
    terms = [term for term in _tokenize(query) if term]
    scored: list[tuple[int, dict[str, Any]]] = []
    for tool in registry.list(include_hidden=False):
        if phase and phase not in tool.phases:
            continue
        if category and category != tool.category:
            continue
        if risk_level and risk_level != tool.risk_level:
            continue
        haystack = " ".join(
            [
                tool.id,
                tool.binary,
                tool.category,
                tool.risk_level,
                " ".join(tool.phases),
                str(tool.notes or ""),
                " ".join(tool.input_schema.keys()),
                " ".join(str(value) for value in tool.input_schema.values()),
                " ".join(tool.retry_strategies),
            ]
        ).lower()
        score = 1 if not terms else sum(3 if term in tool.id.lower() else 1 for term in terms if term in haystack)
        if score <= 0:
            continue
        scored.append(
            (
                score,
                {
                    "id": tool.id,
                    "binary": tool.binary,
                    "category": tool.category,
                    "risk_level": tool.risk_level,
                    "phases": list(tool.phases),
                    "min_mode": tool.min_mode,
                    "requires_human_gate": tool.requires_human_gate,
                    "summary": _compact_text(tool.notes or _title_from_tool_id(tool.id), limit=220),
                    "score": score,
                },
            )
        )
    scored.sort(key=lambda item: (-item[0], str(item[1]["id"])))
    return [item for _, item in scored[:limit]]


def tool_detail(registry: ToolRegistry, tool_id: str) -> dict[str, Any] | None:
    resolved_tool_id = registry.resolve(tool_id)
    if resolved_tool_id != tool_id:
        tool_id = resolved_tool_id
    if not registry.has(tool_id):
        return None
    tool = registry.get(tool_id)
    if not tool.visible_to_llm:
        return {
            "id": tool.id,
            "visible_to_llm": False,
            "hidden": True,
            "category": tool.category,
            "risk_level": tool.risk_level,
            "summary": "Hidden operator-only baseline helper; not available through model-facing tool_detail.",
            "guidance": (
                "Search for generic visible tools and build the proof path through local_file_write_artifact, "
                "python_probe_runner, kali_bash_exec/status/kill, target_shell_command, or framework tools."
            ),
        }
    descriptor = registry_to_mcp_tools(registry, phase=None, include_bootstrap=False, index_only=False)
    mcp_descriptor = next((item for item in descriptor if item.get("name") == tool_id), {})
    return {
        "id": tool.id,
        "binary": tool.binary,
        "category": tool.category,
        "phases": list(tool.phases),
        "risk_level": tool.risk_level,
        "timeout_seconds": tool.timeout_seconds,
        "input_schema": dict(tool.input_schema),
        "parameter_schema": mcp_descriptor.get("inputSchema") or {},
        "output_parser": tool.output_parser,
        "min_mode": tool.min_mode,
        "direct_execution_from_mode": tool.direct_execution_from_mode,
        "requires_human_gate": tool.requires_human_gate,
        "requires_policy_decision": tool.requires_policy_decision,
        "requires_adapter": tool.requires_adapter,
        "requires_review": tool.requires_review,
        "policy": dict(tool.policy),
        "notes": tool.notes,
        "retry_strategies": list(tool.retry_strategies),
        "mcp_descriptor": mcp_descriptor,
    }


def mcp_server_capabilities() -> dict[str, Any]:
    return {
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "serverInfo": {"name": "netsec-agent", "version": "0.1.0"},
        "capabilities": {
            "tools": {"listChanged": False},
            "resources": {"listChanged": False},
            "prompts": {"listChanged": False},
            "logging": {},
        },
    }


def mcp_static_resources() -> list[dict[str, Any]]:
    return [
        {
            "uri": "netsec://mcp",
            "name": "External MCP connector resources",
            "description": (
                "Approved external MCP server resources. In the V2 control plane, "
                "netsec://mcp lists callable connectors, netsec://mcp/<server_id> lists a server catalog, and "
                "netsec://mcp/<server_id>/<urlencoded resource uri> reads one resource."
            ),
            "mimeType": "application/json",
        },
        {
            "uri": "netsec://tool-inventory",
            "name": "Kali tool inventory",
            "description": "Known Kali tools, availability, and registry adapter coverage.",
            "mimeType": "application/json",
        },
        {
            "uri": "netsec://tool-registration-templates",
            "name": "Reviewed tool registration templates",
            "description": "Known safe adapter templates that can be enabled through the runtime tool registry.",
            "mimeType": "application/json",
        },
        {
            "uri": "netsec://skills",
            "name": "NetSec Agent skills",
            "description": "Runtime-loadable skill memories exported from prior runs.",
            "mimeType": "application/json",
        },
        {
            "uri": "netsec://knowledge",
            "name": "NetSec Agent knowledge",
            "description": "Runtime knowledge catalog and cited knowledge hits for the latest run.",
            "mimeType": "application/json",
        },
        {
            "uri": "netsec://run-index",
            "name": "Latest run index",
            "description": "Summaries of recent run directories, checkpoint readiness, and session metadata.",
            "mimeType": "application/json",
        },
        {
            "uri": "netsec://current-session",
            "name": "Current session snapshot",
            "description": "Loaded session index, transcript tail, checkpoints, and replay summary for the most recent run.",
            "mimeType": "application/json",
        },
        {
            "uri": "netsec://current-context",
            "name": "Current decision context",
            "description": "Latest compact decision context snapshot for the most recent run.",
            "mimeType": "application/json",
        },
    ]


def mcp_runtime_resources(*, config_path: str | Path, tools_path: str | Path) -> dict[str, Any]:
    config = load_app_config(config_path)
    registry = ToolRegistry.from_file(tools_path)
    output_root = Path(config.run.output_dir)
    runs = _summarize_runs(output_root)
    latest = runs[0] if runs else None
    latest_run_id = str(latest["run_id"]) if latest else ""
    latest_session = _load_session_for_run(output_root, latest_run_id) if latest_run_id else None

    resources = mcp_resource_descriptors(config_path=config_path, tools_path=tools_path)
    contents = []
    for resource in resources:
        content = mcp_resource_content(
            str(resource.get("uri") or ""),
            config_path=config_path,
            tools_path=tools_path,
            registry=registry,
        )
        if content is not None:
            contents.append(content)

    return {
        "resources": resources,
        "contents": contents,
        "tool_inventory": discover_known_tools(registry),
        "run_index": {
            "output_root": str(output_root),
            "run_count": len(runs),
            "latest_run_id": latest_run_id,
            "runs": runs,
        },
        "latest_session": _session_runtime_summary(latest_session, latest_run_id),
    }


def mcp_resource_descriptors(*, config_path: str | Path, tools_path: str | Path) -> list[dict[str, Any]]:
    _ = tools_path
    _ = config_path
    return list(mcp_static_resources())


def mcp_resource_content(
    uri: str,
    *,
    config_path: str | Path,
    tools_path: str | Path,
    registry: ToolRegistry | None = None,
    mode: str = "head",
    query: str = "",
    start_line: int = 1,
    line_count: int = 80,
    max_chars: int = 8000,
) -> dict[str, Any] | None:
    config = load_app_config(config_path)
    registry = registry or ToolRegistry.from_file(tools_path)
    output_root = Path(config.run.output_dir)

    if uri == "netsec://tool-inventory":
        return {
            "uri": uri,
            "mimeType": "application/json",
            "text": json.dumps(discover_known_tools(registry), ensure_ascii=False, indent=2),
        }
    if uri == "netsec://mcp":
        return {
            "uri": uri,
            "mimeType": "application/json",
            "text": json.dumps(
                {
                    "status": "routed_to_control_plane",
                    "routing": (
                        "In the V2 control plane, this URI resolves approved external MCP connector resources. "
                        "Use resource_read(netsec://mcp/<server_id>) to list a server catalog and "
                        "resource_read(netsec://mcp/<server_id>/<urlencoded resource uri>) to read one resource."
                    ),
                },
                ensure_ascii=False,
                indent=2,
            ),
        }
    if uri == "netsec://tool-registration-templates":
        return {
            "uri": uri,
            "mimeType": "application/json",
            "text": json.dumps(
                {
                    "templates": registration_templates_for_available_tools(
                        registry,
                        include_registered=True,
                        require_available=False,
                    ),
                    "policy": (
                        "Known templates may be enabled at runtime through tool_registration_enable. "
                        "Unknown binaries require developer review and must not be executed through raw shell."
                    ),
                },
                ensure_ascii=False,
                indent=2,
            ),
        }
    if uri == "netsec://skills":
        from netsec_skill_service import SkillRegistry, SkillStatus

        registry = SkillRegistry()
        skills = tuple(
            skill
            for skill in registry.list_skills(statuses=(SkillStatus.APPROVED,))
            if skill.kind.value != "experience"
        )
        curated = tuple(
            skill
            for skill in skills
            if skill.metadata.get("upstream") == "cyberstrike"
            or not (skill.path and "cyberstrike" in Path(skill.path).parts)
        )
        return {
            "uri": uri,
            "mimeType": "application/json",
            "text": json.dumps(
                {
                    "total": len(skills),
                    "curated_index_count": len(curated),
                    "loading_policy": (
                        "Metadata only. The curated index below lists the upstream index.json catalog plus built-in "
                        "Skills. Use skill_search <topic> to discover the rest of the library and skill_load <name> "
                        "to read a SKILL.md body before applying it."
                    ),
                    "skills": [
                        {
                            "name": skill.name,
                            "summary": skill.summary,
                            "tags": list(skill.tags)[:12],
                            "allowed_tools": list(skill.allowed_tools)[:12],
                            "resource_uri": f"netsec://skills/{skill.name}/SKILL.md",
                        }
                        for skill in curated
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
        }
    if uri == "netsec://knowledge":
        registry = knowledge_registry_for_roots()
        return {
            "uri": uri,
            "mimeType": "application/json",
            "text": json.dumps(
                {
                    "knowledge": search_knowledge(
                        query="",
                        max_results=20,
                        include_untrusted=False,
                        registry=registry,
                    ),
                    "catalog": [
                        {
                            "source_id": source.source_id,
                            "title": source.title,
                            "source_type": source.source_type.value,
                            "status": source.status.value,
                            "trust_level": source.trust_level.value,
                            "ttl_state": source.ttl_state(),
                            "uri": source.uri or "",
                            "summary": source.summary,
                        }
                        for source in registry.list_sources()
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
        }
    if uri == "netsec://run-index":
        config = load_app_config(config_path)
        output_root = Path(config.run.output_dir)
        return {
            "uri": uri,
            "mimeType": "application/json",
            "text": json.dumps(
                {
                    "output_root": str(output_root),
                    "run_count": len(_summarize_runs(output_root)),
                    "runs": _summarize_runs(output_root),
                },
                ensure_ascii=False,
                indent=2,
            ),
        }
    if uri == "netsec://current-session":
        latest = _latest_session(output_root)
        if latest is None:
            return {
                "uri": uri,
                "mimeType": "application/json",
                "text": json.dumps({"current_session": None}, ensure_ascii=False, indent=2),
            }
        run_id, session = latest
        return {
            "uri": uri,
            "mimeType": "application/json",
            "text": json.dumps(
                {
                    "run_id": run_id,
                    "session_index": session.load_session_index(),
                    "session_recap": session.load_recap(),
                    "checkpoints": session.list_checkpoint_summaries(),
                    "transcript_tail": session.load_transcript()[-40:],
                    "replay_summary": session.build_replay_summary(limit=20),
                    "runtime_snapshots": session.load_runtime_snapshots(),
                    "metasploit_state": session.load_metasploit_state(),
                    "kali_shell_state": session.load_kali_shell_state(),
                },
                ensure_ascii=False,
                indent=2,
            ),
        }
    if uri == "netsec://current-context":
        latest = _latest_session(output_root)
        if latest is None:
            return {
                "uri": uri,
                "mimeType": "application/json",
                "text": json.dumps({"current_context": None}, ensure_ascii=False, indent=2),
            }
        run_id, session = latest
        context_snapshot = session.load_context_snapshot()
        return {
            "uri": uri,
            "mimeType": "application/json",
            "text": json.dumps(
                {
                    "run_id": run_id,
                    "context_snapshot": context_snapshot,
                    "context_budget": context_snapshot.get("context_budget", {}) if isinstance(context_snapshot, dict) else {},
                },
                ensure_ascii=False,
                indent=2,
            ),
        }
    if uri.startswith("netsec://skills/"):
        from netsec_skill_service import SkillRegistry

        name = uri[len("netsec://skills/") :].split("/")[0]
        try:
            skill = SkillRegistry().get_skill(name)
        except Exception:  # noqa: BLE001 - unknown skill is a normal miss.
            return None
        return {
            "uri": uri,
            "mimeType": "text/markdown",
            "text": skill.body or skill.summary,
        }
    artifact = _mcp_artifact_resource_content(
        uri,
        output_root=output_root,
        mode=mode,
        query=query,
        start_line=start_line,
        line_count=line_count,
        max_chars=max_chars,
    )
    if artifact is not None:
        return artifact
    return None


def _mcp_artifact_resource_content(
    uri: str,
    *,
    output_root: Path,
    mode: str,
    query: str,
    start_line: int,
    line_count: int,
    max_chars: int,
) -> dict[str, Any] | None:
    path = _mcp_resource_path(uri, output_root=output_root)
    if path is None or not path.exists() or not path.is_file():
        return None
    resolved = path.resolve()
    allowed_roots = (
        Path.cwd().resolve(),
        output_root.resolve(),
        (Path.cwd() / "runtime").resolve(),
        (Path.cwd() / "artifacts").resolve(),
    )
    if not any(_is_relative_to_path(resolved, root) for root in allowed_roots):
        return None
    artifact_hash = f"sha256:{_sha256_file(resolved)}"
    payload = _focused_file_slice(
        resolved,
        mode=mode,
        query=query,
        start_line=start_line,
        line_count=line_count,
        max_chars=max_chars,
    )
    payload.update(
        {
            "schema_version": "netsec.tool_runtime_resource_slice/1",
            "uri": uri,
            "resolved_uri": str(resolved),
            "artifact_hash": artifact_hash,
            "byte_count": resolved.stat().st_size,
            "policy": "focused artifact/resource read; raw files stay outside the main prompt unless explicitly requested",
        }
    )
    return {
        "uri": uri,
        "mimeType": "application/json",
        "text": json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
    }


def _mcp_resource_path(uri: str, *, output_root: Path) -> Path | None:
    text = str(uri or "").strip()
    if not text:
        return None

    def _normalized_artifact_relative(value: Path) -> Path:
        # netsec://artifacts/artifacts/runs/... is a common duplicated form;
        # collapse only the clearly redundant outer segment.
        if len(value.parts) >= 2 and value.parts[0] == "artifacts" and value.parts[1] == "runs":
            return Path(*value.parts[1:])
        return value

    def _run_id_identity(value: str) -> str:
        return re.sub(r"[-_]+", "_", value.casefold())

    def _resolve_under(root: Path, relative: Path) -> Path | None:
        candidate = (root / relative).resolve()
        if candidate.exists():
            return candidate
        parts = relative.parts
        if len(parts) < 3 or parts[0] != "runs":
            return None
        runs_root = root / "runs"
        if not runs_root.is_dir():
            return None
        wanted = _run_id_identity(parts[1])
        matches = [
            path
            for path in runs_root.iterdir()
            if path.is_dir() and _run_id_identity(path.name) == wanted
        ]
        if len(matches) != 1:
            return None
        normalized_candidate = (matches[0] / Path(*parts[2:])).resolve()
        return normalized_candidate if normalized_candidate.exists() else None

    if text.startswith("netsec://"):
        parsed = urlparse(text)
        if parsed.netloc not in {"artifacts", "artifact"} or not parsed.path.strip("/"):
            return None
        relative = _normalized_artifact_relative(Path(unquote(parsed.path.lstrip("/"))))
        for root in (Path.cwd() / "artifacts", output_root / "artifacts"):
            candidate = _resolve_under(root, relative)
            if candidate is not None:
                return candidate
        return None
    path = Path(text)
    if path.is_absolute():
        return path
    relative = _normalized_artifact_relative(path)
    cwd_candidate = _resolve_under(Path.cwd(), relative)
    if cwd_candidate is not None:
        return cwd_candidate
    output_candidate = _resolve_under(output_root, relative)
    if output_candidate is not None:
        return output_candidate
    return (Path.cwd() / relative).resolve()


def _focused_file_slice(
    path: Path,
    *,
    mode: str,
    query: str,
    start_line: int,
    line_count: int,
    max_chars: int,
) -> dict[str, Any]:
    normalized = str(mode or "head").strip().lower()
    if normalized == "tail":
        return _focused_file_tail(path, line_count=line_count, max_chars=max_chars)
    if normalized == "range":
        return _focused_file_range(path, start_line=start_line, line_count=line_count, max_chars=max_chars)
    if normalized == "grep":
        return _focused_file_grep(path, query=query, max_matches=min(line_count, 200), max_chars=max_chars)
    if normalized == "jsonpath":
        return _focused_file_jsonpath(path, query=query or "$", max_chars=max_chars)
    if normalized == "full":
        text = path.read_text(encoding="utf-8", errors="replace")
        sliced, truncated = _slice_chars(text, max_chars=max_chars)
        return {
            "mode": "full",
            "status": "ok",
            "line_count": len(text.splitlines()) or 1,
            "returned_line_start": 1 if text else None,
            "returned_line_end": len(text.splitlines()) or (1 if text else None),
            "text": redact_text(sliced),
            "truncated": truncated,
        }
    return _focused_file_head(path, line_count=line_count, max_chars=max_chars)


def _focused_file_head(path: Path, *, line_count: int, max_chars: int) -> dict[str, Any]:
    rows: list[str] = []
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            total += 1
            if len(rows) < line_count:
                rows.append(line.rstrip("\n"))
    text, truncated = _slice_chars("\n".join(rows), max_chars=max_chars)
    return {
        "mode": "head",
        "status": "ok",
        "line_count": total,
        "returned_line_start": 1 if rows else None,
        "returned_line_end": len(rows) if rows else None,
        "text": redact_text(text),
        "truncated": truncated or total > len(rows),
    }


def _focused_file_tail(path: Path, *, line_count: int, max_chars: int) -> dict[str, Any]:
    rows: deque[tuple[int, str]] = deque(maxlen=line_count)
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            total += 1
            rows.append((total, line.rstrip("\n")))
    selected = list(rows)
    text, truncated = _slice_chars("\n".join(line for _, line in selected), max_chars=max_chars)
    return {
        "mode": "tail",
        "status": "ok",
        "line_count": total,
        "returned_line_start": selected[0][0] if selected else None,
        "returned_line_end": selected[-1][0] if selected else None,
        "text": redact_text(text),
        "truncated": truncated or total > len(selected),
    }


def _focused_file_range(path: Path, *, start_line: int, line_count: int, max_chars: int) -> dict[str, Any]:
    start = max(1, start_line)
    end = start + line_count - 1
    rows: list[tuple[int, str]] = []
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            total += 1
            if start <= total <= end:
                rows.append((total, line.rstrip("\n")))
    text, truncated = _slice_chars("\n".join(line for _, line in rows), max_chars=max_chars)
    return {
        "mode": "range",
        "status": "ok",
        "line_count": total,
        "returned_line_start": rows[0][0] if rows else None,
        "returned_line_end": rows[-1][0] if rows else None,
        "text": redact_text(text),
        "truncated": truncated or bool(rows and rows[-1][0] < total),
    }


def _focused_file_grep(path: Path, *, query: str, max_matches: int, max_chars: int) -> dict[str, Any]:
    if not query:
        return {"mode": "grep", "status": "unsupported", "matches": [], "text": "", "truncated": False}
    pattern = re.compile(query[6:] if query.startswith("regex:") else re.escape(query), re.IGNORECASE)
    matches: list[dict[str, Any]] = []
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            total += 1
            text = line.rstrip("\n")
            if pattern.search(text):
                matches.append({"line_number": total, "text": redact_text(text)})
                if len(matches) >= max_matches:
                    break
    rendered, truncated = _slice_chars("\n".join(f"{item['line_number']}: {item['text']}" for item in matches), max_chars=max_chars)
    return {
        "mode": "grep",
        "status": "ok",
        "line_count": total,
        "matches": matches,
        "text": rendered,
        "truncated": truncated or len(matches) >= max_matches,
    }


def _focused_file_jsonpath(path: Path, *, query: str, max_chars: int) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        selected = _simple_jsonpath(value, query)
    except (json.JSONDecodeError, ValueError) as exc:
        return {"mode": "jsonpath", "status": "error", "error": str(exc), "text": "", "truncated": False}
    rendered, truncated = _slice_chars(json.dumps(selected, ensure_ascii=False, indent=2, sort_keys=True, default=str), max_chars=max_chars)
    return {
        "mode": "jsonpath",
        "status": "ok",
        "json_value": selected,
        "text": redact_text(rendered),
        "truncated": truncated,
    }


def _simple_jsonpath(value: Any, query: str) -> Any:
    text = str(query or "$").strip()
    try:
        matches = [match.value for match in parse_jsonpath(text).find(value)]
    except Exception as exc:  # jsonpath-ng exposes parser-specific exceptions.
        raise ValueError(f"invalid JSONPath {text!r}: {exc}") from exc
    if len(matches) == 1:
        return matches[0]
    return matches


def _slice_chars(text: str, *, max_chars: int) -> tuple[str, bool]:
    if len(text) <= max_chars:
        return text, False
    return text[:max_chars] + "\n...[resource slice truncated]", True


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_relative_to_path(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def mcp_prompt_descriptors(*, config_path: str | Path, tools_path: str | Path) -> list[dict[str, Any]]:
    _ = config_path
    _ = tools_path
    return [
        {
            "name": "netsec-run-brief",
            "title": "NetSec run brief",
            "description": "Summarize the current run scope, phase, and latest context for operator handoff.",
            "arguments": [],
        },
        {
            "name": "netsec-skill-brief",
            "title": "NetSec skill brief",
            "description": "Summarize reusable skill guidance for the current run and selected target.",
            "arguments": [],
        },
        {
            "name": "netsec-knowledge-brief",
            "title": "NetSec knowledge brief",
            "description": "Summarize the current knowledge catalog and cited retrieval results for the latest run.",
            "arguments": [],
        },
        {
            "name": "netsec-metasploit-brief",
            "title": "NetSec Metasploit brief",
            "description": "Summarize the latest persisted Metasploit RPC/session state.",
            "arguments": [],
        },
        {
            "name": "netsec-trace-brief",
            "title": "NetSec trace brief",
            "description": "Summarize recent model turns, tool calls, failures, gates, checkpoints, and skill recommendations.",
            "arguments": [],
        },
        {
            "name": "netsec-tool-service-brief",
            "title": "NetSec tool service brief",
            "description": "Explain the capability-level Kali tool service, registration templates, and policy boundaries.",
            "arguments": [],
        },
        {
            "name": "netsec-evidence-judge-brief",
            "title": "NetSec evidence judge brief",
            "description": "Evidence level taxonomy and judging rules for the unified evidence judge.",
            "arguments": [],
        },
    ]


def mcp_prompt_content(
    name: str,
    *,
    config_path: str | Path,
    tools_path: str | Path,
    registry: ToolRegistry | None = None,
) -> dict[str, Any] | None:
    config = load_app_config(config_path)
    output_root = Path(config.run.output_dir)
    if name == "netsec-tool-service-brief":
        registry = registry or ToolRegistry.from_file(tools_path)
        return {
            "name": name,
            "messages": [
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "tool_service": {
                                "kind": "capability_level_kali_tool_service",
                                "call_path": "LLM -> stable function tools -> Tool Runtime tool_call -> registry -> policy -> executor -> parser -> evidence/session",
                                "cache_pattern": (
                                    "The main Agent prompt keeps a stable prefix and append-only deltas. "
                                    "Use tool_search/tool_detail/resource_read instead of expecting all schemas, state, or raw evidence in every turn."
                                ),
                                "not_allowed": [
                                    "raw /usr/bin exposure",
                                    "bypassing registered adapters or registered shell tools",
                                    "bypassing scope/mode/gate policy",
                                ],
                                "shell_tools": {
                                    "kali_bash_exec": (
                                        "Persistent Kali operator shell for setup, dependency installation, helper scripts, "
                                        "payload wrappers, listeners, PoC iteration, and before/after target proof. "
                                        "Use kali_bash_status/kali_bash_kill for background jobs."
                                    ),
                                    "local_shell_command": (
                                        "One-shot Kali-side execution surface for simple setup or inspection commands; "
                                        "prefer kali_bash_exec when state, cwd/env, stdin, background jobs, or iterative scripts matter."
                                    ),
                                    "target_shell_command": (
                                        "Target-evidence execution surface when explicit target metadata helps "
                                        "produce L4/L5 proof; still executed through Tool Runtime tool_call."
                                    ),
                                },
                            },
                            "inventory": discover_known_tools(registry),
                            "registration_templates": registration_templates_for_available_tools(
                                registry,
                                include_registered=True,
                                require_available=False,
                            ),
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                }
            ],
        }
    if name == "netsec-evidence-judge-brief":
        return {
            "name": name,
            "messages": [
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "role": "evidence_judge",
                            "taxonomy": {
                                "banner": "Service banner or fingerprint only; low confidence, no interaction proof.",
                                "attempted": "Request/payload delivered but no target-side confirmation.",
                                "callback": "Out-of-band callback/interaction observed from the target.",
                                "readback": "Target response reflects input or state controlled by the probe.",
                                "session": "Authenticated session or state established on the target.",
                                "success": "Full exploitation/impact confirmed with target-bound evidence.",
                            },
                            "rules": [
                                "Level each evidence_ref independently; never promote a ref without target-bound proof.",
                                "Do not invent ids; if a ref is missing from the index, keep it needs_evidence and report the gap.",
                                "Readback/callback/session refs can support L4/L5; banner-only refs stay evidence_only.",
                                "Output a JSON array of verdicts with ref id, level, reason, and evidence_ids.",
                            ],
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                }
            ],
        }
    latest = _latest_session(output_root)
    if latest is None:
        return {
            "name": name,
            "messages": [
                {
                    "role": "assistant",
                    "content": "No run is available yet. Start a run first, then request the prompt again.",
                }
            ],
        }
    run_id, session = latest
    state_index = session.load_session_index()
    if name == "netsec-run-brief":
        return {
            "name": name,
            "messages": [
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "run_id": run_id,
                            "session_index": state_index,
                            "latest_context": session.load_context_snapshot(),
                            "latest_recap": session.load_recap(),
                            "latest_checkpoint": session.load_latest_checkpoint(),
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                }
            ],
        }
    if name == "netsec-skill-brief":
        skills_root = _skills_root(output_root)
        return {
            "name": name,
            "messages": [
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "run_id": run_id,
                            "skills": load_skill_memory(
                                skills_root=skills_root,
                                max_skills=8,
                                include_registry_skills=True,
                            ),
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                }
            ],
        }
    if name == "netsec-knowledge-brief":
        registry = knowledge_registry_for_roots()
        return {
            "name": name,
            "messages": [
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "run_id": run_id,
                            "knowledge": search_knowledge(
                                query="",
                                max_results=8,
                                include_untrusted=False,
                                registry=registry,
                            ),
                            "catalog": [
                                {
                                    "source_id": source.source_id,
                                    "title": source.title,
                                    "source_type": source.source_type.value,
                                    "status": source.status.value,
                                    "trust_level": source.trust_level.value,
                                    "ttl_state": source.ttl_state(),
                                }
                                for source in registry.list_sources()
                            ],
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                }
            ],
        }
    if name == "netsec-metasploit-brief":
        return {
            "name": name,
            "messages": [
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "run_id": run_id,
                            "metasploit_state": session.load_metasploit_state(),
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                }
            ],
        }
    if name == "netsec-trace-brief":
        return {
            "name": name,
            "messages": [
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "run_id": run_id,
                            "replay_summary": session.build_replay_summary(limit=12),
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                }
            ],
        }
    return None


def _tool_annotations(registry: ToolRegistry, tool_id: str) -> dict[str, Any]:
    tool = registry.get(tool_id)
    read_only = tool.risk_level in {"low"} and not tool.requires_human_gate
    destructive = tool.risk_level in {"critical"} or tool.requires_human_gate
    return {
        "title": _title_from_tool_id(tool.id),
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "openWorldHint": False,
        "category": tool.category,
        "riskLevel": tool.risk_level,
        "phases": list(tool.phases),
        "requiresHumanGate": tool.requires_human_gate,
        "requiresPolicyDecision": tool.requires_policy_decision,
    }


def _bootstrap_annotations(tool_id: str) -> dict[str, Any]:
    return {
        "title": _title_from_tool_id(tool_id),
        "readOnlyHint": tool_id != "tool_call",
        "destructiveHint": False,
        "openWorldHint": tool_id == "online_search",
        "category": "tool_runtime_bootstrap",
        "riskLevel": "low",
        "requiresHumanGate": False,
        "requiresPolicyDecision": False,
    }


def _registry_index_tools(registry: ToolRegistry, *, phase: str | None = None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for tool in registry.list(phase=phase, include_hidden=False):
        items.append(
            {
                "function": {
                    "name": provider_tool_function_name(tool.id),
                    "description": f"{tool.category}; risk={tool.risk_level}; detail via tool_detail.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "reason": {
                                "type": "string",
                                "description": "Why this capability is relevant. Use tool_detail for full schema before direct execution.",
                            }
                        },
                        "required": ["reason"],
                        "additionalProperties": False,
                    },
                }
            }
        )
    return items


def _tokenize(text: str) -> list[str]:
    return [part.lower() for part in str(text).replace("_", " ").replace("-", " ").split() if part.strip()]


CONTEXT_CONCEPT_IDS = {
    "attack_path_manager",
    "primary_control_path",
    "attack_surface_queue",
    "risk_mode_policy",
    "control_proof_sequence",
    "kali_shell_workspace",
    "working_window",
    "runtime_delta",
}


def _unknown_tool_payload(tool_id: str, registry: ToolRegistry) -> dict[str, Any]:
    terms = _tokenize(tool_id)
    suggestions = search_registered_tools(registry, query=" ".join(terms), limit=6) if terms else []
    conceptual = tool_id in CONTEXT_CONCEPT_IDS
    if conceptual:
        error = (
            f"{tool_id} is runtime context, not a callable tool. "
            "Read it from netsec://current-context or use its guidance to choose a real registered tool."
        )
    else:
        error = f"Unknown tool_id: {tool_id}. It is not registered and is not a Tool Runtime bootstrap tool."
    return {
        "type": "unknown_tool_call",
        "tool_id": tool_id,
        "error": error,
        "summary": (
            f"Invalid tool selection: {tool_id} is not callable. "
            "Use tool_search/tool_detail/resource_read, then execute a registered tool through tool_call."
        ),
        "conceptual_context_id": conceptual,
        "suggested_bootstrap_tools": ["tool_search", "tool_detail", "resource_read", "prompt_get", "online_search", "tool_call"],
        "suggested_registered_tools": suggestions,
        "retry_guidance": (
            "Do not retry the same unknown tool_id. If you need state, call resource_read with "
            "netsec://current-context or netsec://current-session. If you need an action, call tool_search "
            "or tool_detail and then tool_call with a registered tool_id."
        ),
    }


def _safe_artifact_name(value: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in str(value).strip())
    return safe[:80] or "unknown"


def _bounded_int(value: Any, *, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    return max(minimum, min(maximum, parsed))


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _bootstrap_command(tool_id: str, arguments: dict[str, Any]) -> list[str]:
    if tool_id == "tool_call":
        return ["tool-runtime", "tool_call", str(arguments.get("tool_id") or "")]
    if tool_id == "resource_read":
        return ["tool-runtime", "resource_read", str(arguments.get("uri") or "")]
    if tool_id == "prompt_get":
        return ["tool-runtime", "prompt_get", str(arguments.get("name") or "")]
    if tool_id == "tool_detail":
        return ["tool-runtime", "tool_detail", str(arguments.get("tool_id") or "")]
    if tool_id == "online_search":
        return ["tool-runtime", "online_search", str(arguments.get("query") or "")]
    return ["tool-runtime", "tool_search", str(arguments.get("query") or "")]


def _bootstrap_decision(tool_id: str, arguments: dict[str, Any]) -> PolicyDecision:
    return PolicyDecision(
        Decision.ALLOW,
        ("Allowed by Tool Runtime bootstrap service; nested tool_call still evaluates registered tool policy.",),
        ToolCall(tool_id, dict(arguments), reason=str(arguments.get("reason") or "tool_runtime bootstrap")),
    )


def _bootstrap_summary(tool_id: str, payload: dict[str, Any], *, status: str) -> str:
    if status != "success":
        return str(payload.get("error") or f"{tool_id} failed")
    if tool_id == "tool_search":
        return f"Tool search returned {len(payload.get('results') or [])} result(s)."
    if tool_id == "tool_detail":
        tool = payload.get("tool") if isinstance(payload.get("tool"), dict) else {}
        return f"Loaded tool detail for {tool.get('id', '')}."
    if tool_id == "resource_read":
        resource = payload.get("resource") if isinstance(payload.get("resource"), dict) else {}
        return f"Read Tool Runtime resource {resource.get('uri', '')}."
    if tool_id == "prompt_get":
        prompt = payload.get("prompt") if isinstance(payload.get("prompt"), dict) else {}
        return f"Loaded Tool Runtime prompt {prompt.get('name', '')}."
    if tool_id == "online_search":
        search = payload.get("search") if isinstance(payload.get("search"), dict) else {}
        return f"Direct-HTTP online search returned {len(search.get('results') or [])} cited result(s)."
    if tool_id == "tool_call":
        return f"Executed nested registered tool {payload.get('tool_id', '')} through Tool Runtime tool_call."
    return f"{tool_id} completed."


def _compact_nested_tool_result(structured: Any) -> dict[str, Any]:
    if not isinstance(structured, dict):
        return {}
    output = structured.get("output") if isinstance(structured.get("output"), dict) else {}
    decision = structured.get("policy_decision") if isinstance(structured.get("policy_decision"), dict) else {}
    tool = structured.get("tool") if isinstance(structured.get("tool"), dict) else {}
    parsed = output.get("parsed_findings") if isinstance(output.get("parsed_findings"), list) else []
    return {
        "tool": {
            "id": tool.get("id") or output.get("tool_id"),
            "category": tool.get("category"),
            "risk_level": tool.get("risk_level"),
            "requires_human_gate": tool.get("requires_human_gate"),
            "hidden": tool.get("hidden"),
        },
        "policy_decision": {
            "decision": decision.get("decision"),
            "reasons": list(decision.get("reasons") or [])[:4],
        },
        "output": {
            "tool_id": output.get("tool_id"),
            "status": output.get("status"),
            "returncode": output.get("returncode"),
            "summary": _compact_text(output.get("summary") or output.get("stderr") or "", limit=500),
            "stderr_preview": _compact_text(output.get("stderr") or "", limit=300),
            "artifact_paths": list(output.get("artifact_paths") or [])[:4],
            "parsed_findings": compact_findings_for_prompt(parsed, limit=6),
        },
        "run_dir": structured.get("run_dir"),
    }


def _structured_output_payload(output: ToolOutput) -> dict[str, Any]:
    return {
        "tool_id": output.tool_id,
        "command": list(output.command[:8]),
        "status": output.status,
        "returncode": output.returncode,
        "stdout": _compact_text(output.stdout, limit=MAX_STRUCTURED_OUTPUT_TEXT_CHARS),
        "stdout_chars": len(output.stdout or ""),
        "stderr": _compact_text(output.stderr, limit=MAX_STRUCTURED_OUTPUT_TEXT_CHARS),
        "stderr_chars": len(output.stderr or ""),
        "started_at": output.started_at,
        "ended_at": output.ended_at,
        "artifact_paths": list(output.artifact_paths[:6]),
        "parsed_findings": compact_findings_for_prompt(output.parsed_findings, limit=6),
        "summary": _compact_text(output.summary, limit=800),
        "request_arguments": _compact_mapping(output.request_arguments),
        "detail_rule": "Full stdout/stderr and uncompressed findings are stored in evidence artifacts/session, not repeated through MCP structuredContent.",
    }


def _redacted_mapping(arguments: dict[str, Any]) -> dict[str, Any]:
    redacted: dict[str, Any] = {}
    for key, value in arguments.items():
        if any(secret in str(key).lower() for secret in ("pass", "password", "token", "secret", "key")):
            redacted[key] = "***REDACTED***"
        elif isinstance(value, dict):
            redacted[key] = _redacted_mapping(value)
        else:
            redacted[key] = value
    return redacted


def _compact_mapping(arguments: dict[str, Any]) -> dict[str, Any]:
    compact: dict[str, Any] = {}
    for index, (key, value) in enumerate((arguments or {}).items()):
        if index >= 12:
            compact["..."] = f"{len(arguments) - 12} more key(s)"
            break
        if isinstance(value, dict):
            compact[str(key)] = _compact_mapping(value)
        elif isinstance(value, (list, tuple, set)):
            compact[str(key)] = [_compact_text(item, limit=160) for item in list(value)[:8]]
            if len(value) > 8:
                compact[str(key)].append(f"...[{len(value) - 8} more item(s)]")
        else:
            compact[str(key)] = _compact_text(value, limit=220)
    return compact


def _compact_text(value: Any, *, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 15].rstrip() + " ...[truncated]"


def _title_from_tool_id(tool_id: str) -> str:
    return " ".join(part.capitalize() for part in tool_id.split("_"))


def _skills_root(output_root: Path) -> Path:
    sibling = output_root.parent / "skills"
    return sibling if sibling.exists() else output_root / "skills"


def _summarize_runs(output_root: Path) -> list[dict[str, Any]]:
    if not output_root.exists():
        return []
    records: list[dict[str, Any]] = []
    for run_dir in sorted((path for path in output_root.iterdir() if path.is_dir()), key=lambda path: path.stat().st_mtime_ns, reverse=True):
        run_id = run_dir.name
        state_path = run_dir / "run-state.json"
        session = _load_session_for_run(output_root, run_id)
        state: dict[str, Any] = {}
        if state_path.exists():
            try:
                state = json.loads(state_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                state = {}
        intent = state.get("intent") if isinstance(state.get("intent"), dict) else {}
        summary = state.get("summary") if isinstance(state.get("summary"), dict) else {}
        index = session.load_session_index() if session is not None and session.has_session_data() else {}
        records.append(
            {
                "run_id": run_id,
                "path": str(run_dir),
                "updated_at": index.get("updated_at") or state.get("updated_at") or "",
                "mode": str(intent.get("mode") or index.get("mode") or ""),
                "planner": str(intent.get("planner") or index.get("planner") or ""),
                "phase": str(state.get("phase") or index.get("latest_phase") or ""),
                "target": str(state.get("selected_target") or index.get("selected_target") or ""),
                "turn_count": int(index.get("turn_count", 0) or 0),
                "checkpoint_count": int(index.get("checkpoint_count", 0) or 0),
                "resume_ready": bool(index.get("resume_ready", False)),
                "latest_checkpoint": str(index.get("latest_checkpoint") or ""),
                "latest_step_index": int(index.get("latest_step_index", 0) or 0),
                "l1_discovery": bool(summary.get("l1_discovery", False)),
                "l2_hypothesis": bool(summary.get("l2_hypothesis", False)),
                "l3_validation": bool(summary.get("l3_validation", False)),
                "report_path": str(run_dir / "report.md") if (run_dir / "report.md").exists() else "",
                "session_path": str(run_dir / "session" / "session.json") if (run_dir / "session" / "session.json").exists() else "",
                "has_state": state_path.exists(),
                "has_session": bool(session and session.has_session_data()),
            }
        )
    records.sort(key=lambda item: (str(item.get("updated_at") or ""), str(item.get("run_id") or "")), reverse=True)
    return records


def _latest_session(output_root: Path) -> tuple[str, SessionStore] | None:
    runs = _summarize_runs(output_root)
    if not runs:
        return None
    run_id = str(runs[0].get("run_id") or "")
    if not run_id:
        return None
    session = _load_session_for_run(output_root, run_id)
    if session is None:
        return None
    return run_id, session


def _load_session_for_run(output_root: Path, run_id: str) -> SessionStore | None:
    run_dir = output_root / run_id
    if not run_dir.exists():
        return None
    session = SessionStore.open_existing(run_dir, run_id)
    return session if session.has_session_data() else None


def _session_runtime_summary(session: SessionStore | None, run_id: str) -> dict[str, Any]:
    if session is None:
        return {"run_id": run_id, "has_session": False}
    return {
        "run_id": run_id,
        "has_session": True,
        "session_index": session.load_session_index(),
        "resume_ready": bool(session.load_session_index().get("resume_ready", False)),
        "checkpoint_count": len(session.list_checkpoint_summaries()),
    }
