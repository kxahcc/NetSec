from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, Field


class AgentFrameworkDependencyError(RuntimeError):
    """Raised when LangChain adapters are requested before dependencies are installed."""


ToolRuntimeCaller = Callable[[str, dict[str, Any]], Any]
KnowledgeSearchCaller = Callable[[str, dict[str, Any]], list[dict[str, Any]]]


class ToolSearchInput(BaseModel):
    query: str = Field(default="", description="Capability, phase, tool name, service, or objective to search.")
    phase: str = Field(default="", description="Optional NetSec phase used to scope visible tools.")
    max_results: int = Field(default=8, ge=1, le=50)


class ToolDetailInput(BaseModel):
    tool_id: str = Field(description="Registered native Tool Runtime tool id or reviewed external MCP tool id.")


class ResourceReadInput(BaseModel):
    uri: str = Field(description="Tool Runtime resource URI to load on demand.")
    mode: str = Field(default="head", description="Focused read mode: head, tail, range, grep, jsonpath, or full.")
    query: str = Field(default="", description="grep pattern or jsonpath query when mode requires it.")
    start_line: int | None = Field(default=None, ge=1, description="1-based start line for range reads.")
    line_count: int = Field(default=80, ge=1, le=2000, description="Maximum number of lines to read.")
    max_chars: int = Field(default=8000, ge=1, le=200_000, description="Maximum returned characters.")


class PromptGetInput(BaseModel):
    name: str = Field(description="Tool Runtime prompt name.")


class ToolCallInput(BaseModel):
    tool_id: str = Field(description="Registered tool id to execute through NetSec Tool Runtime.")
    arguments: dict[str, Any] = Field(default_factory=dict, description="Tool arguments validated by NetSec Tool Runtime.")
    reason: str = Field(default="", description="Short evidence-backed reason for this call.")


def build_tool_runtime_langchain_tools(caller: ToolRuntimeCaller) -> list[Any]:
    """Expose NetSec Tool Runtime bootstrap functions as LangChain StructuredTools.

    The wrapped caller must still enforce ScopeGuard, PolicyEngine, Human Gate,
    parser and EvidenceStore semantics. LangChain owns tool-call plumbing, not
    security authority.
    """

    try:
        from langchain_core.tools import StructuredTool
    except ImportError as exc:  # pragma: no cover - exercised when optional deps absent
        raise AgentFrameworkDependencyError(
            "LangChain Core is not installed. Install requirements.txt before enabling LangChain tool adapters."
        ) from exc

    def tool_search(query: str = "", phase: str = "", max_results: int = 8) -> str:
        """Search NetSec Tool Runtime for phase-scoped capabilities."""

        return _json(caller("tool_search", {"query": query, "phase": phase, "max_results": max_results}))

    def tool_detail(tool_id: str) -> str:
        """Load exact schema, risk, parser and usage metadata for one NetSec tool."""

        return _json(caller("tool_detail", {"tool_id": tool_id}))

    def resource_read(
        uri: str,
        mode: str = "head",
        query: str = "",
        start_line: int | None = None,
        line_count: int = 80,
        max_chars: int = 8000,
    ) -> str:
        """Read deferred NetSec runtime resource content by URI."""

        return _json(
            caller(
                "resource_read",
                {
                    "uri": uri,
                    "mode": mode,
                    "query": query,
                    "start_line": start_line,
                    "line_count": line_count,
                    "max_chars": max_chars,
                },
            )
        )

    def prompt_get(name: str) -> str:
        """Load a NetSec runtime prompt template by name."""

        return _json(caller("prompt_get", {"name": name}))

    def tool_call(tool_id: str, arguments: dict[str, Any] | None = None, reason: str = "") -> str:
        """Execute a registered NetSec tool through policy, parser, session and evidence wrappers."""

        return _json(caller("tool_call", {"tool_id": tool_id, "arguments": arguments or {}, "reason": reason}))

    return [
        StructuredTool.from_function(
            func=tool_search,
            name="tool_search",
            description="Search NetSec native Tool Runtime and reviewed external connector capabilities.",
            args_schema=ToolSearchInput,
        ),
        StructuredTool.from_function(
            func=tool_detail,
            name="tool_detail",
            description="Inspect exact NetSec tool schema, risk, policy and parser metadata before calling a tool.",
            args_schema=ToolDetailInput,
        ),
        StructuredTool.from_function(
            func=resource_read,
            name="resource_read",
            description="Read deferred session/context/evidence/tool resources without bloating the main prompt.",
            args_schema=ResourceReadInput,
        ),
        StructuredTool.from_function(
            func=prompt_get,
            name="prompt_get",
            description="Load a NetSec prompt/profile fragment through Tool Runtime.",
            args_schema=PromptGetInput,
        ),
        StructuredTool.from_function(
            func=tool_call,
            name="tool_call",
            description="Execute a registered native Tool Runtime adapter or reviewed external MCP connector tool.",
            args_schema=ToolCallInput,
        ),
    ]


def build_prompt_template(template: str, *, input_variables: list[str] | None = None) -> Any:
    try:
        from langchain_core.prompts import PromptTemplate
    except ImportError as exc:  # pragma: no cover - exercised when optional deps absent
        raise AgentFrameworkDependencyError(
            "LangChain Core is not installed. Install requirements.txt before enabling PromptTemplate adapters."
        ) from exc
    return PromptTemplate.from_template(template) if input_variables is None else PromptTemplate(
        template=template,
        input_variables=input_variables,
    )


def build_knowledge_search_runnable(search: KnowledgeSearchCaller) -> Any:
    """Wrap Knowledge Gateway search as a LangChain Runnable returning cited Documents."""

    try:
        from langchain_core.documents import Document
        from langchain_core.runnables import RunnableLambda
    except ImportError as exc:  # pragma: no cover - exercised when optional deps absent
        raise AgentFrameworkDependencyError(
            "LangChain Core is not installed. Install requirements.txt before enabling Knowledge Runnable adapters."
        ) from exc

    def run(payload: str | dict[str, Any]) -> list[Any]:
        if isinstance(payload, str):
            query = payload
            filters: dict[str, Any] = {}
        else:
            query = str(payload.get("query") or "")
            filters = dict(payload.get("filters") or {})
        hits = search(query, filters)
        documents = []
        for hit in hits:
            citation = hit.get("citation") if isinstance(hit.get("citation"), dict) else {}
            chunk = hit.get("chunk") if isinstance(hit.get("chunk"), dict) else {}
            source = hit.get("source") if isinstance(hit.get("source"), dict) else {}
            documents.append(
                Document(
                    page_content=str(chunk.get("text") or hit.get("text") or ""),
                    metadata={
                        "source_id": str(source.get("source_id") or hit.get("source_id") or ""),
                        "chunk_id": str(chunk.get("chunk_id") or hit.get("chunk_id") or ""),
                        "citation": citation,
                        "trust_level": str(citation.get("trust_level") or source.get("trust_level") or ""),
                        "ttl_state": str(citation.get("ttl_state") or ""),
                        "usage_policy": str(citation.get("usage_policy") or ""),
                        "information_source": "knowledge",
                        "evidence_eligible": False,
                    },
                )
            )
        return documents

    return RunnableLambda(run)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, default=str)
