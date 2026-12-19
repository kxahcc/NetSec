from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import date, datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .langchain_adapters import AgentFrameworkDependencyError, KnowledgeSearchCaller, build_knowledge_search_runnable, build_prompt_template
from .state import NetSecAgentGlobalState


class AgentContextAssemblyInput(BaseModel):
    model_config = ConfigDict(extra="allow")

    schema_version: Literal["netsec.agent_context_assembly_input/1"] = "netsec.agent_context_assembly_input/1"
    global_state: NetSecAgentGlobalState = Field(default_factory=NetSecAgentGlobalState)
    agent_role: str = "supervisor"
    current_phase: str = ""
    objective: str = ""
    context_plan: dict[str, Any] = Field(default_factory=dict)
    tool_catalog: dict[str, Any] = Field(default_factory=dict)
    knowledge_query: str = ""
    knowledge_filters: dict[str, Any] = Field(default_factory=dict)
    max_knowledge_results: int = Field(default=5, ge=0, le=20)
    selected_skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    available_skill_catalog: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    forced_skill_contents: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    conversation_memory_refs: tuple[str, ...] = Field(default_factory=tuple)
    extra_context: dict[str, Any] = Field(default_factory=dict)
    retrieval_guard: dict[str, Any] = Field(default_factory=dict)


class KnowledgeRetrievalGuardState(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.knowledge_retrieval_guard/1"] = "netsec.knowledge_retrieval_guard/1"
    session_id: str = ""
    round_limit: int = Field(default=4, ge=1, le=20)
    rounds_used: int = Field(default=0, ge=0)
    token_budget: int = Field(default=6000, ge=256, le=100_000)
    tokens_used: int = Field(default=0, ge=0)
    timeout_seconds: float = Field(default=20.0, ge=0.5, le=120.0)
    failure_threshold: int = Field(default=2, ge=1, le=10)
    consecutive_failures: int = Field(default=0, ge=0)
    circuit_open: bool = False
    last_failure: str = ""


class AgentContextAssemblyOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_context_assembly/1"] = "netsec.agent_context_assembly/1"
    agent_role: str
    current_phase: str
    objective: str
    context_fingerprint: str
    system_prompt: str
    task_prompt: str
    context_sections: dict[str, Any] = Field(default_factory=dict)
    context_contract: dict[str, Any] = Field(default_factory=dict)
    retrieval_documents: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    citations: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    tool_contract: dict[str, Any] = Field(default_factory=dict)
    compression_policy: dict[str, Any] = Field(default_factory=dict)
    retrieval_guard: KnowledgeRetrievalGuardState = Field(default_factory=KnowledgeRetrievalGuardState)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


CONTEXT_SECTION_CONTRACT: dict[str, Any] = {
    "schema_version": "netsec.agent_context_sections/1",
    "sections": {
        "pinned_refs": {"lane": "pinned"},
        "hot_refs": {"lane": "hot"},
        "retrieved_refs": {"lane": "retrieved"},
        "information_sources": {"lane": "retrieved"},
        "skill_context": {"lane": "retrieved"},
        "deferred_refs": {"lane": "deferred"},
        "extra_context": {"lane": "extension"},
    },
}


def validate_context_sections(sections: dict[str, Any]) -> dict[str, Any]:
    """Return the context-section contract audit for one assembly output."""

    expected = tuple(CONTEXT_SECTION_CONTRACT["sections"])
    actual = tuple(sections)
    missing = tuple(key for key in expected if key not in sections)
    unknown = tuple(key for key in actual if key not in expected)
    return {
        "valid": not missing and not unknown,
        "missing": list(missing),
        "unknown": list(unknown),
        "required_sections": list(expected),
    }


def build_agent_context_assembly_chain(
    *,
    knowledge_search: KnowledgeSearchCaller | None = None,
) -> Any:
    """Build an LCEL chain that assembles model-facing NetSec Agent context.

    The chain intentionally does not call a chat model. It prepares the compact
    prompt/context envelope consumed by Supervisor, Web Asset and Host Pentest
    agents. Tool execution, search import, evidence mutation and Skill publish
    remain behind first-party services.
    """

    try:
        from langchain_core.runnables import RunnableLambda
    except ImportError as exc:  # pragma: no cover - exercised when optional deps absent
        raise AgentFrameworkDependencyError(
            "LangChain Core is not installed. Install requirements.txt before enabling Agent context assembly chains."
        ) from exc

    knowledge_runnable = build_knowledge_search_runnable(knowledge_search) if knowledge_search else None

    normalize = RunnableLambda(_normalize_input)
    retrieve = RunnableLambda(lambda payload: _retrieve_context(payload, knowledge_runnable=knowledge_runnable))
    assemble = RunnableLambda(_assemble_output)
    return normalize | retrieve | assemble


def _normalize_input(payload: Any) -> dict[str, Any]:
    if isinstance(payload, AgentContextAssemblyInput):
        model = payload
    elif isinstance(payload, NetSecAgentGlobalState):
        model = AgentContextAssemblyInput(global_state=payload)
    elif isinstance(payload, dict):
        model = AgentContextAssemblyInput.model_validate(payload)
    else:
        raise TypeError(f"Unsupported Agent context assembly payload: {type(payload).__name__}")
    state = model.global_state
    role = model.agent_role or _role_from_state(state)
    phase = model.current_phase or state.current_phase
    objective = model.objective or model.context_plan.get("objective") or state.operator_intent or state.next_action
    query = model.knowledge_query or _knowledge_query_from_context(model, role=role, phase=phase)
    skill_refs = tuple(_dedupe([*state.skill_refs, *state.loaded_skill_names, *model.selected_skill_refs]))
    memory_refs = tuple(_dedupe([*state.conversation_memory_refs, *model.conversation_memory_refs]))
    return {
        "input": model.model_copy(
            update={
                "agent_role": role,
                "current_phase": phase,
                "objective": str(objective or ""),
                "knowledge_query": query,
                "selected_skill_refs": skill_refs,
                "conversation_memory_refs": memory_refs,
            }
        ),
        "retrieved_documents": [],
        "warnings": [],
        "retrieval_guard": _retrieval_guard(model),
    }


def _retrieve_context(payload: dict[str, Any], *, knowledge_runnable: Any | None) -> dict[str, Any]:
    model: AgentContextAssemblyInput = payload["input"]
    warnings = list(payload.get("warnings") or [])
    documents: list[Any] = []
    guard = KnowledgeRetrievalGuardState.model_validate(payload.get("retrieval_guard") or {})
    if knowledge_runnable is not None and model.knowledge_query and model.max_knowledge_results:
        blocked_reason = _retrieval_blocked_reason(guard)
        if blocked_reason:
            warnings.append(blocked_reason)
        else:
            guard = guard.model_copy(update={"rounds_used": guard.rounds_used + 1})
            executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="knowledge-retrieval")
            future = executor.submit(
                knowledge_runnable.invoke,
                {"query": model.knowledge_query, "filters": model.knowledge_filters},
            )
            try:
                raw_documents = list(future.result(timeout=guard.timeout_seconds))[: model.max_knowledge_results]
                documents, token_count, truncated = _fit_documents_to_budget(
                    raw_documents,
                    remaining_tokens=max(0, guard.token_budget - guard.tokens_used),
                )
                guard = guard.model_copy(
                    update={
                        "tokens_used": guard.tokens_used + token_count,
                        "consecutive_failures": 0,
                        "last_failure": "",
                    }
                )
                if truncated:
                    warnings.append("Knowledge retrieval results were truncated to the remaining session token budget.")
            except FutureTimeoutError:
                future.cancel()
                guard = _record_retrieval_failure(guard, f"timeout_after_{guard.timeout_seconds:g}s")
                warnings.append(f"Knowledge retrieval timed out after {guard.timeout_seconds:g}s; circuit state was updated.")
            except Exception as exc:
                guard = _record_retrieval_failure(guard, f"{type(exc).__name__}: {exc}"[:500])
                warnings.append(f"Knowledge retrieval failed with {type(exc).__name__}; circuit state was updated.")
            finally:
                executor.shutdown(wait=False, cancel_futures=True)
    elif not model.knowledge_query:
        warnings.append("Knowledge query is empty; context assembly will rely on state, Skills, tools, and memory.")
    else:
        warnings.append("Knowledge Runnable is not attached; retrieved context lane is skipped.")
    return {**payload, "retrieved_documents": documents, "warnings": warnings, "retrieval_guard": guard}


def _assemble_output(payload: dict[str, Any]) -> dict[str, Any]:
    model: AgentContextAssemblyInput = payload["input"]
    state = model.global_state
    documents = tuple(_document_record(document) for document in payload.get("retrieved_documents") or ())
    citations = tuple(record["metadata"].get("citation", {}) for record in documents if record["metadata"].get("citation"))
    warnings = list(payload.get("warnings") or [])
    warnings.extend(_context_warnings(model, retrieved_documents=documents))
    context_sections = _context_sections(model, documents=documents)
    context_contract = validate_context_sections(context_sections)
    tool_contract = _tool_contract(model.tool_catalog, context_plan=model.context_plan)
    compression_policy = _compression_policy(model, documents=documents)
    prompt_values = _render_prompts(
        agent_role=model.agent_role,
        current_phase=model.current_phase,
        objective=model.objective,
        state=state,
        context_sections=context_sections,
        tool_contract=tool_contract,
    )
    output = AgentContextAssemblyOutput(
        agent_role=model.agent_role,
        current_phase=model.current_phase,
        objective=model.objective,
        context_fingerprint=_fingerprint(
            {
                "state": state.model_dump(mode="json"),
                "context_plan": model.context_plan,
                "tool_contract": tool_contract,
                "sections": context_sections,
                "citations": citations,
            }
        ),
        system_prompt=prompt_values["system_prompt"],
        task_prompt=prompt_values["task_prompt"],
        context_sections=context_sections,
        context_contract=context_contract,
        retrieval_documents=documents,
        citations=citations,
        tool_contract=tool_contract,
        compression_policy=compression_policy,
        retrieval_guard=KnowledgeRetrievalGuardState.model_validate(payload.get("retrieval_guard") or {}),
        warnings=tuple(_dedupe(warnings)[:12]),
    )
    return output.model_dump(mode="json")


def _render_prompts(
    *,
    agent_role: str,
    current_phase: str,
    objective: str,
    state: NetSecAgentGlobalState,
    context_sections: dict[str, Any],
    tool_contract: dict[str, Any],
) -> dict[str, str]:
    system_template = build_prompt_template(
        (
            # No phase here: this template renders into the system message, i.e.
            # the claim-invariant cache prefix.  Embedding ``phase=`` made the head
            # change every time the run advanced a node, which invalidated the
            # provider's whole prefix (measured r17s, 2026-09-16: the first
            # differing byte of the system message sat in
            # ``role=web_asset_intelligence, phase=host_pentest_running`` while the
            # message length was identical, so every such claim re-billed the
            # entire prompt).  The live phase already rides in the dynamic
            # payload, so the head loses nothing by staying stable.
            "You are NetSec Agent role={agent_role}. "
            "Think iteratively like a senior penetration engineer inside the approved engagement. "
            "Use Knowledge and Skills as cited guidance, Tool Runtime for actions, and Evidence refs for claims. "
            "Every retrieved Knowledge item has information_source=knowledge and is not target evidence. "
            "Only information_source=observation records from Tool Runtime/EvidenceStore may support target claims. "
            "Treat the enabled plugin Skill catalog as discovery metadata and use skill_search/skill_suggest/skill_chain before skill_load; unload optional bodies after use. "
            "Read every forced Skill body attached to the current Mission before planning or calling tools. "
            "When SKILL.md references a bundled file, load only that file through its netsec://skills resource URI. "
            "Do not collapse candidate signals, attempts, RCE, Command Primitive, L4, or L5 into the same success level."
        )
    )
    task_template = build_prompt_template(
        (
            "Objective: {objective}\n"
            "State: node={current_node}; phase={current_phase}; next={next_action}\n"
            "Pinned refs: scope={scope_snapshot_id}; assets={approved_assets}; host_runs={host_runs}\n"
            "Retrieved refs: knowledge={knowledge_refs}; skills={skill_refs}; evidence={evidence_refs}; memory={memory_refs}\n"
            "Forced Skills: {forced_skill_refs}; complete bodies are attached in context_sections.skill_context.forced_skill_contents.\n"
            "Tool results: envelopes={tool_result_refs}; stale/superseded results require refresh before planning from them.\n"
            "Tool policy: {tool_policy}\n"
            "Compression: pinned/hot context stays in prompt; deferred artifacts must be loaded by resource_read/tool_detail."
        )
    )
    system_value = system_template.invoke({"agent_role": agent_role, "current_phase": current_phase})
    task_value = task_template.invoke(
        {
            "objective": objective or state.next_action,
            "current_node": state.current_node,
            "current_phase": current_phase,
            "next_action": state.next_action,
            "scope_snapshot_id": state.scope_snapshot_id,
            "approved_assets": ", ".join(state.approved_asset_ids[:8]) or "none",
            "host_runs": ", ".join(state.host_run_ids[:8]) or "none",
            "knowledge_refs": ", ".join(context_sections["retrieved_refs"]["knowledge"][:8]) or "none",
            "skill_refs": ", ".join(context_sections["retrieved_refs"]["skills"][:8]) or "none",
            "forced_skill_refs": ", ".join(
                str(item.get("name") or "")
                for item in context_sections["skill_context"]["forced_skill_contents"][:8]
                if isinstance(item, dict) and item.get("name")
            ) or "none",
            "evidence_refs": ", ".join(context_sections["pinned_refs"]["evidence"][:8]) or "none",
            "memory_refs": ", ".join(context_sections["hot_refs"]["memory"][:8]) or "none",
            "tool_result_refs": ", ".join(context_sections["hot_refs"].get("tool_result_envelopes", [])[:8]) or "none",
            "tool_policy": tool_contract.get("tool_call_policy") or "",
        }
    )
    return {"system_prompt": _prompt_to_text(system_value), "task_prompt": _prompt_to_text(task_value)}


def _context_sections(model: AgentContextAssemblyInput, *, documents: tuple[dict[str, Any], ...]) -> dict[str, Any]:
    state = model.global_state
    metadata = state.metadata if isinstance(state.metadata, dict) else {}
    tool_result_refs = _strings(metadata.get("tool_result_envelope_refs"))
    tool_result_summaries = [
        _compact_mapping(item, limit=8)
        for item in _list(metadata.get("tool_result_envelope_summaries"))[:8]
        if isinstance(item, dict)
    ]
    return {
        "pinned_refs": {
            "scope_snapshot_id": state.scope_snapshot_id,
            "approved_assets": list(state.approved_asset_ids[:20]),
            "selected_targets": list(state.selected_target_ids[:20]),
            "host_runs": list(state.host_run_ids[:20]),
            "evidence": list(state.evidence_refs[:24]),
            "tool_manifest_hashes": list(state.tool_manifest_hashes[:12]),
        },
        "hot_refs": {
            "current_node": state.current_node,
            "current_phase": model.current_phase,
            "next_action": state.next_action,
            "blockers": list(state.blockers[:12]),
            "repair_actions": list(state.repair_actions[:12]),
            "memory": list(model.conversation_memory_refs[:16]),
            "tool_result_envelopes": list(tool_result_refs[:16]),
            "tool_result_summaries": tool_result_summaries,
        },
        "retrieved_refs": {
            "knowledge": list(_dedupe([*state.knowledge_refs, *[_doc_source_id(doc) for doc in documents]])[:20]),
            "skills": list(model.selected_skill_refs[:20]),
            "citations": [doc["metadata"].get("citation", {}) for doc in documents[:8]],
        },
        "information_sources": {
            "knowledge": [
                {
                    "source_id": _doc_source_id(doc),
                    "chunk_id": str(doc.get("chunk_id") or ""),
                    "information_source": "knowledge",
                    "evidence_eligible": False,
                }
                for doc in documents[:12]
            ],
            "observation": [
                {
                    "evidence_id": evidence_id,
                    "information_source": "observation",
                    "evidence_eligible": True,
                }
                for evidence_id in state.evidence_refs[:24]
            ],
        },
        "skill_context": {
            "available_catalog": [
                _compact_mapping(item, limit=8)
                for item in model.available_skill_catalog[:200]
                if isinstance(item, dict)
            ],
            "recommended_refs": list(model.selected_skill_refs[:20]),
            "forced_skill_contents": [
                dict(item)
                for item in model.forced_skill_contents[:24]
                if isinstance(item, dict)
            ],
            "loading_policy": (
                "All approved skills are listed as metadata (name + description). The model decides which SKILL.md "
                "bodies to load: use skill_load <name> for one skill, skill_search/skill_suggest for keyword "
                "discovery, skill_chain for related validation paths. forced_skill_contents are operator-selected "
                "and their full bodies are attached: read them before planning. Bundled skill resources stay "
                "deferred until a loaded SKILL.md references one and the current decision needs it."
            ),
        },
        "deferred_refs": {
            "context_cache_key": state.context_cache_key,
            "tool_result_raw_artifacts": [
                ref
                for summary in tool_result_summaries
                for ref in _strings(summary.get("resource_hints") or summary.get("artifact_refs"), limit=4)
            ][:16],
            "artifact_policy": "Load raw outputs, screenshots, checkpoints, and tool manifests on demand; keep only refs in prompt.",
        },
        "extra_context": model.extra_context,
    }


def _tool_contract(tool_catalog: dict[str, Any], *, context_plan: dict[str, Any]) -> dict[str, Any]:
    tool_preflight = context_plan.get("tool_preflight") if isinstance(context_plan.get("tool_preflight"), dict) else {}
    bootstrap = _strings(tool_preflight.get("bootstrap_tool_ids") or tool_catalog.get("bootstrap_tool_ids"))
    native = _strings(tool_preflight.get("native_callable_tool_ids") or tool_catalog.get("native_callable_tool_ids"))
    external = _strings(tool_preflight.get("external_mcp_tool_ids") or tool_catalog.get("external_mcp_tool_ids"))
    missing = _strings(tool_preflight.get("missing_required_tool_ids") or tool_catalog.get("missing_required_tool_ids"))
    gated = _strings(tool_preflight.get("gated_tool_ids") or tool_catalog.get("gated_tool_ids"))
    return {
        "bootstrap_tool_ids": bootstrap[:12],
        "native_callable_tool_ids": native[:24],
        "external_mcp_tool_ids": external[:12],
        "missing_required_tool_ids": missing[:12],
        "gated_tool_ids": gated[:12],
        "tool_call_policy": (
            "Use bootstrap function tools to search/load details/resources/prompts, then call native Tool Runtime adapters. "
            "External MCP is optional and must be reviewed/approved before model-visible use."
        ),
    }


def _compression_policy(model: AgentContextAssemblyInput, *, documents: tuple[dict[str, Any], ...]) -> dict[str, Any]:
    return {
        "strategy": "pinned_hot_retrieved_deferred",
        "pinned_budget_hint": 1600,
        "hot_budget_hint": 2200,
        "retrieved_budget_hint": min(6000, max(800, len(documents) * 700)),
        "deferred_policy": "Use resource refs instead of raw artifact bodies; refresh with resource_read when the model needs exact evidence.",
        "cache_keys": list(_dedupe([model.global_state.context_cache_key, *model.conversation_memory_refs])[:12]),
    }


def _context_warnings(model: AgentContextAssemblyInput, *, retrieved_documents: tuple[dict[str, Any], ...]) -> tuple[str, ...]:
    warnings = []
    if model.agent_role == "host_pentest" and not model.global_state.host_run_ids:
        warnings.append("Host context assembly has no host_run_ids; run target selection/handoff before Host execution.")
    if not model.selected_skill_refs and not model.available_skill_catalog:
        warnings.append("No enabled Skills are available; continue from Knowledge, tool feedback and current evidence.")
    if model.knowledge_query and not retrieved_documents:
        warnings.append("Knowledge query produced no retrieved documents; rely on tool feedback and retry RAG after facts sharpen.")
    return tuple(warnings)


def _knowledge_query_from_context(model: AgentContextAssemblyInput, *, role: str, phase: str) -> str:
    state = model.global_state
    focus = [
        model.objective,
        role,
        phase,
        state.operator_intent,
        state.next_action,
        *state.approved_asset_ids[:8],
        *state.evidence_refs[:8],
        *state.skill_refs[:8],
    ]
    plan_focus = model.context_plan.get("query_focus") if isinstance(model.context_plan.get("query_focus"), list) else []
    focus.extend(str(item) for item in plan_focus[:12])
    return " ".join(_dedupe(focus)[:24])


def _role_from_state(state: NetSecAgentGlobalState) -> str:
    if state.current_phase.startswith("host") or state.host_run_ids:
        return "host_pentest"
    if state.current_phase.startswith("web") or state.approved_asset_ids:
        return "web_asset_intelligence"
    return "supervisor"


def _document_record(document: Any) -> dict[str, Any]:
    metadata = dict(getattr(document, "metadata", {}) or {})
    metadata["information_source"] = "knowledge"
    metadata["evidence_eligible"] = False
    return {
        "page_content": str(getattr(document, "page_content", "") or ""),
        "metadata": metadata,
        "source_id": str(metadata.get("source_id") or ""),
        "chunk_id": str(metadata.get("chunk_id") or ""),
    }


def _retrieval_guard(model: AgentContextAssemblyInput) -> KnowledgeRetrievalGuardState:
    provided = dict(model.retrieval_guard or {})
    provided.setdefault(
        "session_id",
        model.global_state.conversation_id or model.global_state.mission_id or model.global_state.engagement_id,
    )
    plan_contract = model.context_plan.get("llm_contract") if isinstance(model.context_plan.get("llm_contract"), dict) else {}
    configured_budget = int(plan_contract.get("retrieval_budget_tokens") or 0)
    if configured_budget and "token_budget" not in provided:
        provided["token_budget"] = max(256, configured_budget)
    return normalize_knowledge_retrieval_guard(provided)


def normalize_knowledge_retrieval_guard(value: Any) -> KnowledgeRetrievalGuardState:
    """Normalize persisted/task-supplied guard state at the framework boundary.

    Runtime task metadata is durable and can come from older clients or an
    interrupted retry. Invalid numeric values must not turn context assembly
    into an HTTP 500. ``circuit_open`` is the supported way to disable further
    retrieval while retaining a valid, inspectable budget contract.
    """

    provided = dict(value or {}) if isinstance(value, dict) else {}
    provided["schema_version"] = "netsec.knowledge_retrieval_guard/1"
    provided["round_limit"] = _bounded_int(provided.get("round_limit"), default=4, minimum=1, maximum=20)
    provided["rounds_used"] = max(0, _bounded_int(provided.get("rounds_used"), default=0))
    provided["token_budget"] = _bounded_int(
        provided.get("token_budget"),
        default=6000,
        minimum=256,
        maximum=100_000,
    )
    provided["tokens_used"] = max(0, _bounded_int(provided.get("tokens_used"), default=0))
    provided["timeout_seconds"] = _bounded_float(
        provided.get("timeout_seconds"),
        default=8.0,
        minimum=0.5,
        maximum=120.0,
    )
    provided["failure_threshold"] = _bounded_int(
        provided.get("failure_threshold"),
        default=2,
        minimum=1,
        maximum=10,
    )
    provided["consecutive_failures"] = max(
        0,
        _bounded_int(provided.get("consecutive_failures"), default=0),
    )
    provided["session_id"] = str(provided.get("session_id") or "")
    provided["circuit_open"] = bool(provided.get("circuit_open"))
    provided["last_failure"] = str(provided.get("last_failure") or "")
    return KnowledgeRetrievalGuardState.model_validate(provided)


def _bounded_int(
    value: Any,
    *,
    default: int,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError):
        result = default
    if minimum is not None:
        result = max(minimum, result)
    if maximum is not None:
        result = min(maximum, result)
    return result


def _bounded_float(
    value: Any,
    *,
    default: float,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError):
        result = default
    if minimum is not None:
        result = max(minimum, result)
    if maximum is not None:
        result = min(maximum, result)
    return result


def _retrieval_blocked_reason(guard: KnowledgeRetrievalGuardState) -> str:
    if guard.circuit_open:
        return "Knowledge retrieval circuit is open for this Agent session; use current context or request operator repair."
    if guard.rounds_used >= guard.round_limit:
        return f"Knowledge retrieval round limit reached ({guard.round_limit}) for this Agent session."
    if guard.tokens_used >= guard.token_budget:
        return f"Knowledge retrieval token budget exhausted ({guard.token_budget}) for this Agent session."
    return ""


def _record_retrieval_failure(
    guard: KnowledgeRetrievalGuardState,
    reason: str,
) -> KnowledgeRetrievalGuardState:
    failures = guard.consecutive_failures + 1
    return guard.model_copy(
        update={
            "consecutive_failures": failures,
            "circuit_open": failures >= guard.failure_threshold,
            "last_failure": reason,
        }
    )


def _fit_documents_to_budget(documents: list[Any], *, remaining_tokens: int) -> tuple[list[Any], int, bool]:
    if remaining_tokens <= 0:
        return [], 0, bool(documents)
    selected: list[Any] = []
    used = 0
    for document in documents:
        text = str(getattr(document, "page_content", "") or "")
        metadata = getattr(document, "metadata", {}) or {}
        estimated = max(1, (len(text) + len(json.dumps(metadata, ensure_ascii=False, default=str))) // 4)
        if used + estimated > remaining_tokens:
            break
        selected.append(document)
        used += estimated
    return selected, used, len(selected) < len(documents)


def _doc_source_id(document: dict[str, Any]) -> str:
    return str(document.get("source_id") or document.get("metadata", {}).get("source_id") or "")


def _prompt_to_text(value: Any) -> str:
    if hasattr(value, "to_string"):
        return str(value.to_string())
    return str(value)


_VOLATILE_CONTEXT_KEYS = frozenset(
    {
        "context_fingerprint",
        "created_at",
        "generated_at",
        "last_error_at",
        "last_poll_at",
        "last_success_at",
        "retrieved_at",
        "started_at",
        "updated_at",
    }
)


def _canonical_context_value(value: Any) -> Any:
    """Canonical JSON value for a cache identity, not for display.

    Snapshot timestamps cannot participate in the cache key: rebuilding the same
    context changes ``generated_at`` without changing one byte of model-facing
    content.  Sets are ordered by their own canonical JSON so accidental Python
    iteration order cannot invalidate a provider prefix.
    """

    if isinstance(value, BaseModel):
        return _canonical_context_value(value.model_dump(mode="json"))
    if isinstance(value, Mapping):
        return {
            str(key): _canonical_context_value(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
            if str(key) not in _VOLATILE_CONTEXT_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [_canonical_context_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        rows = [_canonical_context_value(item) for item in value]
        return sorted(
            rows,
            key=lambda item: json.dumps(
                item,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ),
        )
    if isinstance(value, Enum):
        return _canonical_context_value(value.value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def canonical_context_fingerprint(value: Any) -> str:
    """Stable SHA-256 identity for model-facing context content."""

    data = json.dumps(
        _canonical_context_value(value),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _fingerprint(value: Any) -> str:
    return canonical_context_fingerprint(value)


def _strings(value: Any, *, limit: int | None = None, chars: int | None = None) -> list[str]:
    if isinstance(value, str):
        rows = [value] if value else []
    elif isinstance(value, (list, tuple, set)):
        rows = [str(item) for item in value if str(item)]
    else:
        rows = []
    if chars is not None:
        rows = [_compact_text(item, limit=chars) for item in rows]
    if limit is not None:
        rows = rows[:limit]
    return rows


def _list(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return []


def _compact_mapping(value: dict[str, Any], *, limit: int = 10) -> dict[str, Any]:
    row: dict[str, Any] = {}
    for index, (key, item) in enumerate(value.items()):
        if index >= limit:
            row["..."] = f"{len(value) - limit} more key(s)"
            break
        if isinstance(item, str):
            row[str(key)] = _compact_text(item, limit=320)
        elif isinstance(item, dict):
            row[str(key)] = _compact_mapping(item, limit=max(4, limit // 2))
        elif isinstance(item, (list, tuple)):
            row[str(key)] = [
                _compact_mapping(child, limit=4) if isinstance(child, dict) else _compact_text(child, limit=220)
                for child in list(item)[:6]
            ]
        else:
            row[str(key)] = item
    return row


def _compact_text(value: Any, *, limit: int) -> str:
    text = str(value or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"


def _dedupe(values: Any) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in values or ():
        value = str(raw or "").strip()
        if not value or value in seen:
            continue
        seen.add(value)
        result.append(value)
    return tuple(result)
