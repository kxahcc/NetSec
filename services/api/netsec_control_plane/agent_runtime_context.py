from __future__ import annotations

from __future__ import annotations




import json








from typing import Any, Literal




from netsec_v2_contracts import AgentEvent, resource_read_rule




from .agent_runtime_models import (
    AgentRuntimeRole as AgentRuntimeRole,
    AgentRuntimeSessionStatus as AgentRuntimeSessionStatus,
    AgentRuntimeTaskStatus as AgentRuntimeTaskStatus,
    AgentRuntimeWorkerKind as AgentRuntimeWorkerKind,
    _RETIRED_HOST_STAGE_METADATA_KEYS as _RETIRED_HOST_STAGE_METADATA_KEYS,
    _RETIRED_HOST_STAGE_SOURCES as _RETIRED_HOST_STAGE_SOURCES,
    AgentRuntimeContext as AgentRuntimeContext,
    AgentRuntimeContextSection as AgentRuntimeContextSection,
    AgentRuntimeContextWindow as AgentRuntimeContextWindow,
    AgentRuntimeLeaseSweepRequest as AgentRuntimeLeaseSweepRequest,
    AgentRuntimeLeaseSweepResponse as AgentRuntimeLeaseSweepResponse,
    AgentRuntimeMutationResponse as AgentRuntimeMutationResponse,
    AgentRuntimePlanRequest as AgentRuntimePlanRequest,
    AgentRuntimePlanResponse as AgentRuntimePlanResponse,
    AgentRuntimeSchedulerAssignment as AgentRuntimeSchedulerAssignment,
    AgentRuntimeSchedulerTickRequest as AgentRuntimeSchedulerTickRequest,
    AgentRuntimeSchedulerTickResponse as AgentRuntimeSchedulerTickResponse,
    AgentRuntimeSession as AgentRuntimeSession,
    AgentRuntimeSnapshot as AgentRuntimeSnapshot,
    AgentRuntimeTask as AgentRuntimeTask,
    AgentRuntimeTaskCancelRequest as AgentRuntimeTaskCancelRequest,
    AgentRuntimeTaskClaimRequest as AgentRuntimeTaskClaimRequest,
    AgentRuntimeTaskClaimResponse as AgentRuntimeTaskClaimResponse,
    AgentRuntimeTaskCreateRequest as AgentRuntimeTaskCreateRequest,
    AgentRuntimeTaskHeartbeatRequest as AgentRuntimeTaskHeartbeatRequest,
    AgentRuntimeTaskLease as AgentRuntimeTaskLease,
    AgentRuntimeTaskLeaseRequest as AgentRuntimeTaskLeaseRequest,
    AgentRuntimeTaskReleaseRequest as AgentRuntimeTaskReleaseRequest,
    AgentRuntimeTaskRetryRequest as AgentRuntimeTaskRetryRequest,
    AgentRuntimeTaskUpdateRequest as AgentRuntimeTaskUpdateRequest,
    AgentRuntimeWorkerDescriptor as AgentRuntimeWorkerDescriptor,
    AgentRuntimeWorkerReportRequest as AgentRuntimeWorkerReportRequest,
    AgentRuntimeWorkerReportResponse as AgentRuntimeWorkerReportResponse,
    _reject_retired_host_stage_metadata as _reject_retired_host_stage_metadata,
)




MappingLike = dict[str, Any]


def context_overflow_state(
    *, retained_tokens: int, max_context_tokens: int
) -> Literal["ok", "watch", "compress", "blocked"]:
    """Single definition of the context-pressure thresholds.

    Two call sites need it: the window builder and the per-session re-scoping
    below.  Keeping one function means a session can be re-scoped to its own
    role ceiling without silently disagreeing with the builder about what
    "compress" means.
    """

    ratio = retained_tokens / max_context_tokens if max_context_tokens else 0
    if ratio >= 1.0:
        return "blocked"
    if ratio >= 0.8:
        return "compress"
    if ratio >= 0.6:
        return "watch"
    return "ok"


def build_agent_runtime_context_window(
    *,
    engagement_id: str,
    agent_role: AgentRuntimeRole,
    current_phase: str,
    assets: tuple[Any, ...],
    assessment: Any | None,
    host_runs: tuple[Any, ...],
    events: tuple[AgentEvent, ...],
    role_profile: Any | None,
    latest_context: MappingLike | None = None,
) -> AgentRuntimeContextWindow:
    role = _dict(role_profile)
    # The caller may hand this a role *status object* (supervisor path) rather
    # than a plain dict: ``_dict()`` returns ``{}`` for it, which silently made
    # every role report the 32000 historical default while the same response's
    # ``budget`` block showed the real effective value (65536/98304/117964) --
    # one payload, two different context ceilings, and the overflow ratio
    # (retained/max) computed against the wrong denominator.  Read the attribute
    # first, then fall back to the mapping form.
    max_context_tokens = _int(
        _field(role_profile, "max_context_tokens") or role.get("max_context_tokens"),
        default=32000,
    )
    if max_context_tokens <= 0:
        max_context_tokens = 32000
    latest = _dict(latest_context)
    safety = _dict(latest.get("safety_policy"))
    guidance = _dict(latest.get("guidance_policy"))
    tool_catalog = _dict(latest.get("tool_catalog"))
    context_plan = _dict(latest.get("context_plan"))
    context_cache = _dict(latest.get("context_cache"))
    framework_assembly = _dict(latest.get("framework_context_assembly"))
    tool_result_envelopes = _tool_result_envelope_summaries(latest.get("tool_result_envelopes"), events=events)
    sections = (
        _section(
            "scope_policy",
            "Scope snapshot and risk mode",
            "ScopePolicySnapshot",
            "pinned",
            _dump(getattr(getattr(latest.get("scope_snapshot"), "model_dump", None), "__call__", lambda **_: latest.get("scope_snapshot"))())
            or _dict(latest.get("scope_snapshot")),
            refs=_strings((_dict(latest.get("scope_snapshot")).get("snapshot_id"), engagement_id), limit=2),
            reason="Authorization and scope cannot be compressed away.",
        ),
        _section(
            "task_instruction",
            "Operator task instruction (goal / objectives / credentials / lab profile)",
            "TaskInstruction",
            "pinned",
            _dict(latest.get("task_instruction")),
            refs=_strings((str(_dict(latest.get("task_instruction")).get("lab_profile_ref") or ""), engagement_id), limit=2),
            reason="Operator task instruction is static and must never be compressed away.",
        ),
        _section(
            "target_assets",
            "Approved targets and selected assets",
            "AgentContext.target_assets",
            "pinned",
            tuple(_dump(asset) for asset in assets),
            refs=_asset_ids(assets),
            reason="Target identity and approval binding must stay visible.",
        ),
        _section(
            "evidence_policy",
            "Evidence and transition requirements",
            "Guidance/Safety Policy",
            "pinned",
            {
                "hard_boundaries": guidance.get("hard_boundaries"),
                "transition_evidence": guidance.get("transition_evidence"),
                "evidence_requirements": safety.get("evidence_requirements"),
            },
            refs=_strings(safety.get("human_gate_points"), limit=8),
            reason="Evidence discipline controls state advancement.",
        ),
        _section(
            "recent_events",
            "Conversation and event tail",
            "engagement event stream",
            "hot",
            [_event_summary(event) for event in events[-12:]],
            refs=tuple(event.event_id for event in events[-6:]),
            reason="Recent operator and tool events steer the next turn.",
        ),
        _section(
            "web_surface",
            "Web surface and candidate findings",
            "WebAssessment",
            "hot",
            _web_assessment_payload(assessment),
            refs=_web_assessment_refs(assessment),
            reason="Stage 1 surface facts guide Web/Host next actions.",
        ),
        _section(
            "host_runs",
            "Host run state and recovery anchors",
            "HostRunRecord",
            "hot",
            [_host_run_summary(run) for run in host_runs],
            refs=tuple(str(_field(run, "run_id")) for run in host_runs if _field(run, "run_id")),
            reason="Each Host run has isolated state, budget, checkpoint, and evidence sync.",
        ),
        _section(
            "knowledge_skill",
            "Retrieved Knowledge and selected Skills",
            "Knowledge/Skill Gateway",
            "retrieved",
            {
                "knowledge_hits": latest.get("knowledge_hits"),
                "skill_catalog_total": len(latest.get("available_skill_catalog") or ()),
                "forced_skill_names": [item.get("name") for item in (latest.get("forced_skill_contents") or ())],
            },
            refs=tuple(
                _strings(
                    [
                        *(_knowledge_source_ids(latest.get("knowledge_hits"))),
                        *(_skill_names(latest.get("forced_skill_contents"))),
                    ],
                    limit=16,
                )
            ),
            reason="RAG/Skill context is curated and citation-bound.",
        ),
        _section(
            "context_plan",
            "Context retrieval, tool preflight and LLM contract",
            "AgentContextPlan",
            "pinned",
            {
                "planner_strategy": context_plan.get("planner_strategy"),
                "query_focus": context_plan.get("query_focus"),
                "retrieval_lanes": [
                    {
                        "lane": lane.get("lane"),
                        "status": lane.get("status"),
                        "selected_refs": lane.get("selected_refs"),
                        "next_action": lane.get("next_action"),
                    }
                    for lane in _list(context_plan.get("retrieval_lanes"))[:6]
                    if isinstance(lane, dict)
                ],
                "tool_preflight": {
                    "missing_required_tool_ids": _dict(context_plan.get("tool_preflight")).get("missing_required_tool_ids"),
                    "gated_tool_ids": _dict(context_plan.get("tool_preflight")).get("gated_tool_ids"),
                    "native_callable_tool_ids": _dict(context_plan.get("tool_preflight")).get("native_callable_tool_ids"),
                    "external_mcp_tool_ids": _dict(context_plan.get("tool_preflight")).get("external_mcp_tool_ids"),
                },
                "llm_contract": {
                    "must_do": _dict(context_plan.get("llm_contract")).get("must_do"),
                    "may_do": _dict(context_plan.get("llm_contract")).get("may_do"),
                    "must_not_do": _dict(context_plan.get("llm_contract")).get("must_not_do"),
                    "tool_call_policy": _dict(context_plan.get("llm_contract")).get("tool_call_policy"),
                },
                "recommended_actions": context_plan.get("recommended_actions"),
            },
            refs=tuple(
                _strings(
                    [
                        *(_list(_dict(context_plan.get("tool_preflight")).get("missing_required_tool_ids"))),
                        *(_list(_dict(context_plan.get("tool_preflight")).get("gated_tool_ids"))),
                    ],
                    limit=16,
                )
            )
            or tuple(str(item) for item in _list(context_plan.get("query_focus"))[:8] if item),
            reason="The action envelope prevents both over-tight prompts and unbounded state drift.",
        ),
        _section(
            "framework_context_assembly",
            "LangChain/LCEL model-facing context assembly",
            "AgentContextAssemblyOutput",
            "pinned",
            _framework_context_assembly_payload(framework_assembly),
            refs=_framework_context_assembly_refs(framework_assembly),
            retained=bool(framework_assembly),
            reason=(
                "This is the canonical framework-assembled prompt/tool/RAG envelope consumed by workers and Host bridge."
                if framework_assembly
                else "Framework context assembly is unavailable; fall back to context_plan and runtime sections."
            ),
        ),
        _section(
            "tool_result_envelopes",
            "Recent tool result envelopes",
            "ToolResultEnvelope event stream",
            "hot",
            {
                "envelopes": tool_result_envelopes,
                "policy": (
                    "LLM consumes compact result envelopes first; raw stdout/stderr stays deferred behind artifact/resource hints. "
                    "Freshness and superseded markers prevent stale scans from silently driving new actions."
                ),
            },
            refs=_strings(
                [
                    *[str(item.get("envelope_id")) for item in tool_result_envelopes if item.get("envelope_id")],
                    *[
                        str(ref)
                        for item in tool_result_envelopes
                        for ref in _tool_result_resource_refs(item)
                    ],
                ],
                limit=24,
            ),
            retained=bool(tool_result_envelopes),
            reason="Tool output is carried as compact lifecycle-aware facts with resource hints, not raw logs.",
        ),
        _section(
            "conversation_memory",
            "Conversation memory and cache hints",
            "ConversationMemorySnapshot",
            "retrieved",
            {
                "cache": _dict(_dict(latest.get("conversation_memory")).get("cache")),
                "metrics": _dict(_dict(latest.get("conversation_memory")).get("metrics")),
                "segments": [
                    {
                        "title": segment.get("title"),
                        "priority": segment.get("priority"),
                        "item_count": len(_list(segment.get("item_ids"))),
                    }
                    for segment in _list(_dict(latest.get("conversation_memory")).get("segments"))[:8]
                    if isinstance(segment, dict)
                ],
                "retained_memory": [
                    {
                        "event_type": item.get("event_type"),
                        "priority": item.get("priority"),
                        "summary": item.get("summary"),
                    }
                    for item in _list(_dict(latest.get("conversation_memory")).get("retained_items"))[:8]
                    if isinstance(item, dict)
                ],
            },
            refs=tuple(
                str(item.get("memory_id"))
                for item in _list(_dict(latest.get("conversation_memory")).get("retained_items"))[:12]
                if isinstance(item, dict) and item.get("memory_id")
            ),
            reason="Event-sourced memory keeps operator decisions, run state, and prompt-cache invalidation explicit.",
        ),
        _section(
            "tool_catalog",
            "Phase-scoped tool catalog",
            "AgentToolCapabilityCatalog",
            "retrieved",
            {
                "callable_tools": [tool.get("tool_id") for tool in _list(tool_catalog.get("callable_tools"))[:16] if isinstance(tool, dict)],
                "gated_tools": [tool.get("tool_id") for tool in _list(tool_catalog.get("gated_tools"))[:16] if isinstance(tool, dict)],
                "unavailable_tools": [tool.get("tool_id") for tool in _list(tool_catalog.get("unavailable_tools"))[:12] if isinstance(tool, dict)],
                "group_summaries": tool_catalog.get("group_summaries"),
                "prompt_instructions": tool_catalog.get("prompt_instructions"),
            },
            refs=tuple(
                str(tool.get("tool_id"))
                for tool in _list(tool_catalog.get("callable_tools"))[:12]
                if isinstance(tool, dict) and tool.get("tool_id")
            ),
            reason="Tool discovery and schema loading should be explicit instead of memorized.",
        ),
        _section(
            "deferred_raw_context",
            "Deferred raw artifacts and long state",
            "resource_read/tool_detail/knowledge_get_chunk/knowledge_get_section",
            "deferred",
            {
                "full_events": len(events),
                "full_tool_schemas": "tool_detail",
                "raw_evidence": "Evidence Explorer / artifact_uri",
                "checkpoints": "Host recovery APIs",
                "context_cache": context_cache,
            },
            refs=_strings(
                [
                    "netsec://current-context",
                    "netsec://current-session",
                    "tool_detail",
                    "knowledge_get_chunk",
                    "knowledge_get_section",
                ],
                limit=8,
            ),
            retained=False,
            reason="Large raw data stays fetchable on demand to protect model context budget.",
        ),
    )
    raw_tokens = sum(section.estimated_tokens for section in sections)
    retained_tokens = sum(section.estimated_tokens for section in sections if section.retained)
    compressed_tokens = max(0, raw_tokens - retained_tokens)
    overflow_state = context_overflow_state(
        retained_tokens=retained_tokens, max_context_tokens=max_context_tokens
    )
    return AgentRuntimeContextWindow(
        strategy="pinned_hot_retrieved_deferred_window",
        max_context_tokens=max_context_tokens,
        estimated_input_tokens=raw_tokens,
        retained_tokens=retained_tokens,
        compressed_tokens=compressed_tokens,
        raw_item_count=_raw_item_count(sections),
        retained_item_count=sum(1 for section in sections if section.retained),
        compressed_item_count=sum(1 for section in sections if not section.retained),
        overflow_state=overflow_state,
        pinned_refs=tuple(ref for section in sections if section.priority == "pinned" for ref in section.refs),
        sections=sections,
        compression_notes=(
            "Pinned scope/target/evidence policy is always retained.",
            "Recent events, Web surface, Host run state, Knowledge/Skills and tool catalog are capped before LLM injection.",
            "Raw artifacts, full event logs, full tool schemas and long knowledge chunks are deferred behind resource/tool loaders.",
        ),
        deferred_resource_hints=(
            "Use resource_read(netsec://current-context) for full state.",
            "Use resource_read(artifact_uri, mode=head|tail|range|grep|jsonpath) for exact ToolResultEnvelope artifacts.",
            "Use tool_detail before unfamiliar or schema-sensitive tool_call execution.",
            "Use Evidence Explorer artifact_uri/hash for raw proof instead of pasting large output into the prompt.",
            "Use Knowledge citations/source ids instead of uncited web snippets.",
            # the keys in this payload are not resource addresses; only
            # netsec://<route> is, and a deferred object brings its own URI.
            resource_read_rule(),
        ),
    )


def _tool_result_envelope_summaries(value: Any, *, events: tuple[AgentEvent, ...]) -> tuple[dict[str, Any], ...]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in _list(value):
        row = _tool_result_envelope_summary(raw)
        envelope_id = str(row.get("envelope_id") or "")
        if not envelope_id or envelope_id in seen:
            continue
        seen.add(envelope_id)
        rows.append(row)
        if len(rows) >= 16:
            return tuple(rows)
    for event in reversed(events):
        payload = event.payload if isinstance(event.payload, dict) else {}
        raw_envelopes = payload.get("tool_result_envelopes")
        if not isinstance(raw_envelopes, list):
            metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
            raw_envelopes = metadata.get("tool_result_envelope_summaries")
        for raw in _list(raw_envelopes):
            row = _tool_result_envelope_summary(raw)
            envelope_id = str(row.get("envelope_id") or "")
            if not envelope_id or envelope_id in seen:
                continue
            seen.add(envelope_id)
            rows.append(row)
            if len(rows) >= 16:
                return tuple(rows)
    return tuple(rows)


def _tool_result_envelope_summary(value: Any) -> dict[str, Any]:
    row = _dict(value)
    if not row:
        return {}
    artifacts = _list(row.get("artifact_refs"))
    hints = _list(row.get("resource_hints"))
    target = _dict(row.get("target_binding"))
    return {
        "schema_version": "netsec.tool_result_envelope_summary/1",
        "envelope_id": str(row.get("envelope_id") or ""),
        "run_id": str(row.get("run_id") or ""),
        "tool_id": str(row.get("tool_id") or ""),
        "tool_family": str(row.get("tool_family") or ""),
        "status": str(row.get("status") or ""),
        "freshness": str(row.get("freshness") or ""),
        "superseded_by": str(row.get("superseded_by") or ""),
        "failure_class": str(row.get("failure_class") or ""),
        "evidence_level": str(row.get("evidence_level") or ""),
        "target": {
            "asset_id": str(target.get("asset_id") or ""),
            "domain": str(target.get("domain") or ""),
            "ip": str(target.get("ip") or ""),
            "url": str(target.get("url") or ""),
            "port": target.get("port"),
            "service": str(target.get("service") or ""),
        },
        "artifact_refs": [
            {
                "artifact_uri": str(_dict(item).get("artifact_uri") or item),
                "artifact_hash": str(_dict(item).get("artifact_hash") or ""),
                "byte_count": _dict(item).get("byte_count"),
            }
            for item in artifacts[:6]
        ],
        "resource_hints": [
            {
                "uri": str(_dict(item).get("uri") or item),
                "read_modes": _strings(_dict(item).get("read_modes"), limit=6),
            }
            for item in hints[:6]
        ],
        "summary": _clip(row.get("summary"), 420),
    }


def _tool_result_resource_refs(value: Any) -> tuple[str, ...]:
    row = _dict(value)
    refs: list[str] = []
    for hint in _list(row.get("resource_hints"))[:8]:
        hint_row = _dict(hint)
        uri = str(hint_row.get("uri") or hint or "").strip()
        if uri:
            refs.append(uri)
    for artifact in _list(row.get("artifact_refs"))[:8]:
        artifact_row = _dict(artifact)
        uri = str(artifact_row.get("artifact_uri") or artifact or "").strip()
        if uri:
            refs.append(uri)
    return tuple(dict.fromkeys(refs))


def _section(
    section_id: str,
    title: str,
    source: str,
    priority: Literal["pinned", "hot", "retrieved", "deferred"],
    payload: Any,
    *,
    refs: tuple[str, ...] = (),
    retained: bool = True,
    reason: str = "",
) -> AgentRuntimeContextSection:
    estimated = _estimate_tokens(payload)
    return AgentRuntimeContextSection(
        section_id=section_id,
        title=title,
        source=source,
        priority=priority,
        estimated_tokens=estimated,
        retained=retained,
        reason=reason,
        refs=tuple(_dedupe(refs)),
    )


def _raw_item_count(sections: tuple[AgentRuntimeContextSection, ...]) -> int:
    return len(sections)


def _estimate_tokens(value: Any) -> int:
    text = json.dumps(_safe_json(value), ensure_ascii=False, sort_keys=True, default=str)
    return max(1, len(text) // 4)


def _safe_json(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(key): _safe_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_json(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _dump(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return dict(value)
    return {}


def _dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return list(value)
    if isinstance(value, tuple):
        return list(value)
    return []


def _field(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, dict):
        return value.get(name, default)
    return getattr(value, name, default)


def _asset_ids(assets: tuple[Any, ...]) -> tuple[str, ...]:
    return tuple(str(_field(asset, "asset_id")) for asset in assets if _field(asset, "asset_id"))


def _web_assessment_payload(assessment: Any | None) -> dict[str, Any]:
    if assessment is None:
        return {}
    surface = _field(assessment, "web_surface", {})
    return {
        "asset_ids": tuple(_field(assessment, "asset_ids", ()) or ()),
        "url_count": len(_field(surface, "urls", ()) or ()),
        "observed_path_count": len(_field(surface, "observed_paths", ()) or ()),
        "api_endpoint_count": len(_field(surface, "api_endpoints", ()) or ()),
        "admin_count": len(_field(surface, "admin_interfaces", ()) or ()),
        "login_count": len(_field(surface, "login_interfaces", ()) or ()),
        "technology_count": len(_field(surface, "technologies", ()) or ()),
        "candidate_finding_count": len(_field(assessment, "candidate_findings", ()) or ()),
        "evidence_ref_count": len(_field(assessment, "evidence_refs", ()) or ()),
    }


def _web_assessment_refs(assessment: Any | None) -> tuple[str, ...]:
    if assessment is None:
        return ()
    refs: list[str] = []
    refs.extend(str(item) for item in _field(assessment, "asset_ids", ()) or () if item)
    for evidence in _field(assessment, "evidence_refs", ()) or ():
        evidence_id = _field(evidence, "evidence_id")
        if evidence_id:
            refs.append(str(evidence_id))
    return tuple(_dedupe(refs))


def _framework_context_assembly_payload(assembly: dict[str, Any]) -> dict[str, Any]:
    if not assembly:
        return {}
    tool_contract = _dict(assembly.get("tool_contract"))
    compression = _dict(assembly.get("compression_policy"))
    sections = _dict(assembly.get("context_sections"))
    return {
        "assembly_fingerprint": assembly.get("context_fingerprint"),
        "agent_role": assembly.get("agent_role"),
        "current_phase": assembly.get("current_phase"),
        "objective": _clip(assembly.get("objective"), 360),
        "system_prompt_preview": _clip(assembly.get("system_prompt"), 700),
        "task_prompt_preview": _clip(assembly.get("task_prompt"), 900),
        "context_section_keys": tuple(sections.keys())[:12],
        "tool_contract": {
            "bootstrap_tool_ids": _strings(tool_contract.get("bootstrap_tool_ids"), limit=12),
            "native_callable_tool_ids": _strings(tool_contract.get("native_callable_tool_ids"), limit=24),
            "external_mcp_tool_ids": _strings(tool_contract.get("external_mcp_tool_ids"), limit=12),
            "missing_required_tool_ids": _strings(tool_contract.get("missing_required_tool_ids"), limit=12),
            "gated_tool_ids": _strings(tool_contract.get("gated_tool_ids"), limit=12),
            "tool_call_policy": _clip(tool_contract.get("tool_call_policy"), 500),
        },
        "retrieval": {
            "document_count": len(_list(assembly.get("retrieval_documents"))),
            "citation_count": len(_list(assembly.get("citations"))),
            "citation_refs": _framework_context_assembly_refs(assembly),
        },
        "compression": {
            "strategy": compression.get("strategy"),
            "pinned_budget_hint": compression.get("pinned_budget_hint"),
            "hot_budget_hint": compression.get("hot_budget_hint"),
            "retrieved_budget_hint": compression.get("retrieved_budget_hint"),
            "deferred_policy": _clip(compression.get("deferred_policy"), 360),
            "cache_keys": _strings(compression.get("cache_keys"), limit=12),
        },
        "warnings": _strings(assembly.get("warnings"), limit=12),
    }


def _framework_context_assembly_refs(assembly: dict[str, Any]) -> tuple[str, ...]:
    refs: list[str] = []
    if not assembly:
        return ()
    if assembly.get("context_fingerprint"):
        refs.append(str(assembly.get("context_fingerprint")))
    for citation in _list(assembly.get("citations"))[:12]:
        item = _dict(citation)
        ref = str(item.get("source_id") or item.get("url") or item.get("title") or item.get("chunk_id") or "")
        if ref:
            refs.append(ref)
    for document in _list(assembly.get("retrieval_documents"))[:12]:
        item = _dict(document)
        metadata = _dict(item.get("metadata"))
        ref = str(item.get("source_id") or metadata.get("source_id") or item.get("chunk_id") or metadata.get("chunk_id") or "")
        if ref:
            refs.append(ref)
    return tuple(_dedupe(refs)[:16])


def _host_run_summary(run: Any) -> dict[str, Any]:
    handoff = _field(run, "handoff", {})
    target = _field(handoff, "target", {})
    return {
        "run_id": _field(run, "run_id"),
        "status": str(getattr(_field(run, "status"), "value", _field(run, "status", "")) or ""),
        "execution_requested": bool(_field(run, "execution_requested", False)),
        "target": _safe_json(target),
        "process_id": _field(run, "process_id"),
        "exit_code": _field(run, "exit_code"),
        "last_message": _field(run, "last_message"),
    }


def _event_summary(event: AgentEvent) -> dict[str, Any]:
    payload = event.payload if isinstance(event.payload, dict) else {}
    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "actor": event.actor,
        "run_id": event.run_id,
        "summary": _clip(
            payload.get("summary")
            or payload.get("message")
            or payload.get("reason")
            or payload.get("status")
            or payload.get("action_type")
            or event.event_type,
            260,
        ),
        "created_at": event.created_at.isoformat(),
    }


def _knowledge_source_ids(value: Any) -> tuple[str, ...]:
    rows: list[str] = []
    for item in _list(value):
        hit = _dict(item)
        source = _dict(hit.get("source"))
        source_id = str(source.get("source_id") or hit.get("source_id") or "")
        if source_id:
            rows.append(source_id)
    return tuple(_dedupe(rows))


def _skill_names(value: Any) -> tuple[str, ...]:
    rows: list[str] = []
    for item in _list(value):
        rec = _dict(item)
        skill = _dict(rec.get("skill"))
        name = str(skill.get("name") or rec.get("name") or "")
        if name:
            rows.append(name)
    return tuple(_dedupe(rows))


def _strings(value: Any, *, limit: int) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = []
    return tuple(_dedupe(_clip(item, 220) for item in items if str(item).strip())[:limit])


def _int(value: Any, *, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"


def _dedupe(values: Any) -> list[str]:
    seen: set[str] = set()
    rows: list[str] = []
    for value in values or ():
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        rows.append(text)
    return rows


