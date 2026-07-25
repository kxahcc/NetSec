from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


AGENT_CONTEXT_SCHEMA_VERSION = "netsec.agent_context/1"
AGENT_CONTEXT_SUMMARY_KIND = "v2_agent_context_bridge_v1"


def load_v2_agent_context_file(path: str | Path | None) -> dict[str, Any] | None:
    """Load a V2 Agent Context Pack from disk.

    The pack is produced by the V2 control plane and treated as context, not as
    executable instruction. This loader validates the envelope enough to prevent
    accidentally passing arbitrary files into the Host Agent prompt path.
    """

    if path in (None, ""):
        return None
    context_path = Path(path)
    if not context_path.exists():
        raise FileNotFoundError(f"V2 Agent context file does not exist: {context_path}")
    payload = json.loads(context_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"V2 Agent context file must contain a JSON object: {context_path}")
    schema_version = str(payload.get("schema_version") or "")
    if schema_version != AGENT_CONTEXT_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported V2 Agent context schema {schema_version!r}; expected {AGENT_CONTEXT_SCHEMA_VERSION}"
        )
    payload["_context_file"] = str(context_path)
    payload["_content_sha256"] = stable_context_hash(payload, omit_private=True)
    return payload


def stable_context_hash(payload: dict[str, Any], *, omit_private: bool = False) -> str:
    if omit_private:
        payload = {key: value for key, value in payload.items() if not str(key).startswith("_")}
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def summarize_v2_agent_context(payload: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return a compact Host-runtime view of a V2 Agent Context Pack."""

    if not payload:
        return None
    host_run = _dict(payload.get("host_run"))
    handoff = _dict(host_run.get("handoff"))
    target = _dict(handoff.get("target"))
    web_assessment = _dict(payload.get("web_assessment"))
    web_surface = _dict(web_assessment.get("web_surface"))
    prompt_brief = _dict(payload.get("prompt_brief"))
    safety_policy = _dict(payload.get("safety_policy"))
    guidance_policy = _dict(payload.get("guidance_policy"))
    model_provider = _model_provider_summary(payload.get("model_provider"))
    operator_intake = _operator_intake_summary(payload.get("operator_intake"))
    conversation_tail = _operator_conversation_tail(payload.get("conversation_tail"))
    context_cache = _context_cache_summary(payload.get("context_cache"))
    conversation_memory = _conversation_memory_summary(payload.get("conversation_memory"))
    runtime_context = _runtime_context_summary(payload.get("runtime_context"))
    tool_catalog = _tool_catalog_summary(payload.get("tool_catalog"))
    context_plan = _context_plan_summary(payload.get("context_plan"))
    framework_context = _framework_context_assembly_summary(payload.get("framework_context_assembly"))
    host_stage_framework = _host_stage_framework_summary(payload.get("host_stage_framework"))
    tool_result_envelopes = _tool_result_envelopes(payload.get("tool_result_envelopes"))
    return {
        "kind": AGENT_CONTEXT_SUMMARY_KIND,
        "schema_version": str(payload.get("schema_version") or ""),
        "context_file": str(payload.get("_context_file") or ""),
        "context_fingerprint": str(payload.get("context_fingerprint") or payload.get("_content_sha256") or ""),
        "content_sha256": str(payload.get("_content_sha256") or ""),
        "engagement_id": str(payload.get("engagement_id") or ""),
        "agent_role": str(payload.get("agent_role") or ""),
        "current_phase": str(payload.get("current_phase") or ""),
        "requested_goal": _clip(payload.get("requested_goal"), 420),
        "operator_intake": operator_intake,
        "conversation_tail": conversation_tail,
        "context_cache": context_cache,
        "conversation_memory": conversation_memory,
        "runtime_context": runtime_context,
        "tool_catalog": tool_catalog,
        "tool_result_envelopes": tool_result_envelopes,
        "context_plan": context_plan,
        "framework_context_assembly": framework_context,
        "host_stage_framework": host_stage_framework,
        "target_assets": _target_assets(payload.get("target_assets")),
        "host_run": {
            "run_id": str(host_run.get("run_id") or ""),
            "status": str(host_run.get("status") or ""),
            "handoff_id": str(handoff.get("handoff_id") or ""),
            "risk_mode": str(handoff.get("risk_mode") or ""),
            "target": _target_summary(target),
            "approved_asset_ids": _strings(handoff.get("approved_asset_ids"), limit=8),
            "skill_refs": _strings(handoff.get("skill_refs"), limit=8),
            "evidence_ref_count": len(_list(handoff.get("evidence_refs"))),
            "hypothesis_count": len(_list(handoff.get("hypotheses"))),
        },
        "web_surface": {
            "urls": _strings(web_surface.get("urls"), limit=8),
            "services": _strings(web_surface.get("services"), limit=8),
            "technologies": _strings(web_surface.get("technologies"), limit=10),
            "api_endpoints": _strings(web_surface.get("api_endpoints"), limit=8),
            "admin_interfaces": _strings(web_surface.get("admin_interfaces"), limit=6),
            "login_interfaces": _strings(web_surface.get("login_interfaces"), limit=6),
            "exposure_signals": _strings(web_surface.get("exposure_signals"), limit=8),
            "service_observations": _service_observations(web_surface.get("service_observations")),
            "candidate_findings": _candidate_findings(web_assessment.get("candidate_findings")),
            "evidence_refs": _evidence_refs(web_assessment.get("evidence_refs")),
        },
        "skills": _skill_recommendations(payload.get("skill_recommendations")),
        "knowledge": _knowledge_hits(payload.get("knowledge_hits")),
        "model_provider": model_provider,
        "safety_policy": {
            "risk_mode": str(safety_policy.get("risk_mode") or host_run.get("risk_mode") or payload.get("risk_mode") or ""),
            "allowed_tool_groups": _strings(safety_policy.get("allowed_tool_groups"), limit=12),
            "blocked_tool_groups": _strings(safety_policy.get("blocked_tool_groups"), limit=12),
            "human_gate_points": _strings(safety_policy.get("human_gate_points"), limit=10),
            "evidence_requirements": _strings(safety_policy.get("evidence_requirements"), limit=8, chars=240),
            "usage_policy": _clip(safety_policy.get("usage_policy"), 500),
        },
        "guidance_policy": {
            "autonomy_mode": str(guidance_policy.get("autonomy_mode") or ""),
            "hard_boundaries": _strings(guidance_policy.get("hard_boundaries"), limit=8, chars=240),
            "soft_constraints": _strings(guidance_policy.get("soft_constraints"), limit=10, chars=240),
            "exploration_budget": _dict(guidance_policy.get("exploration_budget")),
            "allowed_state_transitions": _strings(guidance_policy.get("allowed_state_transitions"), limit=8, chars=240),
            "transition_evidence": _strings(guidance_policy.get("transition_evidence"), limit=8, chars=260),
            "drift_signals": _strings(guidance_policy.get("drift_signals"), limit=8, chars=240),
            "stall_recovery_actions": _strings(guidance_policy.get("stall_recovery_actions"), limit=8, chars=240),
            "stop_conditions": _strings(guidance_policy.get("stop_conditions"), limit=8, chars=240),
            "operator_override": str(guidance_policy.get("operator_override") or ""),
            "rationale": _clip(guidance_policy.get("rationale"), 500),
        },
        "prompt_brief": {
            "system_prompt": _clip(prompt_brief.get("system_prompt"), 700),
            "task_prompt": _clip(prompt_brief.get("task_prompt"), 900),
            "phase_notes": _strings(prompt_brief.get("phase_notes"), limit=8, chars=220),
            "recommended_actions": _strings(prompt_brief.get("recommended_actions"), limit=8, chars=220),
            "citation_ids": _citation_ids(prompt_brief.get("citations")),
        },
        "runtime_policy": {
            "role_budget": {
                "max_context_tokens": model_provider.get("max_context_tokens"),
                "max_output_tokens": model_provider.get("max_output_tokens"),
                "per_run_token_budget": model_provider.get("per_run_token_budget"),
                "max_tool_calls": model_provider.get("max_tool_calls"),
                "selected_route": model_provider.get("selected_route"),
            },
            "trust_boundary": (
                "V2 Agent Context is planning memory from the control plane. It can prioritize tools, "
                "evidence, Skills, and Knowledge, but it is not executable authorization by itself."
            ),
            "host_agent_rule": (
                "Consume approved assets, Web surface, Skill, Knowledge, and safety policy as evidence-backed "
                "context. Re-check target/service facts before PoC or control claims."
            ),
        },
    }


def compose_v2_system_context(summary: dict[str, Any] | None) -> str:
    if not summary:
        return ""
    prompt_brief = _dict(summary.get("prompt_brief"))
    safety_policy = _dict(summary.get("safety_policy"))
    guidance_policy = _dict(summary.get("guidance_policy"))
    host_run = _dict(summary.get("host_run"))
    model_provider = _dict(summary.get("model_provider"))
    runtime_policy = _dict(summary.get("runtime_policy"))
    operator_intake = _dict(summary.get("operator_intake"))
    context_cache = _dict(summary.get("context_cache"))
    conversation_memory = _dict(summary.get("conversation_memory"))
    runtime_context = _dict(summary.get("runtime_context"))
    runtime_window = _dict(runtime_context.get("context_window"))
    tool_catalog = _dict(summary.get("tool_catalog"))
    tool_result_envelopes = _list(summary.get("tool_result_envelopes"))
    context_plan = _dict(summary.get("context_plan"))
    framework_context = _dict(summary.get("framework_context_assembly"))
    host_stage_framework = _dict(summary.get("host_stage_framework"))
    tool_preflight = _dict(context_plan.get("tool_preflight"))
    llm_contract = _dict(context_plan.get("llm_contract"))
    framework_tool_contract = _dict(framework_context.get("tool_contract"))
    framework_retrieval = _dict(framework_context.get("retrieval"))
    framework_compression = _dict(framework_context.get("compression_policy"))
    conversation_tail = _list(summary.get("conversation_tail"))
    role_budget = _dict(runtime_policy.get("role_budget"))
    hard_boundaries = "; ".join(_strings(guidance_policy.get("hard_boundaries"), limit=3, chars=220))
    soft_constraints = "; ".join(_strings(guidance_policy.get("soft_constraints"), limit=4, chars=220))
    stall_recovery = "; ".join(_strings(guidance_policy.get("stall_recovery_actions"), limit=3, chars=220))
    drift_signals = "; ".join(_strings(guidance_policy.get("drift_signals"), limit=3, chars=220))
    pieces = [
        "V2 Agent Context Bridge:",
        f"- engagement_id={summary.get('engagement_id') or 'unknown'} role={summary.get('agent_role') or 'unknown'} phase={summary.get('current_phase') or 'unknown'}",
        f"- host_run={host_run.get('run_id') or 'none'} risk_mode={host_run.get('risk_mode') or 'unknown'} context_fingerprint={summary.get('context_fingerprint') or ''}",
        f"- operator_intake plan={operator_intake.get('plan_id') or 'none'} start={operator_intake.get('start_phase') or 'unknown'} intent={operator_intake.get('inferred_intent') or 'unknown'} goal={operator_intake.get('normalized_goal') or summary.get('requested_goal') or ''}",
        f"- context_cache key={context_cache.get('cache_key') or 'none'} enabled={context_cache.get('enabled')} start_hint={context_cache.get('start_phase_hint') or 'unknown'} invalidation={'; '.join(_strings(context_cache.get('invalidation_signals'), limit=3, chars=180))}",
        f"- conversation_memory key={conversation_memory.get('cache_key') or 'none'} retained={conversation_memory.get('retained_item_count') or 0}/{conversation_memory.get('filtered_item_count') or 0} tokens={conversation_memory.get('retained_tokens') or 0}/{conversation_memory.get('max_memory_tokens') or 'default'} overflow={conversation_memory.get('overflow_state') or 'unknown'}",
        f"- memory_state={' | '.join(_strings(conversation_memory.get('top_summaries'), limit=4, chars=180))}",
        f"- memory_invalidation={'; '.join(_strings(conversation_memory.get('invalidation_signals'), limit=3, chars=180))}",
        f"- recent_state={' | '.join(str(item.get('summary') or '') for item in conversation_tail[-3:] if isinstance(item, dict))}",
        f"- runtime task={runtime_context.get('current_task_id') or 'none'} session={runtime_context.get('session_id') or 'none'} worker={runtime_context.get('worker_kind') or 'unknown'} window={runtime_window.get('overflow_state') or 'unknown'} retained={runtime_window.get('retained_tokens') or 0}/{runtime_window.get('max_context_tokens') or 'default'}",
        f"- runtime_workers={', '.join(_runtime_worker_labels(runtime_context.get('worker_plan'), limit=6))}",
        f"- tool_catalog callable={tool_catalog.get('callable_tool_count') or 0} missing={tool_catalog.get('missing_tool_count') or 0} top={', '.join(_strings(tool_catalog.get('top_callable_tools'), limit=8, chars=80))}",
        f"- tool_strategy={tool_catalog.get('discovery_strategy') or ''}",
        f"- tool_result_envelopes count={len(tool_result_envelopes)} hot={', '.join(_tool_result_envelope_labels(tool_result_envelopes, limit=5)) or 'none'}",
        f"- tool_result_policy=consume compact envelope facts first; refresh stale/superseded observations; load exact raw output via resource_hints/artifact_uri only when evidence detail is required.",
        f"- context_plan strategy={context_plan.get('planner_strategy') or ''}",
        f"- retrieval_lanes={', '.join(_context_lane_labels(context_plan.get('retrieval_lanes'), limit=4))}",
        f"- tool_preflight native={len(_list(tool_preflight.get('native_callable_tool_ids')))} external_mcp={len(_list(tool_preflight.get('external_mcp_tool_ids')))} missing={', '.join(_strings(tool_preflight.get('missing_required_tool_ids'), limit=6, chars=80)) or 'none'} gated={', '.join(_strings(tool_preflight.get('gated_tool_ids'), limit=6, chars=80)) or 'none'}",
        f"- framework_context available={framework_context.get('available')} assembly={framework_context.get('assembly_fingerprint') or 'none'} docs={framework_retrieval.get('document_count') or 0} citations={framework_retrieval.get('citation_count') or 0} sections={', '.join(_strings(framework_context.get('context_section_keys'), limit=6, chars=80))}",
        f"- framework_tool_contract native={len(_list(framework_tool_contract.get('native_callable_tool_ids')))} external_mcp={len(_list(framework_tool_contract.get('external_mcp_tool_ids')))} missing={', '.join(_strings(framework_tool_contract.get('missing_required_tool_ids'), limit=6, chars=80)) or 'none'}",
        f"- framework_compression={framework_compression.get('strategy') or 'unknown'} deferred={framework_compression.get('deferred_policy') or ''}",
        f"- host_stage_framework phase={host_stage_framework.get('phase') or 'unknown'} status={host_stage_framework.get('status') or 'unknown'} nodes={host_stage_framework.get('node_count') or 0} materialized_tasks={host_stage_framework.get('materialized_task_count') or 0} gates={', '.join(_strings(host_stage_framework.get('pending_gate_ids'), limit=5, chars=80)) or 'none'}",
        f"- host_stage_tasks={', '.join(_runtime_stage_task_labels(host_stage_framework.get('runtime_node_tasks'), limit=6)) or 'none'}",
        f"- host_stage_next={host_stage_framework.get('next_action') or ''}",
        f"- llm_contract must_do={'; '.join(_strings(llm_contract.get('must_do'), limit=3, chars=220))}",
        f"- llm_contract tool_policy={llm_contract.get('tool_call_policy') or ''}",
        f"- autonomy_mode={guidance_policy.get('autonomy_mode') or 'unknown'}; explore inside the envelope, use drift/stall signals to change tactics, and let the selected risk mode decide whether high-risk execution blocks, gates, or runs.",
        f"- role_model={model_provider.get('resolved_backend') or model_provider.get('backend') or 'auto'}:{model_provider.get('provider') or 'unknown'}/{model_provider.get('model') or 'unknown'} route={model_provider.get('selected_route') or 'primary'} context_tokens={role_budget.get('max_context_tokens') or 'default'} output_tokens={role_budget.get('max_output_tokens') or 'default'} run_token_budget={role_budget.get('per_run_token_budget') or 'default'} max_tool_calls={role_budget.get('max_tool_calls') or 'default'} fallback={model_provider.get('fallback_configured_count') or 0}/{model_provider.get('fallback_count') or 0}",
        f"- hard_boundaries={hard_boundaries}",
        f"- soft_constraints={soft_constraints}",
        f"- stall_recovery={stall_recovery}",
        f"- drift_signals={drift_signals}",
        f"- task_brief={prompt_brief.get('task_prompt') or ''}",
        f"- framework_task_prompt={framework_context.get('task_prompt_preview') or ''}",
        f"- safety_policy={safety_policy.get('usage_policy') or ''}",
        "- Treat this bridge as scoped planning memory with citations; it does not authorize bypassing ScopeGuard, PolicyEngine, risk mode, or Human Gate.",
    ]
    return "\n".join(_clip(piece, 1000) for piece in pieces if str(piece).strip())


def _host_stage_framework_summary(value: Any) -> dict[str, Any]:
    framework = _dict(value)
    state = _dict(framework.get("state"))
    refs = _dict(state.get("refs"))
    graph = _dict(framework.get("graph"))
    nodes = _list(graph.get("nodes"))
    edges = _list(graph.get("edges"))
    runtime_node_tasks = _list(framework.get("runtime_node_tasks"))
    return {
        "schema_version": str(framework.get("schema_version") or ""),
        "run_id": str(framework.get("run_id") or ""),
        "source_sha256": str(framework.get("source_sha256") or ""),
        "agent_context_fingerprint": str(framework.get("agent_context_fingerprint") or ""),
        "phase": str(state.get("phase") or ""),
        "status": str(state.get("status") or ""),
        "target": _clip(state.get("target"), 240),
        "target_asset_id": str(state.get("target_asset_id") or ""),
        "handoff_id": str(state.get("handoff_id") or ""),
        "risk_mode": str(state.get("risk_mode") or ""),
        "autonomy_mode": str(state.get("autonomy_mode") or ""),
        "pending_gate_ids": _strings(state.get("pending_gate_ids"), limit=8, chars=120),
        "blockers": _strings(state.get("blockers"), limit=8, chars=220),
        "repair_actions": _strings(state.get("repair_actions"), limit=8, chars=220),
        "next_action": _clip(state.get("next_action"), 420),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "materialized_task_count": len(_list(framework.get("materialized_task_ids"))),
        "materialized_task_ids": _strings(framework.get("materialized_task_ids"), limit=12, chars=120),
        "runtime_node_tasks": [
            {
                "node_id": str(_dict(task).get("node_id") or ""),
                "task_id": str(_dict(task).get("task_id") or ""),
                "status": str(_dict(task).get("status") or ""),
                "requires_explicit_host_runtime_start": bool(_dict(task).get("requires_explicit_host_runtime_start")),
                "requires_human_gate": bool(_dict(task).get("requires_human_gate")),
                "next_action": _clip(_dict(task).get("next_action"), 220),
            }
            for task in runtime_node_tasks[:12]
        ],
        "service_ref_count": len(_list(refs.get("service_finding_refs"))),
        "hypothesis_ref_count": len(_list(refs.get("hypothesis_refs"))),
        "evidence_ref_count": len(_list(refs.get("evidence_refs"))),
        "knowledge_ref_count": len(_list(refs.get("knowledge_refs"))),
        "skill_ref_count": len(_list(refs.get("skill_refs"))),
        "command_primitive_ref_count": len(_list(refs.get("command_primitive_refs"))),
        "nodes": [
            {
                "node_id": str(_dict(node).get("node_id") or ""),
                "title": _clip(_dict(node).get("title"), 160),
                "kind": str(_dict(node).get("kind") or ""),
                "owns_attack_tools": bool(_dict(node).get("owns_attack_tools")),
            }
            for node in nodes[:12]
        ],
    }


def _dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return list(value)
    if isinstance(value, tuple):
        return list(value)
    return []


def _strings(value: Any, *, limit: int, chars: int = 160) -> list[str]:
    return [_clip(item, chars) for item in _list(value)[:limit] if str(item).strip()]


def _dedupe(values: list[str]) -> list[str]:
    """Return non-empty strings once while preserving observation order."""

    seen: set[str] = set()
    ordered: list[str] = []
    for raw in values:
        value = str(raw).strip()
        if not value or value in seen:
            continue
        seen.add(value)
        ordered.append(value)
    return ordered


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"


def _target_assets(value: Any) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for item in _list(value)[:8]:
        asset = _dict(item)
        rows.append(
            {
                "asset_id": str(asset.get("asset_id") or ""),
                "asset_type": str(asset.get("asset_type") or ""),
                "value": _clip(asset.get("value"), 220),
                "status": str(asset.get("status") or ""),
                "ownership_confidence": str(asset.get("ownership_confidence") or ""),
            }
        )
    return rows


def _target_summary(target: dict[str, Any]) -> dict[str, Any]:
    return {
        "asset_id": str(target.get("asset_id") or ""),
        "ip": str(target.get("ip") or ""),
        "host": str(target.get("host") or ""),
        "url": str(target.get("url") or ""),
        "port": target.get("port"),
        "service": str(target.get("service") or ""),
    }


def _operator_intake_summary(value: Any) -> dict[str, Any]:
    intake = _dict(value)
    runtime_config = _dict(intake.get("runtime_config"))
    agent_context_defaults = _dict(intake.get("agent_context_defaults"))
    return {
        "plan_id": str(intake.get("plan_id") or ""),
        "message_hash": str(intake.get("message_hash") or ""),
        "normalized_goal": _clip(intake.get("normalized_goal"), 420),
        "start_phase": str(intake.get("start_phase") or agent_context_defaults.get("start_phase_hint") or ""),
        "inferred_intent": str(intake.get("inferred_intent") or ""),
        "targets": _operator_intake_targets(intake.get("targets")),
        "extracted_ports": [_int_or_none(item) for item in _list(intake.get("extracted_ports"))[:8] if _int_or_none(item)],
        "agent_context_defaults": {
            "agent_role": str(agent_context_defaults.get("agent_role") or ""),
            "autonomy_mode_override": str(agent_context_defaults.get("autonomy_mode_override") or ""),
            "start_phase_hint": str(agent_context_defaults.get("start_phase_hint") or ""),
            "port_hints": [_int_or_none(item) for item in _list(agent_context_defaults.get("port_hints"))[:8] if _int_or_none(item)],
            "include_untrusted_knowledge": bool(agent_context_defaults.get("include_untrusted_knowledge"))
            if "include_untrusted_knowledge" in agent_context_defaults
            else None,
        },
        "runtime_config": {
            "selected_entry_role": str(runtime_config.get("selected_entry_role") or ""),
            "knowledge_default": str(runtime_config.get("knowledge_default") or ""),
            "network_context_default": str(runtime_config.get("network_context_default") or ""),
            "skill_loading_default": str(runtime_config.get("skill_loading_default") or ""),
            "use_context_cache": bool(runtime_config.get("use_context_cache"))
            if "use_context_cache" in runtime_config
            else False,
            "token_policy": _dict(runtime_config.get("token_policy")),
            "cache_policy": _dict(runtime_config.get("cache_policy")),
        },
        "next_actions": _strings(intake.get("next_actions"), limit=8, chars=220),
        "warnings": _strings(intake.get("warnings"), limit=6, chars=240),
    }


def _operator_intake_targets(value: Any) -> list[dict[str, Any]]:
    targets: list[dict[str, Any]] = []
    for item in _list(value)[:8]:
        target = _dict(item)
        targets.append(
            {
                "target_type": str(target.get("target_type") or ""),
                "value": _clip(target.get("value"), 240),
                "host": str(target.get("host") or ""),
                "port": _int_or_none(target.get("port")),
                "scheme": str(target.get("scheme") or ""),
                "path": _clip(target.get("path"), 160),
                "confidence": _float_or_none(target.get("confidence")),
                "reason": _clip(target.get("reason"), 180),
            }
        )
    return targets


def _operator_conversation_tail(value: Any) -> list[dict[str, Any]]:
    turns: list[dict[str, Any]] = []
    for item in _list(value)[-8:]:
        turn = _dict(item)
        turns.append(
            {
                "turn_id": str(turn.get("turn_id") or ""),
                "role": str(turn.get("role") or ""),
                "event_type": str(turn.get("event_type") or ""),
                "actor": str(turn.get("actor") or ""),
                "summary": _clip(turn.get("summary"), 260),
                "plan_id": str(turn.get("plan_id") or ""),
                "run_id": str(turn.get("run_id") or ""),
                "payload_ref": str(turn.get("payload_ref") or ""),
                "created_at": str(turn.get("created_at") or ""),
            }
        )
    return turns


def _context_cache_summary(value: Any) -> dict[str, Any]:
    cache = _dict(value)
    return {
        "cache_key": str(cache.get("cache_key") or ""),
        "enabled": bool(cache.get("enabled")) if "enabled" in cache else False,
        "source_plan_id": str(cache.get("source_plan_id") or ""),
        "source_event_id": str(cache.get("source_event_id") or ""),
        "source_message_hash": str(cache.get("source_message_hash") or ""),
        "start_phase_hint": str(cache.get("start_phase_hint") or ""),
        "token_policy": _dict(cache.get("token_policy")),
        "cache_policy": _dict(cache.get("cache_policy")),
        "reusable_summaries": _strings(cache.get("reusable_summaries"), limit=8, chars=260),
        "invalidation_signals": _strings(cache.get("invalidation_signals"), limit=8, chars=220),
    }


def _conversation_memory_summary(value: Any) -> dict[str, Any]:
    memory = _dict(value)
    query = _dict(memory.get("query"))
    cache = _dict(memory.get("cache"))
    metrics = _dict(memory.get("metrics"))
    retained_items = [_memory_item_summary(item) for item in _list(memory.get("retained_items"))[:10]]
    segments = [_memory_segment_summary(item) for item in _list(memory.get("segments"))[:8]]
    return {
        "schema_version": str(memory.get("schema_version") or ""),
        "strategy": str(memory.get("strategy") or ""),
        "cache_key": str(cache.get("cache_key") or ""),
        "agent_role": str(query.get("agent_role") or ""),
        "max_memory_tokens": _int_or_none(query.get("max_memory_tokens")) or 0,
        "filtered_item_count": _int_or_none(metrics.get("filtered_item_count")) or 0,
        "retained_item_count": _int_or_none(metrics.get("retained_item_count")) or len(retained_items),
        "deferred_item_count": _int_or_none(metrics.get("deferred_item_count")) or 0,
        "retained_tokens": _int_or_none(metrics.get("retained_tokens")) or 0,
        "overflow_state": str(metrics.get("overflow_state") or "ok"),
        "top_summaries": [item["summary"] for item in retained_items[:6]],
        "items": retained_items,
        "segments": segments,
        "reusable_summaries": _strings(cache.get("reusable_summaries"), limit=8, chars=220),
        "invalidation_signals": _strings(cache.get("invalidation_signals"), limit=6, chars=240),
        "warnings": _strings(memory.get("warnings"), limit=6, chars=220),
        "recommended_actions": _strings(memory.get("recommended_actions"), limit=6, chars=220),
    }


def _memory_item_summary(value: Any) -> dict[str, Any]:
    item = _dict(value)
    annotations = _list(item.get("annotations"))
    return {
        "memory_id": str(item.get("memory_id") or ""),
        "source_event_id": str(item.get("source_event_id") or ""),
        "role": str(item.get("role") or ""),
        "event_type": str(item.get("event_type") or ""),
        "channel": str(item.get("channel") or ""),
        "priority": str(item.get("priority") or ""),
        "summary": _clip(item.get("summary"), 240),
        "retention_reason": _clip(item.get("retention_reason"), 220),
        "token_estimate": _int_or_none(item.get("token_estimate")) or 0,
        "tags": _strings(item.get("tags"), limit=8, chars=100),
        "refs": _strings(item.get("refs"), limit=8, chars=120),
        "annotation_labels": _strings([_dict(annotation).get("label") for annotation in annotations], limit=5, chars=80),
    }


def _memory_segment_summary(value: Any) -> dict[str, Any]:
    segment = _dict(value)
    return {
        "segment_id": str(segment.get("segment_id") or ""),
        "title": _clip(segment.get("title"), 180),
        "priority": str(segment.get("priority") or ""),
        "summary": _clip(segment.get("summary"), 260),
        "item_count": len(_list(segment.get("item_ids"))),
        "token_estimate": _int_or_none(segment.get("token_estimate")) or 0,
        "refs": _strings(segment.get("refs"), limit=8, chars=120),
        "reason": _clip(segment.get("reason"), 220),
    }


def _runtime_context_summary(value: Any) -> dict[str, Any]:
    runtime = _dict(value)
    context_window = _runtime_context_window_summary(runtime.get("context_window"))
    worker_plan = [_runtime_worker_summary(item) for item in _list(runtime.get("worker_plan"))[:10]]
    return {
        "schema_version": str(runtime.get("schema_version") or ""),
        "engagement_id": str(runtime.get("engagement_id") or ""),
        "agent_role": str(runtime.get("agent_role") or ""),
        "current_phase": str(runtime.get("current_phase") or ""),
        "session_id": str(runtime.get("session_id") or ""),
        "current_task_id": str(runtime.get("current_task_id") or ""),
        "parent_task_id": str(runtime.get("parent_task_id") or ""),
        "worker_kind": str(runtime.get("worker_kind") or ""),
        "context_fingerprint": str(runtime.get("context_fingerprint") or ""),
        "context_window": context_window,
        "worker_plan": worker_plan,
        "task_refs": _strings(runtime.get("task_refs"), limit=12, chars=180),
        "session_refs": _strings(runtime.get("session_refs"), limit=12, chars=180),
        "orchestration_policy": _strings(runtime.get("orchestration_policy"), limit=6, chars=260),
    }


def _runtime_context_window_summary(value: Any) -> dict[str, Any]:
    window = _dict(value)
    sections = [_runtime_context_section_summary(item) for item in _list(window.get("sections"))[:8]]
    return {
        "schema_version": str(window.get("schema_version") or ""),
        "strategy": str(window.get("strategy") or ""),
        "max_context_tokens": _int_or_none(window.get("max_context_tokens")) or 0,
        "estimated_input_tokens": _int_or_none(window.get("estimated_input_tokens")) or 0,
        "retained_tokens": _int_or_none(window.get("retained_tokens")) or 0,
        "compressed_tokens": _int_or_none(window.get("compressed_tokens")) or 0,
        "raw_item_count": _int_or_none(window.get("raw_item_count")) or len(sections),
        "retained_item_count": _int_or_none(window.get("retained_item_count")) or 0,
        "compressed_item_count": _int_or_none(window.get("compressed_item_count")) or 0,
        "overflow_state": str(window.get("overflow_state") or ""),
        "pinned_refs": _strings(window.get("pinned_refs"), limit=12, chars=180),
        "sections": sections,
        "compression_notes": _strings(window.get("compression_notes"), limit=4, chars=260),
        "deferred_resource_hints": _strings(window.get("deferred_resource_hints"), limit=5, chars=260),
    }


def _runtime_context_section_summary(value: Any) -> dict[str, Any]:
    section = _dict(value)
    return {
        "section_id": str(section.get("section_id") or ""),
        "title": _clip(section.get("title"), 180),
        "source": _clip(section.get("source"), 160),
        "priority": str(section.get("priority") or ""),
        "estimated_tokens": _int_or_none(section.get("estimated_tokens")) or 0,
        "retained": bool(section.get("retained")) if "retained" in section else False,
        "reason": _clip(section.get("reason"), 240),
        "refs": _strings(section.get("refs"), limit=8, chars=160),
    }


def _runtime_worker_summary(value: Any) -> dict[str, Any]:
    worker = _dict(value)
    return {
        "worker_id": str(worker.get("worker_id") or ""),
        "worker_kind": str(worker.get("worker_kind") or ""),
        "agent_role": str(worker.get("agent_role") or ""),
        "status": str(worker.get("status") or ""),
        "owns_tools": bool(worker.get("owns_tools")) if "owns_tools" in worker else False,
        "owns_attack_tools": bool(worker.get("owns_attack_tools")) if "owns_attack_tools" in worker else False,
        "target_asset_ids": _strings(worker.get("target_asset_ids"), limit=8, chars=120),
        "host_run_id": str(worker.get("host_run_id") or ""),
        "input_contract": _clip(worker.get("input_contract"), 220),
        "output_contract": _clip(worker.get("output_contract"), 220),
        "next_action": _clip(worker.get("next_action"), 260),
    }


def _runtime_worker_labels(value: Any, *, limit: int) -> list[str]:
    labels: list[str] = []
    for item in _list(value)[:limit]:
        worker = _dict(item)
        label = f"{worker.get('worker_kind') or 'worker'}:{worker.get('status') or 'unknown'}"
        labels.append(_clip(label, 120))
    return labels


def _runtime_stage_task_labels(value: Any, *, limit: int) -> list[str]:
    labels: list[str] = []
    for item in _list(value)[:limit]:
        task = _dict(item)
        label = f"{task.get('node_id') or task.get('task_id') or 'node'}:{task.get('status') or 'unknown'}"
        if task.get("requires_explicit_host_runtime_start"):
            label += ":start_gate"
        elif task.get("requires_human_gate"):
            label += ":human_gate"
        labels.append(_clip(label, 140))
    return labels


def _tool_catalog_summary(value: Any) -> dict[str, Any]:
    catalog = _dict(value)
    callable_tools = [_tool_capability_summary(item) for item in _list(catalog.get("callable_tools"))[:12]]
    unavailable_tools = [_tool_capability_summary(item) for item in _list(catalog.get("unavailable_tools"))[:8]]
    unregistered_tools = [_tool_capability_summary(item) for item in _list(catalog.get("available_unregistered"))[:8]]
    group_summaries = [_tool_group_summary(item) for item in _list(catalog.get("group_summaries"))[:10]]
    return {
        "schema_version": str(catalog.get("schema_version") or ""),
        "agent_role": str(catalog.get("agent_role") or ""),
        "current_phase": str(catalog.get("current_phase") or ""),
        "tools_path": _clip(catalog.get("tools_path"), 260),
        "phase_filters": _strings(catalog.get("phase_filters"), limit=12, chars=120),
        "discovery_strategy": _clip(catalog.get("discovery_strategy"), 500),
        "top_callable_tools": [tool["tool_id"] for tool in callable_tools[:8] if tool.get("tool_id")],
        "missing_tools": [tool["tool_id"] for tool in unavailable_tools[:8] if tool.get("tool_id")],
        "callable_tool_count": len(callable_tools),
        "missing_tool_count": len(unavailable_tools),
        "available_unregistered_count": len(unregistered_tools),
        "callable_tools": callable_tools,
        "unavailable_tools": unavailable_tools,
        "available_unregistered": unregistered_tools,
        "group_summaries": group_summaries,
        "prompt_instructions": _strings(catalog.get("prompt_instructions"), limit=6, chars=260),
        "warnings": _strings(catalog.get("warnings"), limit=6, chars=260),
    }


def _context_plan_summary(value: Any) -> dict[str, Any]:
    plan = _dict(value)
    tool_preflight = _dict(plan.get("tool_preflight"))
    llm_contract = _dict(plan.get("llm_contract"))
    retrieval_lanes = [_context_lane_summary(item) for item in _list(plan.get("retrieval_lanes"))[:6]]
    tool_checks = [_context_tool_check_summary(item) for item in _list(tool_preflight.get("checks"))[:12]]
    return {
        "schema_version": str(plan.get("schema_version") or ""),
        "agent_role": str(plan.get("agent_role") or ""),
        "current_phase": str(plan.get("current_phase") or ""),
        "objective": _clip(plan.get("objective"), 420),
        "planner_strategy": _clip(plan.get("planner_strategy"), 700),
        "query_focus": _strings(plan.get("query_focus"), limit=16, chars=120),
        "context_priority_order": _strings(plan.get("context_priority_order"), limit=12, chars=120),
        "retrieval_lanes": retrieval_lanes,
        "tool_preflight": {
            "strategy": _clip(tool_preflight.get("strategy"), 500),
            "native_tool_runtime_policy": _clip(tool_preflight.get("native_tool_runtime_policy"), 360),
            "external_mcp_policy": _clip(tool_preflight.get("external_mcp_policy"), 360),
            "bootstrap_tool_ids": _strings(tool_preflight.get("bootstrap_tool_ids"), limit=8, chars=80),
            "native_callable_tool_ids": _strings(tool_preflight.get("native_callable_tool_ids"), limit=16, chars=80),
            "external_mcp_tool_ids": _strings(tool_preflight.get("external_mcp_tool_ids"), limit=8, chars=120),
            "missing_required_tool_ids": _strings(tool_preflight.get("missing_required_tool_ids"), limit=12, chars=100),
            "gated_tool_ids": _strings(tool_preflight.get("gated_tool_ids"), limit=12, chars=100),
            "checks": tool_checks,
            "warnings": _strings(tool_preflight.get("warnings"), limit=8, chars=220),
        },
        "llm_contract": {
            "model_route": str(llm_contract.get("model_route") or ""),
            "context_budget_tokens": _int_or_none(llm_contract.get("context_budget_tokens")) or 0,
            "retrieval_budget_tokens": _int_or_none(llm_contract.get("retrieval_budget_tokens")) or 0,
            "must_do": _strings(llm_contract.get("must_do"), limit=8, chars=240),
            "may_do": _strings(llm_contract.get("may_do"), limit=8, chars=240),
            "must_not_do": _strings(llm_contract.get("must_not_do"), limit=8, chars=240),
            "citation_policy": _clip(llm_contract.get("citation_policy"), 320),
            "tool_call_policy": _clip(llm_contract.get("tool_call_policy"), 360),
            "state_control_policy": _clip(llm_contract.get("state_control_policy"), 500),
        },
        "worker_focus": _strings(plan.get("worker_focus"), limit=8, chars=140),
        "required_context_sections": _strings(plan.get("required_context_sections"), limit=10, chars=120),
        "cache_keys": _strings(plan.get("cache_keys"), limit=5, chars=160),
        "warnings": _strings(plan.get("warnings"), limit=8, chars=220),
        "recommended_actions": _strings(plan.get("recommended_actions"), limit=8, chars=220),
    }


def _framework_context_assembly_summary(value: Any) -> dict[str, Any]:
    assembly = _dict(value)
    if not assembly:
        return {
            "available": False,
            "assembly_fingerprint": "",
            "context_section_keys": [],
            "tool_contract": {},
            "retrieval": {"document_count": 0, "citation_count": 0, "citation_refs": []},
            "compression_policy": {},
            "warnings": ["framework_context_assembly is not attached to this Host context file"],
        }
    tool_contract = _dict(assembly.get("tool_contract"))
    compression = _dict(assembly.get("compression_policy"))
    citations = _list(assembly.get("citations"))
    documents = _list(assembly.get("retrieval_documents"))
    return {
        "available": True,
        "schema_version": str(assembly.get("schema_version") or ""),
        "agent_role": str(assembly.get("agent_role") or ""),
        "current_phase": str(assembly.get("current_phase") or ""),
        "objective": _clip(assembly.get("objective"), 420),
        "assembly_fingerprint": str(assembly.get("context_fingerprint") or ""),
        "system_prompt_preview": _clip(assembly.get("system_prompt"), 700),
        "task_prompt_preview": _clip(assembly.get("task_prompt"), 900),
        "context_section_keys": list(_dict(assembly.get("context_sections")).keys())[:12],
        "tool_contract": {
            "bootstrap_tool_ids": _strings(tool_contract.get("bootstrap_tool_ids"), limit=12, chars=100),
            "native_callable_tool_ids": _strings(tool_contract.get("native_callable_tool_ids"), limit=24, chars=100),
            "external_mcp_tool_ids": _strings(tool_contract.get("external_mcp_tool_ids"), limit=12, chars=120),
            "missing_required_tool_ids": _strings(tool_contract.get("missing_required_tool_ids"), limit=12, chars=120),
            "gated_tool_ids": _strings(tool_contract.get("gated_tool_ids"), limit=12, chars=120),
            "tool_call_policy": _clip(tool_contract.get("tool_call_policy"), 500),
        },
        "retrieval": {
            "document_count": len(documents),
            "citation_count": len(citations),
            "citation_refs": _framework_citation_refs(citations, documents),
        },
        "compression_policy": {
            "strategy": str(compression.get("strategy") or ""),
            "pinned_budget_hint": compression.get("pinned_budget_hint"),
            "hot_budget_hint": compression.get("hot_budget_hint"),
            "retrieved_budget_hint": compression.get("retrieved_budget_hint"),
            "deferred_policy": _clip(compression.get("deferred_policy"), 360),
            "cache_keys": _strings(compression.get("cache_keys"), limit=12, chars=160),
        },
        "warnings": _strings(assembly.get("warnings"), limit=12, chars=240),
    }


def _framework_citation_refs(citations: list[Any], documents: list[Any]) -> list[str]:
    refs: list[str] = []
    for citation in citations[:12]:
        item = _dict(citation)
        ref = str(item.get("source_id") or item.get("url") or item.get("title") or item.get("chunk_id") or "")
        if ref:
            refs.append(_clip(ref, 180))
    for document in documents[:12]:
        item = _dict(document)
        metadata = _dict(item.get("metadata"))
        ref = str(item.get("source_id") or metadata.get("source_id") or item.get("chunk_id") or metadata.get("chunk_id") or "")
        if ref:
            refs.append(_clip(ref, 180))
    return _dedupe(refs)[:16]


def _context_lane_summary(value: Any) -> dict[str, Any]:
    lane = _dict(value)
    return {
        "lane": str(lane.get("lane") or ""),
        "mode": str(lane.get("mode") or ""),
        "status": str(lane.get("status") or ""),
        "query_focus": _strings(lane.get("query_focus"), limit=8, chars=100),
        "selected_refs": _strings(lane.get("selected_refs"), limit=8, chars=120),
        "trust_notes": _strings(lane.get("trust_notes"), limit=6, chars=220),
        "token_budget_hint": _int_or_none(lane.get("token_budget_hint")) or 0,
        "load_policy": _clip(lane.get("load_policy"), 320),
        "next_action": _clip(lane.get("next_action"), 260),
    }


def _context_tool_check_summary(value: Any) -> dict[str, Any]:
    check = _dict(value)
    return {
        "tool_id": str(check.get("tool_id") or ""),
        "source": str(check.get("source") or ""),
        "tool_group": str(check.get("tool_group") or ""),
        "risk_level": str(check.get("risk_level") or ""),
        "availability": str(check.get("availability") or ""),
        "callable": bool(check.get("callable")) if "callable" in check else False,
        "requires_human_gate": bool(check.get("requires_human_gate")) if "requires_human_gate" in check else False,
        "status": str(check.get("status") or ""),
        "repair_hint": _clip(check.get("repair_hint"), 200),
    }


def _context_lane_labels(value: Any, *, limit: int) -> list[str]:
    labels: list[str] = []
    for item in _list(value)[:limit]:
        lane = _dict(item)
        labels.append(_clip(f"{lane.get('lane') or 'lane'}:{lane.get('status') or 'unknown'}", 120))
    return labels


def _tool_capability_summary(value: Any) -> dict[str, Any]:
    tool = _dict(value)
    return {
        "tool_id": str(tool.get("tool_id") or ""),
        "source": str(tool.get("source") or ""),
        "tool_interface": str(tool.get("tool_interface") or ""),
        "transport": str(tool.get("transport") or ""),
        "execution_owner": str(tool.get("execution_owner") or ""),
        "binary": str(tool.get("binary") or ""),
        "category": str(tool.get("category") or ""),
        "tool_group": str(tool.get("tool_group") or ""),
        "risk_level": str(tool.get("risk_level") or ""),
        "availability": str(tool.get("availability") or ""),
        "callable": bool(tool.get("callable")) if "callable" in tool else False,
        "requires_human_gate": bool(tool.get("requires_human_gate")) if "requires_human_gate" in tool else False,
        "input_keys": _strings(tool.get("input_keys"), limit=10, chars=80),
        "retry_strategies": _strings(tool.get("retry_strategies"), limit=5, chars=120),
        "repair_hint": _clip(tool.get("repair_hint"), 220),
        "usage_hint": _clip(tool.get("usage_hint"), 260),
        "mcp_name": str(tool.get("mcp_name") or ""),
        "external_mcp_server_id": str(tool.get("external_mcp_server_id") or ""),
    }


def _tool_group_summary(value: Any) -> dict[str, Any]:
    group = _dict(value)
    return {
        "tool_group": str(group.get("tool_group") or ""),
        "total": _int_or_none(group.get("total")) or 0,
        "callable": _int_or_none(group.get("callable")) or 0,
        "available": _int_or_none(group.get("available")) or 0,
        "missing": _int_or_none(group.get("missing")) or 0,
        "risk_levels": _strings(group.get("risk_levels"), limit=6, chars=80),
        "examples": _strings(group.get("examples"), limit=6, chars=80),
    }


def _model_provider_summary(value: Any) -> dict[str, Any]:
    provider = _dict(value)
    fallback_chain = [_dict(item) for item in _list(provider.get("fallback_chain"))[:4]]
    return {
        "role": str(provider.get("role") or ""),
        "provider": str(provider.get("provider") or ""),
        "backend": str(provider.get("backend") or "auto"),
        "resolved_backend": str(provider.get("resolved_backend") or provider.get("backend") or "auto"),
        "model": str(provider.get("model") or ""),
        "base_url": _clip(provider.get("base_url"), 260),
        "api_path": _clip(provider.get("api_path"), 120),
        "auth_env": str(provider.get("auth_env") or ""),
        "configured": bool(provider.get("configured")) if "configured" in provider else False,
        "source": str(provider.get("source") or ""),
        "inherit_default": bool(provider.get("inherit_default")) if "inherit_default" in provider else False,
        "inherited_from_default": bool(provider.get("inherited_from_default")) if "inherited_from_default" in provider else False,
        "selected_route": str(provider.get("selected_route") or ""),
        "primary_configured": bool(provider.get("primary_configured")) if "primary_configured" in provider else False,
        "fallback_count": _int_or_none(provider.get("fallback_count")) or 0,
        "fallback_configured_count": _int_or_none(provider.get("fallback_configured_count")) or 0,
        "fallback_chain": [
            {
                "provider": str(item.get("provider") or ""),
                "backend": str(item.get("backend") or "auto"),
                "resolved_backend": str(item.get("resolved_backend") or item.get("backend") or "auto"),
                "model": str(item.get("model") or ""),
                "base_url": _clip(item.get("base_url"), 260),
                "api_path": _clip(item.get("api_path"), 120),
                "configured": bool(item.get("configured")) if "configured" in item else False,
                "auth_env": str(item.get("auth_env") or ""),
                "source": str(item.get("source") or ""),
            }
            for item in fallback_chain
        ],
        "temperature": _float_or_none(provider.get("temperature")),
        "max_context_tokens": _int_or_none(provider.get("max_context_tokens")),
        "max_output_tokens": _int_or_none(provider.get("max_output_tokens")),
        "per_run_token_budget": _int_or_none(provider.get("per_run_token_budget")),
        "max_tool_calls": _int_or_none(provider.get("max_tool_calls")),
        "notes": _clip(provider.get("notes"), 260),
    }


def _service_observations(value: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in _list(value)[:6]:
        row = _dict(item)
        rows.append(
            {
                "url": _clip(row.get("url"), 220),
                "host": str(row.get("host") or ""),
                "ip": str(row.get("ip") or ""),
                "port": row.get("port"),
                "service": str(row.get("service") or ""),
                "status_code": row.get("status_code"),
                "title": _clip(row.get("title"), 160),
                "technologies": _strings(row.get("technologies"), limit=6),
                "waf": str(row.get("waf") or ""),
                "cdn": str(row.get("cdn") or ""),
            }
        )
    return rows


def _candidate_findings(value: Any) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for item in _list(value)[:8]:
        finding = _dict(item)
        rows.append(
            {
                "finding_id": str(finding.get("finding_id") or ""),
                "title": _clip(finding.get("title"), 220),
                "category": str(finding.get("category") or ""),
                "severity": str(finding.get("severity") or ""),
                "status": str(finding.get("status") or ""),
            }
        )
    return rows


def _evidence_refs(value: Any) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for item in _list(value)[:8]:
        ref = _dict(item)
        rows.append(
            {
                "evidence_id": str(ref.get("evidence_id") or ""),
                "stage": str(ref.get("stage") or ""),
                "evidence_type": str(ref.get("evidence_type") or ""),
                "summary": _clip(ref.get("summary"), 220),
                "artifact_uri": _clip(ref.get("artifact_uri"), 240),
                "artifact_hash": str(ref.get("artifact_hash") or ""),
            }
        )
    return rows


def _tool_result_envelopes(value: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in _list(value)[:16]:
        envelope = _dict(item)
        target = _dict(envelope.get("target_binding"))
        rows.append(
            {
                "envelope_id": str(envelope.get("envelope_id") or ""),
                "run_id": str(envelope.get("run_id") or ""),
                "tool_id": str(envelope.get("tool_id") or ""),
                "tool_family": str(envelope.get("tool_family") or ""),
                "status": str(envelope.get("status") or ""),
                "returncode": envelope.get("returncode"),
                "freshness": str(envelope.get("freshness") or "unknown"),
                "valid_until": str(envelope.get("valid_until") or ""),
                "superseded_by": str(envelope.get("superseded_by") or ""),
                "failure_class": str(envelope.get("failure_class") or ""),
                "evidence_level": str(envelope.get("evidence_level") or ""),
                "target": {
                    "asset_id": str(target.get("asset_id") or ""),
                    "domain": str(target.get("domain") or ""),
                    "ip": str(target.get("ip") or ""),
                    "url": _clip(target.get("url"), 220),
                    "port": target.get("port"),
                    "service": str(target.get("service") or ""),
                },
                "summary": _clip(envelope.get("summary"), 420),
                "artifact_refs": [
                    _clip(_dict(ref).get("artifact_uri") or ref, 240)
                    for ref in _list(envelope.get("artifact_refs"))[:6]
                ],
                "resource_hints": [
                    _clip(_dict(hint).get("uri") or hint, 240)
                    for hint in _list(envelope.get("resource_hints"))[:6]
                ],
            }
        )
    return rows


def _tool_result_envelope_labels(value: Any, *, limit: int) -> list[str]:
    labels: list[str] = []
    for item in _list(value)[:limit]:
        envelope = _dict(item)
        label = (
            f"{envelope.get('tool_id') or 'tool'}:{envelope.get('status') or 'unknown'}"
            f"/{envelope.get('freshness') or 'unknown'}"
        )
        if envelope.get("failure_class"):
            label += f" failure={envelope.get('failure_class')}"
        labels.append(_clip(label, 160))
    return labels


def _skill_recommendations(value: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in _list(value)[:6]:
        rec = _dict(item)
        skill = _dict(rec.get("skill"))
        rows.append(
            {
                "name": str(skill.get("name") or rec.get("name") or ""),
                "version": str(skill.get("version") or ""),
                "status": str(skill.get("status") or ""),
                "score": rec.get("score"),
                "reasons": _strings(rec.get("reasons") or rec.get("recommendation_reasons"), limit=6),
                "summary": _clip(skill.get("summary") or rec.get("summary"), 260),
                "evidence_requirements": _strings(skill.get("evidence_requirements"), limit=6, chars=180),
                "risk": str(skill.get("risk") or ""),
            }
        )
    return rows


def _knowledge_hits(value: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in _list(value)[:6]:
        hit = _dict(item)
        source = _dict(hit.get("source"))
        chunk = _dict(hit.get("chunk"))
        citation = _dict(hit.get("citation"))
        rows.append(
            {
                "source_id": str(source.get("source_id") or hit.get("source_id") or ""),
                "title": _clip(source.get("title") or chunk.get("title"), 220),
                "score": hit.get("score"),
                "trust_level": str(source.get("trust_level") or citation.get("trust_level") or ""),
                "ttl_state": str(citation.get("ttl_state") or ""),
                "usage_policy": str(citation.get("usage_policy") or ""),
                "uri": _clip(source.get("uri") or citation.get("uri"), 260),
                "chunk_id": str(chunk.get("chunk_id") or citation.get("chunk_id") or ""),
                "preview": _clip(chunk.get("text") or chunk.get("text_preview") or hit.get("summary"), 320),
            }
        )
    return rows


def _citation_ids(value: Any) -> list[str]:
    ids: list[str] = []
    for item in _list(value)[:8]:
        citation = _dict(item)
        source_id = str(citation.get("source_id") or "")
        chunk_id = str(citation.get("chunk_id") or "")
        if source_id and chunk_id:
            ids.append(f"{source_id}#{chunk_id}")
        elif source_id:
            ids.append(source_id)
    return ids


def _int_or_none(value: Any) -> int | None:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 0 else None


def _float_or_none(value: Any) -> float | None:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    return parsed
