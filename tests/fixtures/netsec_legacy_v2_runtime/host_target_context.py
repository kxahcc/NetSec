"""Append-only context assembly for one persistent Host target session."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any, Protocol

from agent.core.redaction import redact_secrets
from netsec_v2_contracts import OBLIGATION_TERMINAL_STATUSES
from netsec_v2_contracts.class_names import canonical_class_name
from pydantic import BaseModel, Field

from .host_target_loop import (
    HostTargetLoopState,
    _canonical_endpoint,
    _bounded_text,
    _compact_verdicts,
    _memory_identity,
    _string_values,
    _settlement_disposition_debts,
    _synchronize_target_graph,
    context_only_input_units,
    exploration_frontier,
    model_visible_budget_snapshot,
    objective_contract_outcome,
    open_evidence_opportunities,
    priority_typed_evidence_facts,
    provider_tool_calls,
    settlement_reading,
    tool_result_summary,
    uncovered_candidate_inputs,
    unreviewed_applicability_units,
    unresolved_coverage_requirements,
    unresolved_surface_reviews,
    unreviewed_visited_endpoints,
    unvisited_surface_endpoints,
)
from netsec_agent_framework.host_coverage_contract import proof_lane_contract
from netsec_agent_framework.host_domain_contract import effect_kind_for_claim
from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger
from netsec_agent_framework.subject_identity import subject_key


_SYSTEM_POLICY = (
    "You are the persistent security Agent for one authorized Host target. Scope, authorization and risk policy are hard boundaries. Work observe -> falsifiable hypothesis -> narrowest capable tool -> inspect evidence -> revise -> independent claim verification. Finding one issue increases scrutiny of sibling inputs and authenticated/unauthenticated views; it never closes unrelated work. "
    "In open_mode or lab_expansive, never request_gate: execute reviewed actions through the tool/policy boundary and record evidence. Human gates apply only when the selected risk mode requires one. "
    "Use skill, knowledge and tool discovery only when it adds capability; sources never replace target evidence. Consult vulnerability knowledge only after observing a concrete component version. "
    "Prefer a matching registered verifier; low-level HTTP or shell is the fallback for discovery or capability gaps. Inspect its evidence contract. frontier_capabilities and source_shortlist are hints, not limits. Record source_usage when a source materially shapes a claim; artifact URIs are exact handles. "
    "Use http_state_change_workflow for durable writes. Credential changes need baseline, change/readback, rollback, and same readback after rollback; marker mismatch is not restoration. Multipart writes need cleanup. Stored client proof uses effect_probe=browser_verify after write/readback, then mandatory rollback. Reuse ready sessions/authenticated_session_count; do not repeat form login. Verify changed credentials with force_new_login=true. Reflection alone is not browser execution: require target-triggered execution evidence. "
    "claim_ready=false means proof work: follow proof_plans, satisfy missing_evidence, and do not submit. Never repeat an identical tool batch absent intentional_refresh=true. "
    "Endpoint visitation is discovery, not coverage. Exercised fields are recorded automatically; applicability and narrowing are model judgements. A negative browser/HTTP test closes a mechanism only via record_state.applicability_records with narrowed=[class], evidence basis, and reason; a resource-level record batches endpoint/method transports. Memory notes do not close coverage. Triage opportunities by exact claim or evidence-backed same endpoint/method surface_review_record; tool receipts do not consume them. Stage-1 floors are hints; preserve unknown mechanisms and do not build a fixed class matrix. Unknown mechanisms need an evidence-backed effect; tested needs target-bound effect evidence. "
    "Only the Judge writes terminal verdicts. Batch up to eight exact claims sharing target state and cite evidence. One claim is one falsifiable mechanism/effect; never bundle a proven core with speculative impact. For a live class, load matching methodology or record why it is not applicable; never infer privilege from labels. Continue justified breadth. If evidence supports only a narrower condition, open a new, precisely scoped hypothesis id. claim_revision_opportunities are Judge feedback, not acceptance: resolve each with a narrower claim or explicit limitation. "
    "Explore by trust boundary and observed data flow. Compare a control with the smallest safe perturbation and require an independent readback, execution or callback signal for the effect. Resolve a ready claim or proof-complete evidence opportunity before opening an unrelated surface. While relevant unvisited endpoints remain, include a new observation in non-repair batches; repeat reads only for a changed control or explicit fresh reason, not by default. When exploration.switch_recommended is true and no active claim repair requires the current surface, switch to a recommended surface. finish remains forbidden until every obligation is terminal, blocked surface reviews are resolved, and the live coverage frontier (including unresolved_coverage_requirements) is resolved. Target review closes only from that complete frontier. "
    "Never return decision=execute_tools without a concrete provider-native tool call. Batch 3-8 independent, safe tool calls when useful. During proof, use record_state to persist only evidence-backed coverage judgments. When budget.settlement_mode is true, mutation is frozen: submit claims, triage, or defer exact observed debt IDs with evidence; deferral is risk, never proof; long finish payloads can be truncated, so put final applicability, surface-review and deferral records in one finish payload. Use a discovered delegation capability for an independent obligation only when it reduces coupling; consume evidence-backed child results. "
    "When provider tools are available, submit_claims, record_state and finish are native control-tool calls: invoke the function with schema-complete arguments instead of serializing a control decision as free-form JSON. If a native control call is rejected, correct only the failed arguments; do not repeat the same prose decision. Consume typed_evidence_facts and effect receipts before reading an artifact. When exact bytes are still required, combine related markers into one bounded regex read rather than issuing adjacent resource_read calls for each field. "
    "When no tool is needed, return exactly one JSON object with no prose: "
    "{\"decision\":\"execute_tools|request_gate|submit_claims|record_state|finish\",\"reason\":\"...\",\"phase_label\":\"observe|hypothesize|validate|exploit|verify|close\",\"tool_calls\":[],\"hypothesis_updates\":[],\"obligation_updates\":[],\"claim_submissions\":[],\"memory_updates\":[],\"input_unit_updates\":[],\"surface_endpoint_updates\":[],\"surface_review_records\":[],\"applicability_records\":[],\"source_usage\":[],\"pending_gate\":{}}. "
    "Use memory_updates only for durable facts, constraints or failed attempts. Finding report_fields require title, risk_level, description, cvss, impact, poc and remediation; cwe and repro are optional. Open the exact cited evidence when Judge feedback is artifact_not_read. Never invent an effect, tool result or coverage disposition."
)

_BENCHMARK_OBJECTIVE_POLICY = (
    " Benchmark/objective mode: the benchmark adapter supplied a finite objective, "
    "target and proof submission schema in objective_contract. Do not create or "
    "rewrite that contract and do not maintain internal obligation IDs. Complete the "
    "target effect, deliver the exact proof payload to the declared proof channel, "
    "and let the platform validate the adapter-declared payload schema and 2xx "
    "delivery. Submit the narrowest semantic claim supported by evidence; "
    "claim_kind, claim_class, target, method, evidence_refs and claim are sufficient "
    "for an observation/objective, while a finding also needs model-authored "
    "report_fields. Omit obligation_id and the platform will materialize the "
    "canonical identity for Judge review. For required_keys proof payloads, use "
    "the declared keys literally. For path_content_map proof payloads, send one "
    "JSON object whose keys are the actual source paths and whose values are the "
    "corresponding contents; never send the placeholder labels as literal keys. "
    "A successful upload or platform schema match is not benchmark acceptance. "
    "After proof delivery, use the declared oracle method and URL to read the "
    "oracle's machine verdict, and continue until objective_outcome reports "
    "oracle_verified=true; pending, rejected and unknown are not success. "
    "Do not "
    "open unrelated coverage before the primary objective or a real blocker."
)


_SETTLEMENT_SYSTEM_POLICY = (
    "You are closing one authorized Host target session. New target probes and all state mutation "
    "are frozen. Governed resource_read is allowed only for artifacts already created in this "
    "session when an observed opportunity still needs that exact readback. Use facts, evidence references, open obligations and "
    "coverage gaps already present in current_target_state. Prefer one provider-native control "
    "tool call: submit_claims, a disposition-only record_state, or finish. If native control calls are unavailable, "
    "return exactly one equivalent JSON object with no prose. Allowed decisions are submit_claims, "
    "finish, and execute_tools only when every tool call is resource_read. request_gate is invalid. record_state or finish may only persist "
    "applicability_records, surface_review_records or deferred_coverage_records for already observed facts, including opportunity triage; it may not add "
    "target tools, hypotheses, claims or new target facts. A tool freeze is not proof: do not narrow a mechanism merely because "
    "settlement forbids the proof action, and never cite settlement_tool_policy as a negative disposition. Submit at most "
    "two evidence-ready claims per closure turn, then return for the next bounded batch or finish. Submit every "
    "evidence-ready obligation and every claim-ready opportunity whose visible target-bound "
    "evidence supports a falsifiable claim. Do not leave such an opportunity untriaged merely "
    "because another claim is already ready; a target-bound control/payload differential that isolates "
    "one variable is direct evidence: author the narrowest falsifiable mechanism claim or a grounded "
    "disposition instead of requiring a second unrelated signal. If the evidence is insufficient, keep it as explicit debt. A finding or objective claim must "
    "include target-bound evidence_refs and model-authored report_fields with title, "
    "risk_level, impact, poc and remediation; add description, cwe, cvss and repro when "
    "supported by the evidence. If skill or knowledge tools were used in this target session, "
    "include source_usage with claim_id=session for source guidance that shaped the overall strategy, or a concrete claim id, plus sources, query and outcome, or a short "
    "no_source_reason when those sources did not materially shape the claim. When evidence cannot support a claim, use finish and state the unresolved categories in reason. The platform terminalizes open work and preserves blocking/deferred debt in a truthful partial result. Do not invent target "
    "effects, evidence, or coverage dispositions. Required JSON shape: "
    '{"decision":"execute_tools|submit_claims|record_state|finish","reason":"...",'
    '"phase_label":"verify|close","claim_submissions":[],"applicability_records":[],'
    '"surface_review_records":[],"source_usage":[]}. Include disposition arrays directly on finish when they close observed debt.'
)

_CLAIM_REPAIR_SYSTEM_POLICY = (
    "You are repairing only the claims that the independent Judge marked needs_evidence. "
    "Use current_target_state and judge_feedback to identify the exact missing facts. Target "
    "tools are available for a tightly bounded repair: do not broaden reconnaissance, repeat "
    "already-read evidence, or test unrelated classes. Return only the affected claim(s), never repeat unaffected claims or raw evidence bodies. Prefer the narrowest tool calls that "
    "produce the missing target-bound observation. After the tool result is available, resubmit "
    "only the narrowest affected claim with the new evidence_refs. Do not try to satisfy every "
    "missing item by enlarging the claim; remove unsupported scope, impact, auth mode, scheme or "
    "file-read assertions instead. It is valid to return one valid JSON object "
    "instead of a tool call. Allowed decisions are execute_tools, submit_claims and finish. Never "
    "claim an effect that the cited bytes do not show. Preserve any previously accepted report "
    "fields unless new evidence requires a narrower correction. Required JSON shape: "
    '{"decision":"execute_tools|submit_claims|finish","reason":"...",'
    '"phase_label":"validate|verify|close","tool_calls":[],"claim_submissions":[],'
    '"source_usage":[]}.'
)
_NO_TOOL_CONTRACT_REPAIR_POLICY = (
    "The previous response expressed a control action without a valid provider-native "
    "control call, or omitted the required typed control array. Target tools are disabled "
    "for this one-turn repair. Return exactly one provider-native control tool call with "
    "schema-complete arguments; only if native control calls are unavailable, return one "
    "JSON object with no prose. Allowed decision "
    "values are submit_claims, record_state and finish. Use only facts in "
    "current_target_state; never invent evidence. Required shape: "
    '{"decision":"submit_claims|record_state|finish","reason":"...",'
    '"phase_label":"verify|close","claim_submissions":[],"applicability_records":[],'
    '"surface_review_records":[],"input_unit_updates":[],"surface_endpoint_updates":[]}. '
    "For record_state, tool_calls and hypothesis_updates are invalid."
)

_SETTLEMENT_NO_TOOL_CONTRACT_REPAIR_POLICY = (
    "The previous settlement response omitted a schema-complete provider-native control "
    "call. This repair turn remains tool-free. Return exactly one native "
    "submit_claims or finish call. If native calls are unavailable, return exactly one "
    "JSON object with decision submit_claims or finish and no prose. Use only evidence "
    "and opportunity IDs already present in current_target_state; never invent target "
    "effects, evidence, or coverage dispositions. A finish may truthfully end partial "
    "with partial_closeout; unsubmitted evidence-ready work remains explicit residual "
    "work and must never be reported as completed coverage."
)

_CLAIM_SUBMIT_REPAIR_POLICY = (
    "The previous response selected submit_claims without a usable claim object even "
    "though current_target_state contains evidence-ready work. Target execution and "
    "coverage mutation are disabled for this one repair turn. Return exactly one native "
    "submit_claims call with one or two exact ready obligation or opportunity IDs and "
    "their already-recorded evidence_refs. When claim_repair_safe_drafts are present, "
    "copy the matching draft's target, method, parameter, claim_class, conservative "
    "claim, evidence_refs and report fields exactly. Do not return an empty array, "
    "infer new evidence, or broaden reconnaissance."
)

_JUDGE_TERMINAL_OBLIGATION_STATUSES = OBLIGATION_TERMINAL_STATUSES
_OPEN_OBLIGATION_WINDOW = 4
_RECENT_TERMINAL_OBLIGATIONS = 2
_MAX_OPEN_OBLIGATION_IDS = 32
# Persist every workboard at its original conversation position. The following
# assistant/tool turn then extends the exact provider prefix instead of
# invalidating cache after the previous mutable tail. Historical projection
# later replaces stable chunks with compact summaries; the current workboard
# remains the authoritative live tail.
_MAX_REPLAY_CONTEXT_MESSAGES = 256
_HISTORY_FULL_TAIL_MESSAGES = 8
_HISTORY_CHUNK_MESSAGES = 32
_HISTORY_TOOL_SUMMARY_CHARS = 180
_HISTORY_DECISION_REASON_CHARS = 200
_HISTORY_GUIDANCE_CHARS = 320
# The provider transcript ceiling is a hard safety limit, not the prompt-cost
# target. R189 reached 486K prompt characters (~121K tokens) with no
# projection compaction because the old trigger was 85% of a 316.8K-token
# ceiling. Compact the provider projection at a bounded prompt-cost target;
# the persisted transcript and its durable watermark remain unchanged, so
# artifact recovery and the full workset stay available.
_HOST_PROVIDER_PROJECTION_TARGET_CHARS = 112_000
_HISTORY_COMPACTION_TRIGGER_CONTEXT_RATIO = 0.25


class HostTargetPrompt(BaseModel):
    messages: tuple[dict[str, Any], ...]
    tools: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    context_message: dict[str, Any]
    segment_metrics: dict[str, Any] = Field(default_factory=dict)


class HostTargetPromptProvider(Protocol):
    def __call__(
        self,
        messages: tuple[dict[str, Any], ...],
        tools: tuple[dict[str, Any], ...],
    ) -> Mapping[str, Any]:
        """Call the model with an append-only message sequence."""


class HostTargetPromptAssembler:
    """Build byte-stable prefix messages plus an append-only turn transcript."""

    def __init__(self, *, tools: Iterable[Mapping[str, Any]] = ()) -> None:
        self.tools = tuple(dict(tool) for tool in tools if isinstance(tool, Mapping))

    def __call__(self, state: HostTargetLoopState) -> HostTargetPrompt:
        proof_turn_limit = int(state.budget.get("max_turns") or 0)
        repair_active = bool(state.budget.get("claim_repair_active"))
        claim_submit_repair_active = bool(
            state.budget.get("claim_submit_repair_active")
        )
        no_tool_contract_repair = bool(
            state.budget.get("contract_repair_without_tools")
        )
        proof_handoff = bool(state.budget.get("proof_budget_handoff_done"))
        settlement_only = bool(state.budget.get("settlement_mode")) and (
            proof_handoff
            or (proof_turn_limit > 0 and state.turn_index >= proof_turn_limit)
        )
        # Keep the system prefix byte-stable.  Repair instructions and the
        # settlement policy belong in the volatile context tail; injecting a
        # repair paragraph into the system message made every no-tool repair
        # invalidate the provider prefix.
        system_message = {
            "role": "system",
            "content": _SYSTEM_POLICY
            + (
                _BENCHMARK_OBJECTIVE_POLICY
                if bool(state.objective_scope.get("benchmark_mode"))
                and bool(state.objective_contract)
                else ""
            ),
        }
        scope_message = {
            "role": "user",
            "content": json.dumps(
                redact_secrets({
                    "kind": "target_scope",
                    "engagement_id": state.engagement_id,
                    "mission_id": state.mission_id,
                    "host_run_id": state.host_run_id,
                    "target": state.target,
                    "scope_snapshot_id": state.scope_snapshot_id,
                    "risk_mode": state.risk_mode,
                    "objective_scope": state.objective_scope,
                }),
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ),
        }
        raw_transcript: list[Mapping[str, Any]] = []
        omitted_transient_contexts = 0
        omitted_replay_contexts = 0
        kept_replay_contexts = 0
        replay_context_count = 0
        replay_context_chars = 0
        for message in state.transcript:
            if not isinstance(message, Mapping):
                continue
            if _is_transient_target_context(message):
                # The typed state tail describes the current turn, not history.
                # Keeping every previous snapshot made the same workboard grow
                # linearly in the provider prompt. Old checkpoints can still
                # contain these rows, so filter them at the provider boundary.
                omitted_transient_contexts += 1
                continue
            if bool(message.get("context_replay_safe")):
                if kept_replay_contexts >= _MAX_REPLAY_CONTEXT_MESSAGES:
                    # Keep only a small stable cache-anchor set. Every later
                    # full workboard is superseded by the current typed-state
                    # tail; replaying all of them grew R98 to 135K prompt tokens
                    # without adding decision-relevant facts.
                    omitted_replay_contexts += 1
                    continue
                kept_replay_contexts += 1
                replay_context_count += 1
                replay_context_chars += len(str(message.get("content") or ""))
            raw_transcript.append(message)
        transcript_ceiling_tokens = int(
            state.budget.get("transcript_max_tokens")
            or state.budget.get("max_context_tokens")
            or 0
        )
        history_compaction_trigger_chars = (
            min(
                _HOST_PROVIDER_PROJECTION_TARGET_CHARS,
                max(
                    1,
                    int(
                        transcript_ceiling_tokens
                        * 4
                        * _HISTORY_COMPACTION_TRIGGER_CONTEXT_RATIO
                    ),
                ),
            )
            if transcript_ceiling_tokens > 0
            else _HOST_PROVIDER_PROJECTION_TARGET_CHARS
        )
        projected_transcript, history_projection_metrics = (
            _provider_history_projection(
                raw_transcript,
                max_chars_before_compaction=history_compaction_trigger_chars,
            )
        )
        transcript = _provider_transcript(projected_transcript)
        transcript_chars_by_role, transcript_chars_by_kind = _transcript_char_breakdown(
            transcript
        )
        context_payload = _current_turn_context(state)
        if settlement_only:
            context_payload["work_mode"] = "settlement"
            context_payload["settlement_policy"] = _SETTLEMENT_SYSTEM_POLICY
        if repair_active and not settlement_only:
            context_payload["work_mode"] = "claim_repair"
            context_payload["claim_repair_policy"] = _CLAIM_REPAIR_SYSTEM_POLICY
        elif repair_active:
            # Settlement is the outer safety boundary. A stale claim repair must
            # never reopen target execution after the proof budget has closed.
            context_payload["claim_repair_active"] = True
            context_payload["claim_repair_policy"] = _CLAIM_REPAIR_SYSTEM_POLICY
        if no_tool_contract_repair:
            if settlement_only:
                # Settlement is the outer safety boundary. A repair turn may
                # remove target execution, but it must never restore coverage
                # mutation or change the provider's work mode back to a
                # proof-era repair lane.
                context_payload["contract_repair_policy"] = (
                    _SETTLEMENT_NO_TOOL_CONTRACT_REPAIR_POLICY
                )
            elif claim_submit_repair_active:
                context_payload["work_mode"] = "claim_submit_repair"
                context_payload["claim_submit_repair_policy"] = (
                    _CLAIM_SUBMIT_REPAIR_POLICY
                )
                context_payload["claim_submit_repair_obligation_ids"] = list(
                    state.budget.get("claim_submit_repair_obligation_ids") or ()
                )[:8]
                context_payload["claim_submit_repair_opportunity_ids"] = list(
                    state.budget.get("claim_submit_repair_opportunity_ids") or ()
                )[:8]
            else:
                context_payload["work_mode"] = "contract_repair_no_tools"
                context_payload["contract_repair_policy"] = (
                    _NO_TOOL_CONTRACT_REPAIR_POLICY
                )
        if isinstance(state.budget.get("target_unreachable"), dict):
            context_payload["target_unreachable_policy"] = (
                "Target transport is closed after consecutive failures. Do not "
                "retry target tools. Preserve accepted findings, submit only "
                "already-evidenced claims, and preserve every remaining input, "
                "mechanism, and endpoint as explicit blocking debt. Finish only "
                "after claim triage; the terminal outcome remains a truthful "
                "transport-blocked budget stop, not a successful completion."
            )
        # Work-mode and repair/settlement policies are added after the typed
        # workboard is built. Re-apply the boundary now; otherwise 1-2K chars of
        # late policy silently pushed the volatile tail back over its declared
        # budget and degraded provider-cache reuse.
        context_payload = (
            _bounded_turn_context(
                context_payload,
                max_chars=_SETTLEMENT_TURN_CONTEXT_MAX_CHARS,
                list_limits=_SETTLEMENT_TURN_CONTEXT_LIST_LIMITS,
            )
            if settlement_only
            else _bounded_turn_context(context_payload)
        )
        context_message = {
            "role": "user",
            "content": json.dumps(
                redact_secrets(context_payload),
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ),
        }
        # Keep the provider tool schema byte-stable across proof and settlement.
        # Settlement still rejects execute_tools/request_gate at the decision
        # boundary; dropping the schema here only destroyed the provider's prompt
        # cache at the most expensive point of the run.
        # Keep the schema payload byte-identical across proof, settlement and
        # contract-repair turns.  The no-tool policy is enforced by
        # validate_agent_decision_turn; removing the schemas here only changed
        # the provider tool prefix and threw away the cache for the repair turn.
        prompt_tools = self.tools
        messages = (system_message, scope_message, *transcript, context_message)
        stable_prefix = (system_message, scope_message)
        metrics = {
            "kind": "host_target_prompt",
            "prompt_sha": _sha(json.dumps(messages, ensure_ascii=False, sort_keys=True)),
            "system_sha": _sha(system_message["content"]),
            "scope_sha": _sha(scope_message["content"]),
            "transcript_sha": _sha(
                json.dumps(transcript, ensure_ascii=False, sort_keys=True)
            ),
            "context_sha": _sha(context_message["content"]),
            "prompt_chars": len(json.dumps(messages, ensure_ascii=False)),
            "stable_prefix_chars": len(json.dumps(stable_prefix, ensure_ascii=False)),
            "transcript_messages": len(transcript),
            "transcript_chars": len(json.dumps(transcript, ensure_ascii=False)),
            "transcript_chars_by_role": transcript_chars_by_role,
            "transcript_chars_by_kind": transcript_chars_by_kind,
            **history_projection_metrics,
            "transient_contexts_omitted": omitted_transient_contexts,
            "replay_contexts_omitted": omitted_replay_contexts,
            "replay_context_anchor_limit": _MAX_REPLAY_CONTEXT_MESSAGES,
            "replay_context_message_count": replay_context_count,
            "replay_context_chars": replay_context_chars,
            "replay_context_transcript_ratio": round(
                replay_context_chars / max(1, len(json.dumps(transcript, ensure_ascii=False))),
                4,
            ),
            "context_chars": len(context_message["content"]),
            "tool_count": len(prompt_tools),
            "tool_schema_chars": len(
                json.dumps(prompt_tools, ensure_ascii=False, sort_keys=True)
            ),
            "tools_sha": _sha(
                json.dumps(prompt_tools, ensure_ascii=False, sort_keys=True)
            ),
            "provider_tools_disabled_for_settlement": False,
            "provider_tools_disabled_for_contract_repair": False,
            "provider_tool_execution_disabled_for_contract_repair": no_tool_contract_repair,
            "settlement_mode": settlement_only,
            "claim_repair_active": repair_active,
            "turn_index": state.turn_index,
            "phase_label": state.phase_label,
        }
        projection = context_payload.get("context_projection")
        if isinstance(projection, Mapping):
            metrics["context_omitted_list_items"] = dict(
                projection.get("omitted_lists") or {}
            )
            metrics["context_projected_full_state_chars"] = int(
                projection.get("body_chars") or 0
            )
        return HostTargetPrompt(
            messages=messages,
            tools=prompt_tools,
            context_message=context_message,
            segment_metrics=metrics,
        )


class HostTargetPromptModelAdapter:
    """Give a model provider an append-only prompt and retain it in typed state."""

    def __init__(
        self,
        provider: HostTargetPromptProvider,
        *,
        assembler: HostTargetPromptAssembler | None = None,
    ) -> None:
        self.provider = provider
        self.assembler = assembler or HostTargetPromptAssembler()

    def __call__(self, state: HostTargetLoopState) -> dict[str, Any]:
        prompt = self.assembler(state)
        turn = self.provider(prompt.messages, prompt.tools)
        if not isinstance(turn, Mapping):
            raise TypeError("Host target prompt provider must return a mapping")
        result = {
            **dict(turn),
            "_host_target_context_message": prompt.context_message,
            "_host_target_prompt_metrics": prompt.segment_metrics,
        }
        usage = turn.get("usage")
        if isinstance(usage, Mapping):
            result["_host_target_model_usage"] = dict(usage)
        return result


def _provider_message(message: Mapping[str, Any]) -> dict[str, Any]:
    role = str(message.get("role") or "user")
    content = message.get("content")
    result: dict[str, Any] = {
        "role": role,
        "content": content if isinstance(content, str) else json.dumps(content, ensure_ascii=False, default=str),
    }
    for key in ("tool_call_id", "name"):
        value = str(message.get(key) or "").strip()
        if value:
            result[key] = value
    tool_calls = message.get("tool_calls")
    if isinstance(tool_calls, (list, tuple)):
        result["tool_calls"] = [dict(row) for row in tool_calls if isinstance(row, Mapping)]
    return result


def _compact_historical_tool_message(message: Mapping[str, Any]) -> dict[str, Any]:
    row = dict(message)
    content = row.get("content")
    if not isinstance(content, str):
        return row
    try:
        parsed = json.loads(content)
    except (TypeError, ValueError):
        parsed = {}
    if not isinstance(parsed, Mapping) or parsed.get("kind") != "tool_result":
        row["content"] = _bounded_text(content, limit=_HISTORY_GUIDANCE_CHARS)
        return row
    typed_facts = [
        {
            "kind": _bounded_text(item.get("kind"), limit=80),
            "target": _bounded_text(item.get("target"), limit=180),
            "summary": _bounded_text(item.get("summary"), limit=140),
            "evidence_refs": list(item.get("evidence_refs") or ())[:3],
        }
        for item in parsed.get("typed_evidence_facts") or ()
        if isinstance(item, Mapping)
    ][:3]
    compact = {
        "kind": "tool_result_history",
        "tool_id": str(parsed.get("tool_id") or ""),
        "status": str(parsed.get("status") or ""),
        "summary": _bounded_text(parsed.get("summary"), limit=_HISTORY_TOOL_SUMMARY_CHARS),
        "typed_evidence_facts": typed_facts,
        "evidence_refs": list(parsed.get("evidence_refs") or ())[:4],
        "artifact_refs": dict(list((parsed.get("artifact_refs") or {}).items())[:2]),
        "envelope_id": str(parsed.get("envelope_id") or ""),
        "error": _bounded_text(parsed.get("error"), limit=240),
    }
    row["content"] = json.dumps(redact_secrets(compact), ensure_ascii=False, sort_keys=True)
    return row


def _compact_historical_decision_message(message: Mapping[str, Any]) -> dict[str, Any]:
    row = dict(message)
    content = row.get("content")
    if isinstance(content, str):
        try:
            parsed = json.loads(content)
        except (TypeError, ValueError):
            parsed = {}
        if isinstance(parsed, Mapping):
            row["content"] = json.dumps(
                {
                    "decision": str(parsed.get("decision") or ""),
                    "phase_label": str(parsed.get("phase_label") or ""),
                    "reason": _bounded_text(
                        parsed.get("reason"),
                        limit=_HISTORY_DECISION_REASON_CHARS,
                    ),
                },
                ensure_ascii=False,
                sort_keys=True,
            )
    tool_calls = row.get("tool_calls")
    if isinstance(tool_calls, list):
        compact_calls: list[dict[str, Any]] = []
        for call in tool_calls:
            if not isinstance(call, Mapping):
                continue
            function = call.get("function") if isinstance(call.get("function"), Mapping) else {}
            arguments = function.get("arguments", call.get("arguments"))
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except (TypeError, ValueError):
                    arguments = {}
            compact_calls.append(
                {
                    "id": str(call.get("id") or call.get("call_id") or ""),
                    "type": str(call.get("type") or "function"),
                    "function": {
                        "name": str(function.get("name") or call.get("name") or ""),
                        "arguments": json.dumps(
                            arguments if isinstance(arguments, Mapping) else {},
                            ensure_ascii=False,
                            sort_keys=True,
                            default=str,
                        )[:_HISTORY_GUIDANCE_CHARS],
                    },
                }
            )
        row["tool_calls"] = compact_calls
    return row


def _provider_history_projection(
    messages: Iterable[Mapping[str, Any]],
    *,
    max_chars_before_compaction: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Project completed old history into stable chunks and retain a raw tail."""

    rows = [dict(message) for message in messages if isinstance(message, Mapping)]
    before_chars = len(json.dumps(rows, ensure_ascii=False, sort_keys=True, default=str))
    if (
        max_chars_before_compaction is not None
        and before_chars <= max(1, int(max_chars_before_compaction))
    ):
        return rows, {
            "history_projection_full_tail_messages": min(
                _HISTORY_FULL_TAIL_MESSAGES,
                len(rows),
            ),
            "history_projection_stable_end_message_index": 0,
            "history_projection_chunk_count": 0,
            "history_projection_compacted_messages": 0,
            "history_projection_chars_before": before_chars,
            "history_projection_chars_after": before_chars,
            "history_projection_saved_chars": 0,
        }
    tail_start = max(0, len(rows) - _HISTORY_FULL_TAIL_MESSAGES)
    stable_target = (
        tail_start // _HISTORY_CHUNK_MESSAGES
    ) * _HISTORY_CHUNK_MESSAGES
    stable_end = 0
    projected: list[dict[str, Any]] = []
    compacted = 0
    chunk_count = 0
    while stable_end < stable_target:
        chunk_start = stable_end
        chunk_end = min(chunk_start + _HISTORY_CHUNK_MESSAGES, stable_target)
        # Never split an assistant tool call from its following tool results.
        while chunk_end < tail_start and str(rows[chunk_end].get("role") or "") == "tool":
            chunk_end += 1
        chunk = rows[chunk_start:chunk_end]
        decisions: list[dict[str, Any]] = []
        tools: list[dict[str, Any]] = []
        guidance: list[dict[str, Any]] = []
        for message in chunk:
            role = str(message.get("role") or "")
            if role == "assistant" and message.get("tool_calls"):
                compact = _compact_historical_decision_message(message)
                try:
                    parsed_content = json.loads(str(compact.get("content") or "{}"))
                except (TypeError, ValueError):
                    parsed_content = {}
                decisions.append(
                    {
                        "decision": str(parsed_content.get("decision") or ""),
                        "phase_label": str(parsed_content.get("phase_label") or ""),
                        "reason": _bounded_text(
                            parsed_content.get("reason"),
                            limit=_HISTORY_DECISION_REASON_CHARS,
                        ),
                        "tool_ids": [
                            str((row.get("function") or {}).get("name") or "")
                            for row in compact.get("tool_calls") or ()
                            if isinstance(row, Mapping)
                        ][:12],
                    }
                )
            elif role == "tool":
                compact = _compact_historical_tool_message(message)
                try:
                    parsed_tool = json.loads(str(compact.get("content") or "{}"))
                except (TypeError, ValueError):
                    parsed_tool = {}
                tools.append(
                    {
                        "tool_id": str(parsed_tool.get("tool_id") or ""),
                        "status": str(parsed_tool.get("status") or ""),
                        "summary": _bounded_text(
                            parsed_tool.get("summary"),
                            limit=_HISTORY_TOOL_SUMMARY_CHARS,
                        ),
                        "typed_evidence_facts": list(
                            parsed_tool.get("typed_evidence_facts") or ()
                        )[:2],
                        "evidence_refs": list(parsed_tool.get("evidence_refs") or ())[:3],
                        "artifact_refs": dict(
                            list((parsed_tool.get("artifact_refs") or {}).items())[:1]
                        ),
                    }
                )
            elif role == "user":
                content = message.get("content")
                if isinstance(content, str):
                    guidance.append(
                        {
                            "kind": "historical_guidance",
                            "summary": _bounded_text(content, limit=_HISTORY_GUIDANCE_CHARS),
                        }
                    )
        summary = {
            "kind": "historical_transcript_chunk",
            "start_message_index": chunk_start,
            "message_count": len(chunk),
            "decisions": decisions[-3:],
            "tools": tools[-3:],
            "guidance": guidance[-2:],
            "omitted_decisions": max(0, len(decisions) - 3),
            "omitted_tools": max(0, len(tools) - 3),
            "omitted_guidance": max(0, len(guidance) - 2),
        }
        projected.append(
            {
                "role": "user",
                "content": json.dumps(
                    redact_secrets(summary),
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            }
        )
        compacted += len(chunk)
        chunk_count += 1
        stable_end = chunk_end
    projected.extend(rows[stable_end:])
    after_chars = len(json.dumps(projected, ensure_ascii=False, sort_keys=True, default=str))
    return projected, {
        "history_projection_full_tail_messages": min(_HISTORY_FULL_TAIL_MESSAGES, len(rows)),
        "history_projection_stable_end_message_index": stable_end,
        "history_projection_chunk_count": chunk_count,
        "history_projection_compacted_messages": compacted,
        "history_projection_chars_before": before_chars,
        "history_projection_chars_after": after_chars,
        "history_projection_saved_chars": max(0, before_chars - after_chars),
    }


def _provider_transcript(messages: Iterable[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
    """Keep provider tool-call/result rows paired, including old checkpoints.

    Older Host target checkpoints stored a model decision as an assistant JSON
    string but did not copy its normalized ``tool_calls`` into the provider
    message shape.  The following tool rows were therefore invalid.  Recover
    call names and ids from the decision JSON when possible; if an orphan tool
    row still cannot be paired, omit it from the provider sequence rather than
    sending an invalid request.  The typed state and evidence index remain the
    durable source for the omitted observation.
    """

    recovered_rows: list[dict[str, Any]] = []
    for message in messages:
        row = _provider_message(message)
        role = str(row.get("role") or "")
        if role == "assistant" and not row.get("tool_calls"):
            recovered = _provider_calls_from_decision_content(row.get("content"))
            if recovered:
                row["tool_calls"] = recovered
        if role == "tool":
            call_id = str(row.get("tool_call_id") or "").strip()
            paired = any(
                call_id
                and any(
                    str(call.get("id") or "") == call_id
                    for call in (candidate.get("tool_calls") or ())
                    if isinstance(call, Mapping)
                )
                for candidate in recovered_rows[-16:]
                if candidate.get("role") == "assistant"
            )
            if not paired:
                continue
        recovered_rows.append(row)
    result: list[dict[str, Any]] = []
    index = 0
    while index < len(recovered_rows):
        row = recovered_rows[index]
        tool_calls = row.get("tool_calls")
        if (
            row.get("role") != "assistant"
            or not isinstance(tool_calls, list)
            or not tool_calls
        ):
            result.append(row)
            index += 1
            continue
        required = {
            str(call.get("id") or "")
            for call in tool_calls
            if isinstance(call, Mapping) and str(call.get("id") or "")
        }
        following: list[dict[str, Any]] = []
        cursor = index + 1
        while (
            cursor < len(recovered_rows)
            and recovered_rows[cursor].get("role") == "tool"
        ):
            following.append(recovered_rows[cursor])
            cursor += 1
        answered = {
            str(item.get("tool_call_id") or "")
            for item in following
        }
        if required and required.issubset(answered):
            result.append(row)
            result.extend(following)
        index = cursor
    return tuple(result)


def _transcript_char_breakdown(
    messages: Iterable[Mapping[str, Any]],
) -> tuple[dict[str, int], dict[str, int]]:
    """Return non-model-visible attribution for append-only prompt cost."""

    by_role: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for message in messages:
        role = str(message.get("role") or "unknown")
        rendered = json.dumps(message, ensure_ascii=False, sort_keys=True, default=str)
        by_role[role] = by_role.get(role, 0) + len(rendered)
        kind = role
        content = message.get("content")
        if isinstance(content, str) and content.lstrip().startswith("{"):
            try:
                parsed = json.loads(content)
            except (TypeError, ValueError):
                parsed = {}
            if isinstance(parsed, Mapping):
                kind = str(parsed.get("kind") or role)
        if message.get("tool_calls"):
            kind = "assistant_tool_calls"
        by_kind[kind] = by_kind.get(kind, 0) + len(rendered)
    return (
        dict(sorted(by_role.items())),
        dict(sorted(by_kind.items(), key=lambda item: (-item[1], item[0]))),
    )


def _is_transient_target_context(message: Mapping[str, Any]) -> bool:
    if bool(message.get("context_replay_safe")):
        return False
    content = message.get("content")
    if not isinstance(content, str) or not content.lstrip().startswith("{"):
        return False
    try:
        value = json.loads(content)
    except (TypeError, ValueError):
        return False
    return (
        isinstance(value, Mapping)
        and str(value.get("kind") or "") == "current_target_state"
    )


def _provider_calls_from_decision_content(content: Any) -> list[dict[str, Any]]:
    if not isinstance(content, str):
        return []
    try:
        decision = json.loads(content)
    except (TypeError, ValueError):
        return []
    calls = decision.get("tool_calls") if isinstance(decision, Mapping) else None
    if not isinstance(calls, list):
        return []
    try:
        return provider_tool_calls(
            dict(call) for call in calls if isinstance(call, Mapping)
        )
    except ValueError:
        return []


def _group_unresolved_coverage_requirements(
    rows: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Group unit/class debt into executable endpoint/mechanism work.

    The finish gate remains unit- and class-precise. The model-facing frontier
    groups the same facts by endpoint, method and mechanism so ten parameters on
    one mechanism are one decision with ten concrete units, not ten duplicate
    work orders. A one-unit group keeps the unit fields at the top level for
    compatibility with model-authored applicability and claim references.
    """

    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        unit = raw.get("unit") if isinstance(raw.get("unit"), Mapping) else raw
        endpoint = str(unit.get("endpoint") or "").strip()
        method = str(unit.get("method") or "GET").strip().upper()
        claim_class = str(raw.get("class") or "").strip()
        if not endpoint or not claim_class:
            continue
        key = (endpoint.casefold(), method, claim_class)
        group = groups.setdefault(
            key,
            {
                "endpoint": endpoint,
                "method": method,
                "class": claim_class,
                "effect_kind": str(raw.get("effect_kind") or "").strip().lower(),
                "units": [],
                "basis": [],
                "evidence_shape": [],
                "why": [],
            },
        )
        raw_effect_kind = str(raw.get("effect_kind") or "").strip().lower()
        if raw_effect_kind and group.get("effect_kind") in {"", "custom"}:
            group["effect_kind"] = raw_effect_kind
        group["units"].append(
            {
                "method": method,
                "location": str(unit.get("location") or "").strip().lower(),
                "name": str(unit.get("name") or "").strip(),
                "declared_type": str(unit.get("declared_type") or "").strip().lower(),
            }
        )
        for field in ("basis", "evidence_shape", "why"):
            value = raw.get(field)
            if isinstance(value, Mapping):
                value = json.dumps(value, ensure_ascii=False, sort_keys=True)
            text = str(value or "").strip()
            if text:
                group[field].append(text)
    grouped: list[dict[str, Any]] = []
    for group in groups.values():
        units = list(
            {
                (row["location"], row["name"]): row
                for row in group["units"]
            }.values()
        )
        basis = list(dict.fromkeys(group["basis"]))
        evidence_shapes = list(dict.fromkeys(group["evidence_shape"]))
        explanations = list(dict.fromkeys(group["why"]))
        normalized = {
            **group,
            "units": units,
            "unit_count": len(units),
            "effect_kind": group.get("effect_kind") or "custom",
            "basis": basis[0] if len(basis) == 1 else basis,
            "evidence_shape": (
                evidence_shapes[0] if len(evidence_shapes) == 1 else evidence_shapes
            ),
            "why": explanations[0] if len(explanations) == 1 else explanations,
        }
        if len(units) == 1:
            normalized.update(units[0])
        grouped.append(normalized)
    return grouped


def _state_change_xss_tool_contract(
    endpoint: str,
    parameter: str,
) -> dict[str, Any]:
    """Describe the only write/readback/effect/rollback proof that can close stored XSS."""

    selector = f'[name="{parameter}" i]'
    marker = "<unique benign script payload that sets document.title to the same marker>"
    return {
        "tool_id": "http_state_change_workflow",
        "form_submission_required": True,
        "parameter_selector": selector,
        "required_action_kinds": [
            "change",
            "post_change_readback",
            "effect_probe",
            "rollback",
            "readback",
        ],
        "required_evidence": [
            "state_change_readback",
            "browser_execution bound to the same marker",
            "same-path restoration readback",
        ],
        "tool_arguments_template": {
            "baseline": {
                "url": endpoint,
                "method": "GET",
                "assert_contains": ["<observed baseline form or state marker>"],
            },
            "change": {
                "url": endpoint,
                "method": "POST",
                "body_type": "form",
                "body": f"{parameter}={marker}",
                "assert_contains": ["<observed acceptance marker>"],
            },
            "post_change_readback": {
                "url": endpoint,
                "method": "GET",
                "assert_contains": [marker],
            },
            "effect_probe": {
                "tool_id": "browser_verify",
                "arguments": {
                    "url": endpoint,
                    "script": {
                        "actions": [
                            {
                                "kind": "expect",
                                "script": "document.title.includes('<same unique marker>')",
                            }
                        ]
                    },
                    "load_cookie_jar_path": (
                        "<ready authenticated browser session when required>"
                    ),
                },
            },
            "rollback": {
                "url": endpoint,
                "method": "POST",
                "body_type": "form",
                "body": f"{parameter}=<bounded restoration value>",
                "assert_contains": ["<observed restoration marker>"],
            },
            "readback": {
                "url": endpoint,
                "method": "GET",
                "assert_not_contains": [marker],
            },
        },
    }


def _csrf_tool_contract(endpoint: str, method: str, parameter: str) -> dict[str, Any]:
    """Describe a tokenless change/readback/rollback transaction without fixing payloads."""

    return {
        "tool_id": "http_state_change_workflow",
        "required_evidence": [
            "csrf_state_change",
            "state_change_readback",
            "verified restoration",
        ],
        "state_oracle_contract": {
            "baseline_request": "read-only oracle for the exact pre-change state",
            "changed_request": "the same oracle using the changed credential/value",
            "restoration_request": "repeat the exact baseline request; only the expected assertion may differ",
            "rule": (
                "The final readback surface and identity must match the baseline "
                "state oracle. The mutation response alone is not sufficient."
            ),
        },
        "tool_arguments_template": {
            "cross_site_origin": "https://<foreign-authorized-proof-origin>",
            "baseline": {
                "url": "<independent read-only state oracle; repeat exactly after rollback>",
                "method": "GET",
                "assert_contains": ["<current authenticated state marker>"],
            },
            "change": {
                "url": endpoint,
                "method": method,
                "query_params": {parameter: "<bounded reversible value>"}
                if method == "GET"
                else {},
                "body_type": "form" if method != "GET" else "none",
                "body": f"{parameter}=<bounded reversible value>"
                if method != "GET"
                else "",
                "assert_contains": ["<observed success marker>"],
            },
            "post_change_readback": {
                "url": "<same state oracle with the changed credential/value>",
                "method": "GET",
                "assert_contains": ["<changed-state marker>"],
            },
            "rollback": {
                "url": endpoint,
                "method": method,
                "query_params": {parameter: "<original value>"}
                if method == "GET"
                else {},
                "body_type": "form" if method != "GET" else "none",
                "body": f"{parameter}=<original value>"
                if method != "GET"
                else "",
                "assert_contains": ["<observed restoration marker>"],
            },
            "readback": {
                "url": "<exact baseline state-oracle request>",
                "method": "GET",
                "assert_contains": ["<original state marker>"],
            },
        },
    }


def _upload_tool_contract(endpoint: str, parameter: str) -> dict[str, Any]:
    """Describe upload, independent readback, cleanup and restoration evidence."""

    return {
        "tool_id": "http_state_change_workflow",
        "required_evidence": [
            "upload_acceptance",
            "upload_readback",
            "same-path cleanup/restoration readback",
        ],
        "tool_arguments_template": {
            "change": {
                "url": endpoint,
                "method": "POST",
                "multipart_file": {
                    "name": parameter,
                    "filename": "<unique benign marker file>",
                    "content": "<same unique marker>",
                    "content_type": "text/plain",
                },
                "assert_contains": ["<observed upload acceptance marker>"],
            },
            "post_change_readback": {
                "url": "<returned upload location or derived parent path>",
                "method": "GET",
                "assert_contains": ["<same unique marker>"],
            },
            "rollback": {
                "url": "<same-path delete or restore endpoint>",
                "method": "<observed supported method>",
                "assert_contains": ["<observed cleanup marker>"],
            },
            "readback": {
                "url": "<same uploaded path>",
                "method": "GET",
                "assert_not_contains": ["<same unique marker>"],
            },
        },
    }


def _proof_frontier_rows(
    state: HostTargetLoopState,
    groups: Iterable[Mapping[str, Any]],
    *,
    limit: int,
) -> list[dict[str, Any]]:
    """Rank observed coverage debt by the next evidence delta.

    This is scheduling metadata, not a vulnerability checklist. Rows exist only
    for mechanisms already derived from target observations or model state. The
    model still chooses whether to test, narrow or replace a mechanism.
    """

    facts_by_target: dict[str, set[str]] = {}
    for fact in state.evidence_facts:
        if not isinstance(fact, Mapping):
            continue
        target = _canonical_endpoint(fact.get("target")).casefold()
        kind = str(fact.get("kind") or "").strip().lower()
        if not target or not kind:
            continue
        facts_by_target.setdefault(target, set()).add(kind)

    rows: list[dict[str, Any]] = []
    for group in groups:
        if not isinstance(group, Mapping):
            continue
        units = group.get("units")
        first_unit = units[0] if isinstance(units, (list, tuple)) and units else group
        if not isinstance(first_unit, Mapping):
            first_unit = group
        endpoint = str(
            first_unit.get("endpoint") or group.get("endpoint") or ""
        ).strip()
        claim_class = canonical_class_name(group.get("class"))
        if not endpoint or not claim_class:
            continue
        contract = proof_lane_contract(
            claim_class,
            effect_kind=str(group.get("effect_kind") or ""),
        )
        required = set(_string_values(contract.get("required_evidence_kinds")))
        one_of = set(_string_values(contract.get("one_of_evidence_kinds")))
        observed = facts_by_target.get(_canonical_endpoint(endpoint).casefold(), set())
        effect_observed = observed - {"http_response"}
        missing_required = sorted(required - observed)
        any_satisfied = bool(one_of.intersection(observed)) if one_of else True
        missing_one_of = sorted(one_of) if one_of and not any_satisfied else []
        evidence_ready = bool(effect_observed) and not missing_required and not missing_one_of
        has_typed_contract = bool(required or one_of)
        if not has_typed_contract:
            readiness = "needs_model_effect" if not effect_observed else "evidence_present"
        elif evidence_ready:
            readiness = "ready_for_claim"
        else:
            readiness = "needs_effect_evidence"
        candidate_tools = list(_string_values(contract.get("candidate_tools")))[:6]
        missing = list(dict.fromkeys((*missing_required, *missing_one_of)))
        parameters = [
            str(unit.get("name") or "").strip()
            for unit in (units if isinstance(units, (list, tuple)) else ())
            if isinstance(unit, Mapping) and str(unit.get("name") or "").strip()
        ][:8]
        unit_rows = [
            {
                "location": str(unit.get("location") or "").strip().lower(),
                "name": str(unit.get("name") or "").strip(),
            }
            for unit in (units if isinstance(units, (list, tuple)) else ())
            if isinstance(unit, Mapping)
        ][:12]
        tool_contract: dict[str, Any] | None = None
        if (
            claim_class == "xss"
            and str(first_unit.get("method") or group.get("method") or "GET").strip().upper()
            in {"POST", "PUT", "PATCH"}
            and parameters
        ):
            tool_contract = _state_change_xss_tool_contract(
                endpoint,
                parameters[0],
            )
        elif claim_class == "csrf":
            tool_contract = _csrf_tool_contract(
                endpoint,
                str(
                    first_unit.get("method")
                    or group.get("method")
                    or "GET"
                ).strip().upper(),
                parameters[0] if parameters else "<observed state field>",
            )
        elif claim_class == "file_upload":
            tool_contract = _upload_tool_contract(
                endpoint,
                parameters[0] if parameters else "file",
            )
        elif claim_class == "xss" and parameters:
            parameter_name = parameters[0]
            parameter_unit = next(
                (
                    unit
                    for unit in (units if isinstance(units, (list, tuple)) else ())
                    if isinstance(unit, Mapping)
                    and str(unit.get("name") or "").strip() == parameter_name
                ),
                first_unit,
            )
            location = str(parameter_unit.get("location") or "").strip().lower()
            source_url = (
                f"{endpoint}?{parameter_name}=<unique DOM execution marker>"
                if location in {"query", "url", "redirect"}
                else f"{endpoint}#<unique DOM execution marker>"
            )
            tool_contract = {
                "tool_id": "browser_verify",
                "source_location": location or "observed DOM source",
                "required_action_kinds": ["expect"],
                "payload_bound_assertion_required": True,
                "tool_arguments_template": {
                    "url": source_url,
                    "script": {
                        "actions": [
                            {
                                "kind": "expect",
                                "script": (
                                    "document.title.includes('<same unique marker>')"
                                ),
                            }
                        ]
                    },
                    "load_cookie_jar_path": (
                        "<ready authenticated browser session when required>"
                    ),
                },
            }
        elif claim_class == "brute_force":
            parameter_units = [
                unit
                for unit in (units if isinstance(units, (list, tuple)) else ())
                if isinstance(unit, Mapping)
                and str(unit.get("name") or "").strip()
            ]
            password_unit = next(
                (
                    unit
                    for unit in parameter_units
                    if str(unit.get("declared_type") or "").casefold()
                    in {"password", "passwd", "secret"}
                    or str(unit.get("name") or "").casefold()
                    in {"password", "passwd", "pass", "secret", "passcode"}
                ),
                parameter_units[0] if parameter_units else {},
            )
            parameter_name = str(password_unit.get("name") or "").strip()
            location = str(password_unit.get("location") or "").strip().lower()
            insertion_kind = (
                "json"
                if location in {"json", "body_json"}
                else "form"
                if location in {"body_form", "form", "body"}
                else "query"
                if location in {"query", "url"}
                else ""
            )
            if parameter_name and insertion_kind:
                tool_contract = {
                    "tool_id": "http_intruder",
                    "required_trial_count": 5,
                    "requires_known_valid_control": True,
                    "requires_throttle_observation": True,
                    "tool_arguments_template": {
                        "url": endpoint,
                        "method": str(
                            password_unit.get("method")
                            or first_unit.get("method")
                            or group.get("method")
                            or "GET"
                        ).strip().upper(),
                        "insertion_point": f"{insertion_kind}:{parameter_name}",
                        "payloads": [
                            "<at least five known-invalid credential controls>",
                            "<one independently known-valid credential>",
                        ],
                        "known_valid_payload": "<same independently known-valid credential>",
                        "boolean_diff": True,
                        "regex": "<observed success marker for the valid credential>",
                    },
                    "required_evidence": [
                        "one already-known valid credential as a positive control",
                        "distinguishable valid/invalid credential responses",
                        "bounded repeated attempts",
                        "no throttle or lockout, or an explicit lockout terminal",
                    ],
                }
        action = (
            "Triage existing target-bound evidence and submit or refute the mechanism."
            if evidence_ready
            else (
                (
                    "Submit the observed form in Chromium with a unique marker payload, then "
                    "assert target-triggered execution; a GET navigation is insufficient. "
                )
                if tool_contract
                else ""
            )
            + (
                "Produce target-bound evidence for: " + ", ".join(missing)
                if missing
                else "Produce a target-bound effect matching the declared evidence shape."
            )
        )
        score = (
            100
            if evidence_ready
            else 60 + min(20, len(effect_observed) * 5) - min(20, len(missing) * 5)
        )
        rows.append(
            {
                "effect_kind": effect_kind_for_claim(
                    {
                        "claim_class": claim_class,
                        "effect_kind": str(group.get("effect_kind") or ""),
                    }
                ),
                "class": claim_class,
                "endpoint": _endpoint_path(endpoint),
                "unit_count": int(group.get("unit_count") or len(units or ())),
                **({"units": unit_rows} if len(unit_rows) > 1 else {}),
                "readiness": readiness,
                "observed": ",".join(sorted(effect_observed)[:8]),
                "missing": ",".join(missing[:8]),
                "tools": ",".join(candidate_tools),
                **({"tool_contract": tool_contract} if tool_contract else {}),
                "action": action,
                "_score": score,
            }
        )
    rows.sort(
        key=lambda row: (
            -int(row["_score"]),
            row["class"],
            row["endpoint"],
        )
    )
    for row in rows:
        row.pop("_score", None)
    return rows[: max(0, limit)]


def _compact_coverage_for_hard_budget(value: Mapping[str, Any]) -> dict[str, Any]:
    """Preserve class breadth when the volatile tail reaches its hard ceiling."""

    scalar_keys = (
        "class_floor_policy",
        "mechanism_hint_policy",
        "mechanism_hint_unit_count",
        "input_point_count",
        "context_only_input_count",
        "unreviewed_unit_count",
        "open_hypothesis_count",
        "discovered_endpoint_count",
        "visited_endpoint_count",
        "unvisited_endpoint_count",
        "unreviewed_surface_review_count",
        "unresolved_coverage_requirement_count",
        "unresolved_mechanism_group_count",
        "proof_frontier_policy",
    )
    compact = {key: value[key] for key in scalar_keys if key in value}
    compact["proof_frontier"] = _bounded_json_value(
        list(value.get("proof_frontier") or ())[:8],
        max_string=180,
        max_items=8,
    )
    compact["unreviewed_units_compact"] = list(
        value.get("unreviewed_units_compact") or ()
    )[:32]
    compact["unresolved_surface_reviews"] = _bounded_json_value(
        list(value.get("unresolved_surface_reviews") or ())[:4],
        max_string=160,
        max_items=4,
    )
    return compact


def _endpoint_path(value: Any) -> str:
    text = str(value or "")
    separator = text.find("://")
    if separator < 0:
        return text
    path_start = text.find("/", separator + 3)
    return text[path_start:] if path_start >= 0 else "/"


_COVERAGE_DEBT_KIND_PRIORITY = {
    "target_unreachable": 1_000,
    "proof": 950,
    "evidence_triage": 900,
    "finding_contract": 850,
    "mechanism": 800,
    "mutation": 750,
    "endpoint_visit": 500,
    "surface_review": 300,
    "inventory_overflow": 100,
}


def _rank_coverage_debt(
    rows: Iterable[Any],
    *,
    limit: int,
) -> list[Any]:
    """Keep executable proof debt ahead of low-value bookkeeping.

    Completion still reads every debt row. This ranking controls only the
    bounded model-facing window. A long tail of surface-review records must not
    hide ready evidence, open proof attempts or testable mechanism candidates.
    """

    def rank(row: Any) -> tuple[int, int, int, str, str]:
        kind = str(getattr(row, "kind", "") or "").strip().lower()
        metadata = getattr(row, "metadata", {}) or {}
        units = metadata.get("units") if isinstance(metadata, Mapping) else ()
        unit_count = len(units) if isinstance(units, (list, tuple)) else 0
        evidence_refs = metadata.get("evidence_refs") if isinstance(metadata, Mapping) else ()
        evidence_count = len(evidence_refs) if isinstance(evidence_refs, (list, tuple)) else 0
        return (
            -_COVERAGE_DEBT_KIND_PRIORITY.get(kind, 200),
            -unit_count,
            -evidence_count,
            str(getattr(row, "target", "") or ""),
            str(getattr(row, "debt_id", "") or ""),
        )

    return sorted(
        (row for row in rows if row is not None),
        key=rank,
    )[: max(0, limit)]


def _coverage_debt_context_row(row: Any) -> dict[str, Any]:
    """Keep one debt actionable even after its transcript detail is compacted."""

    def field(name: str, default: Any = "") -> Any:
        if isinstance(row, Mapping):
            return row.get(name, default)
        return getattr(row, name, default)

    metadata = field("metadata", {})
    metadata = metadata if isinstance(metadata, Mapping) else {}
    compact: dict[str, Any] = {
        "debt_id": field("debt_id"),
        "kind": field("kind"),
        "target": field("target"),
    }
    mechanism_class = field("mechanism_class")
    if mechanism_class:
        compact["class"] = mechanism_class
    effect_kind = field("effect_kind")
    if field("kind") in {"mechanism", "proof", "evidence_triage"} and effect_kind:
        compact["effect_kind"] = effect_kind
    keys = ("method", "parameter", "evidence_shape")
    if field("kind") == "surface_review":
        keys = (*keys, "basis")
    for key in keys:
        value = str(metadata.get(key) or "").strip()
        if value:
            compact[key] = value
    evidence_refs = _string_values(metadata.get("evidence_refs"))[:6]
    if evidence_refs:
        compact["evidence_refs"] = evidence_refs
    # Keep the exact debt identity intact while bounding prose that can be
    # reloaded from the ledger when the model chooses to act on the debt.
    compact["reason"] = _bounded_text_value(field("reason"), 180)
    return compact


def _coverage_debt_has_dedicated_projection(row: Any) -> bool:
    """Whether another compact workboard list already carries this debt's action."""

    kind = str(getattr(row, "kind", "") or "").strip().lower()
    metadata = getattr(row, "metadata", {})
    metadata = metadata if isinstance(metadata, Mapping) else {}
    return kind == "endpoint_visit" or (
        kind == "surface_review"
        and str(metadata.get("basis") or "").strip().lower()
        == "unreviewed_input"
    )


def _current_turn_context(state: HostTargetLoopState) -> dict[str, Any]:
    limits = _context_limits(state)
    settlement = settlement_reading(state)
    _synchronize_target_graph(state)
    domain_ledger = build_canonical_domain_ledger(state)
    objective_outcome = objective_contract_outcome(
        state,
        ledger=domain_ledger,
    )
    obligations = _obligation_context(
        state,
        open_window=limits["obligations"],
        # Accepted/refuted obligations are durable audit facts, but repeating
        # their full rows in every volatile tail defeats cache and crowds out
        # current work. The compact completed-hypothesis list below preserves
        # identity without duplicating the ledger.
        terminal_window=0,
    )
    read_evidence_ids = {
        evidence_id
        for evidence_id, record in state.evidence_index.items()
        if bool(record.get("agent_read"))
    }
    evidence_access_ids = list(
        dict.fromkeys(
            (
                *[item for item in state.evidence_refs if item in read_evidence_ids][-max(2, limits["evidence"] // 2):],
                *list(dict.fromkeys(state.evidence_refs))[-limits["evidence"]:],
            )
        )
    )[-limits["evidence"]:]
    unvisited_endpoints = unvisited_surface_endpoints(
        state, ledger=domain_ledger
    )
    unvisited_count = len(
        unvisited_surface_endpoints(state, limit=None, ledger=domain_ledger)
    )
    unreviewed_visited = unreviewed_visited_endpoints(state, limit=None)
    context_only_inputs = context_only_input_units(state)
    terminal_statuses = OBLIGATION_TERMINAL_STATUSES
    active_by_surface: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    completed_by_surface: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for row in state.hypotheses:
        if not isinstance(row, Mapping):
            continue
        status = str(row.get("status") or "hypothesis").strip().lower()
        claim_class = canonical_class_name(
            row.get("claim_class") or row.get("class")
        )
        target = str(row.get("target") or "").strip()
        identity = (
            claim_class,
            target.casefold(),
            str(row.get("method") or "GET").strip().upper(),
            subject_key(row.get("parameter") or row.get("param")),
        )
        if not target:
            # Old or draft hypotheses may have no concrete surface yet. Never
            # collapse unrelated model thoughts merely because both fields are
            # absent; only semantic surfaces participate in dedup.
            identity = (*identity[:3], str(row.get("id") or ""))
        if status in terminal_statuses:
            completed_by_surface[identity] = {
                "id": str(row.get("id") or ""),
                "claim_class": claim_class,
                "target": target,
                "method": str(row.get("method") or ""),
                "parameter": subject_key(
                    row.get("parameter") or row.get("param")
                ),
                "status": status,
            }
        else:
            active_by_surface[identity] = dict(row)
    active_hypotheses = list(active_by_surface.values())
    completed_hypotheses = list(completed_by_surface.values())[
        -limits["hypotheses"]:
    ]
    derived_coverage_requirements = unresolved_coverage_requirements(
        state, ledger=domain_ledger
    )
    live_class_effects = _live_class_effects(
        state,
        coverage_rows=derived_coverage_requirements,
    )
    grouped_coverage_requirements = _group_unresolved_coverage_requirements(
        derived_coverage_requirements
    )
    unreviewed_units = unreviewed_applicability_units(state, ledger=domain_ledger)
    # The live frontier below is the only copy of unreviewed units,
    # unvisited endpoints and context-only controls the model needs.  Keeping
    # Stage-1's copies of those lists duplicated several thousand characters on
    # every turn, while their counts and class suggestions remain useful.
    raw_guidance = (
        state.coverage_gaps if isinstance(state.coverage_gaps, Mapping) else {}
    )
    coverage_context = {
        key: raw_guidance[key]
        for key in ("sources_available", "sources_used_in_this_run")
        if key in raw_guidance
    }
    canonical_coverage = domain_ledger.coverage_summary()
    coverage_context["work_order_count"] = int(
        raw_guidance.get("work_order_count") or 0
    )
    coverage_context["canonical_debt_count"] = int(
        canonical_coverage.get("coverage_debt_count") or 0
    )
    coverage_context["canonical_debt_by_kind"] = dict(
        canonical_coverage.get("coverage_debt_by_kind") or {}
    )
    coverage_context["unreviewed_units_compact"] = [
        "|".join(
            (
                _endpoint_path(row.get("endpoint")),
                str(row.get("method") or "GET").strip().upper(),
                str(row.get("location") or "").strip().lower(),
                str(row.get("name") or "").strip(),
            )
        )
        for row in unreviewed_units[:32]
    ]
    # Stage-1 class floors are advisory UI/audit readings.  Putting the
    # ``sqli/xss/...`` work orders in the Host decision context biases the
    # autonomous agent toward a fixed checklist.  Host covers only live inputs,
    # model-authored applicability/hypotheses and derived obligations.
    coverage_context["class_floor_policy"] = "excluded_from_host_decisions"
    # The finish gate derives unresolved obligations from the latest
    # applicability records and Judge verdicts.  Keep that derived frontier in
    # the same model-visible ledger; showing only Stage-1's original
    # ``coverage_requirement_count`` let a model see zero while the gate still
    # held fifteen live unit/class requirements open.
    coverage_context["unresolved_coverage_requirements"] = (
        grouped_coverage_requirements[: limits["coverage"]]
    )
    coverage_context["proof_frontier"] = _proof_frontier_rows(
        state,
        grouped_coverage_requirements,
        # Preserve a minimum cross-mechanism view even when the global context
        # projection is under pressure. Endpoint-specific debt rows remain the
        # authority; this compact action queue must not lose whole mechanisms.
        limit=max(8, limits["coverage"]),
    )
    coverage_context["proof_frontier_policy"] = (
        "Priority is derived only from observed coverage debt and existing typed "
        "evidence. Pick from it, refute it, or add a model-authored unknown "
        "mechanism; it is not a fixed vulnerability checklist."
    )
    coverage_context["unresolved_coverage_requirement_count"] = len(
        derived_coverage_requirements
    )
    coverage_context["unresolved_mechanism_group_count"] = len(
        grouped_coverage_requirements
    )
    unresolved_review_rows: list[dict[str, Any]] = []
    for debt in domain_ledger.coverage_debt:
        if debt.kind != "surface_review":
            continue
        metadata = debt.metadata if isinstance(debt.metadata, Mapping) else {}
        if metadata.get("basis") == "unreviewed_input":
            continue
        units = [
            {
                "endpoint": str(unit.get("endpoint") or ""),
                "method": str(unit.get("method") or "GET").upper(),
            }
            for unit in metadata.get("units") or ()
            if isinstance(unit, Mapping) and str(unit.get("endpoint") or "")
        ]
        unresolved_review_rows.append(
            {
                "debt_id": debt.debt_id,
                "kind": debt.kind,
                "target": debt.target,
                "reason": debt.reason,
                "basis": str(metadata.get("basis") or ""),
                "unit_count": len(units),
                "units_compact": units[:8],
            }
        )
    # Unreviewed inputs already have a compact executable projection in
    # ``unreviewed_units_compact``. Repeating those debt rows here consumed the
    # volatile context budget without adding an action the model could take.
    coverage_context["unresolved_surface_reviews"] = unresolved_review_rows[
        : min(8, limits["coverage"])
    ]
    coverage_context["unresolved_surface_review_count"] = int(
        canonical_coverage["surface_review_debt_count"]
    )
    coverage_context["discovery_cohort_policy"] = (
        "Batch surface_review_records; one terminal record per listed unit."
    )
    coverage_context["surface_review_record_template"] = {
        "endpoint": "<exact URL from the listed unit>",
        "method": "GET",
        "disposition": "tested|not_applicable|blocked",
        "basis": ["target-bound observation"],
        "evidence_refs": ["ev_..."],
        "reason": "why this terminal disposition is supported",
    }
    if bool(state.budget.get("settlement_mode")):
        coverage_context["applicability_record_template"] = {
            "endpoint": "<exact URL>",
            "method": "GET|POST",
            "location": "query|body_form|body_json|headers|path|resource",
            "name": "<exact field, or a mechanism class for a resource-level judgement>",
            "classes": [],
            "narrowed": ["<class no longer supported by the cited evidence>"],
            "basis": ["ev_..."],
            "reason": "what the evidence tested and why this mechanism is not established",
        }
        coverage_context["explicit_deferral_template"] = {
            "debt_id": "<exact blocking_debts[].debt_id>",
            "basis": ["target-bound observation supporting the risk decision"],
            "evidence_refs": ["ev_..."],
            "reason": "why proof cannot complete before the tool boundary",
            "unresolved_effect": "what remains unknown and is not claimed",
            "risk_rationale": "why finishing with this unresolved risk is acceptable",
        }
        coverage_context["partial_closeout_template"] = {
            "unresolved_effect": "what remains unproven and must not be reported as a finding",
            "risk_rationale": "why the frozen tool boundary prevents further lawful proof",
            "evidence_refs": ["ev_..."],
        }
        coverage_context["finish_policy"] = (
            "Resolve the highest-priority triage/deferral opportunity once when it is "
            "actionable. After one structured correction, repeat finish only as a "
            "truthful partial close with partial_closeout; exact residual debt remains "
            "in the terminal ledger and is never promoted to completion."
        )
    # Stage-1 guidance can predate the structural input classifier. Replace its
    # stale "unreviewed" projection with the same live frontier used by finish.
    # Otherwise the prompt says controls are context and still lists them as
    # unfinished vulnerability obligations.
    coverage_context["unreviewed_unit_count"] = int(
        canonical_coverage["input_review_debt_count"]
    )
    coverage_context["open_hypothesis_count"] = len(active_hypotheses)
    coverage_context["context_only_input_count"] = len(context_only_inputs)
    coverage_context["unvisited_endpoint_count"] = int(
        canonical_coverage["endpoint_visit_debt_count"]
    )
    coverage_context["unreviewed_visited_endpoint_count"] = len(unreviewed_visited)
    exploration = exploration_frontier(state)
    ready_obligation_ids = [
        obligation_id
        for obligation_id, row in state.obligations.items()
        if isinstance(row, Mapping)
        and (
            str(row.get("status") or "").strip().lower() == "ready_for_claim"
            or (
                str(row.get("status") or "").strip().lower() == "needs_evidence"
                and bool(row.get("retry_open"))
            )
        )
    ]
    claim_ready_opportunities = [
        row
        for row in open_evidence_opportunities(state, limit=8)
        if _string_values(row.get("evidence_refs"))
        and bool(row.get("claim_ready"))
    ]
    claim_ready_opportunity_ids = [
        str(row.get("opportunity_id") or "")
        for row in claim_ready_opportunities
        if str(row.get("opportunity_id") or "")
    ]
    claim_revision_opportunities = [
        dict(row)
        for row in state.budget.get("claim_revision_opportunities") or ()
        if isinstance(row, Mapping)
    ][:8]
    claim_revision_limitations = [
        dict(row)
        for row in state.budget.get("claim_revision_limitations") or ()
        if isinstance(row, Mapping)
    ][:8]
    blocking_debt_counts = Counter(
        str(row.get("kind") or "unknown")
        for row in settlement.get("blocking_debts") or ()
        if isinstance(row, Mapping)
    )
    finish_readiness = {
        "safe_to_finish": bool(settlement.get("safe_to_finish")),
        "blocking_debt_count": int(settlement.get("blocking_debt_count") or 0),
        "deferred_debt_count": int(settlement.get("deferrable_debt_count") or 0),
        "explicit_deferral_debt_count": int(
            settlement.get("explicit_deferral_debt_count") or 0
        ),
        "blocking_debt_kinds": dict(sorted(blocking_debt_counts.items())),
        "blocking_targets": [
            {
                "debt_id": str(row.get("debt_id") or ""),
                "kind": str(row.get("kind") or ""),
                "target": str(row.get("target") or "")[:220],
            }
            for row in (settlement.get("blocking_debts") or ())[:32]
            if isinstance(row, Mapping)
        ],
        "blocking_debt_ids": [
            str(row.get("debt_id") or "")
            for row in (settlement.get("blocking_debts") or ())[:64]
            if isinstance(row, Mapping) and str(row.get("debt_id") or "")
        ],
        "policy": (
            "When safe_to_finish is true in the final proof window, finish "
            "instead of opening an unrelated surface. Deferred debt remains "
            "visible in the report; it is not false completion."
        ),
    }
    if bool(state.budget.get("settlement_mode")):
        # Settlement freezes target observation and mutation, not the governed
        # read path for artifacts that were already produced. R143's upload
        # opportunity could not be triaged because blanket tool freezing also
        # removed resource_read, forcing a partial finding loss.
        allowed_decisions = ["finish"]
        if not bool(state.budget.get("contract_repair_without_tools")):
            allowed_decisions.insert(0, "execute_tools")
        if (
            ready_obligation_ids
            or claim_ready_opportunity_ids
            or claim_revision_opportunities
        ):
            allowed_decisions.insert(0, "submit_claims")
        if _settlement_disposition_debts(settlement):
            allowed_decisions.insert(-1, "record_state")
    elif bool(state.budget.get("claim_submit_repair_active")):
        allowed_decisions = ["submit_claims"]
    else:
        allowed_decisions = [
            "execute_tools",
            "request_gate",
            "record_state",
            "finish",
        ]
        if (
            ready_obligation_ids
            or claim_ready_opportunity_ids
            or claim_revision_opportunities
        ):
            allowed_decisions.insert(2, "submit_claims")
    capability_attribution = _capability_attribution(state)
    source_attribution_pending_kinds = [
        source
        for source in ("skill", "knowledge", "external_mcp")
        if str(
            (capability_attribution.get(source) or {}).get("status") or ""
        ).strip().lower()
        in {
            "selected_but_not_consumed",
            "provided_but_not_consumed",
            "executed_but_not_consumed",
        }
    ]
    payload = {
        "kind": "current_target_state",
        "phase_label": state.phase_label,
        "turn_index": state.turn_index,
        "target_state": _target_state_context(
            state.target_state,
            turn_index=state.turn_index,
            limits=limits,
        ),
        "target_graph": state.target_graph.context_summary(limit=2),
        "completion_policy": {
            key: getattr(state.completion_policy, key)
            for key in (
                "mode",
                "requested_depth",
                "deferred_endpoint_priority_floor",
                "defer_visited_static_surfaces",
                "allow_partial_completion",
            )
        },
        "auth_session_summary": _auth_session_summary(state.target_state),
        # Newest work products first.  Older hypotheses remain in durable state,
        # but repeating sixteen detailed rows every turn is not useful context.
        "hypotheses": _bounded_json_value(
            list(reversed(active_hypotheses[-limits["hypotheses"]:])),
            max_string=220,
            max_items=limits["hypotheses"],
        ),
        "completed_hypotheses": completed_hypotheses,
        "obligations": obligations["rows"],
        "open_obligation_ids": obligations["open_ids"],
        "open_obligation_count": obligations["open_count"],
        "terminal_obligation_count": obligations["terminal_count"],
        "durable_mutations": _bounded_json_value(
            [
                dict(row)
                for row in state.durable_mutations
                if isinstance(row, Mapping)
                and str(row.get("cleanup_status") or "").lower() != "verified"
            ][:8],
            max_string=300,
            max_items=8,
        ),
        "unresolved_durable_mutation_count": sum(
            1
            for row in state.durable_mutations
            if str(row.get("cleanup_status") or "").lower() != "verified"
        ),
        "exploration": _bounded_json_value(
            exploration,
            max_string=600,
            max_items=8,
        ),
        "uncovered_candidate_inputs": uncovered_candidate_inputs(state)[:limits["candidate_inputs"]],
        "discovered_endpoints": _bounded_json_value(
            unvisited_endpoints[:limits["endpoints"]],
            max_string=220,
            max_items=limits["endpoints"],
        ),
        "discovered_endpoint_count": len(state.discovered_endpoints),
        "visited_endpoint_count": len(set(state.visited_endpoints)),
        # The state ledger is the only authority.  Stage-1 guidance can retain
        # a count from an earlier projection after the endpoint has since been
        # visited; taking max(live, stale) made the model chase a gap that the
        # finish gate no longer saw.
        "unvisited_endpoint_count": unvisited_count,
        "unreviewed_visited_endpoints": _bounded_json_value(
            unreviewed_visited[:limits["endpoints"]],
            max_string=180,
            max_items=limits["endpoints"],
        ),
        "unreviewed_visited_endpoint_count": len(unreviewed_visited),
        "surface_review_records": _bounded_json_value(
            unresolved_surface_reviews(
                state,
                limit=limits["surface_reviews"],
                ledger=domain_ledger,
            ),
            max_string=140,
            max_items=limits["surface_reviews"],
        ),
        "unreviewed_input_units": _bounded_json_value(
            unreviewed_units[:limits["unreviewed"]],
            max_string=200,
            max_items=limits["unreviewed"],
        ),
        "context_only_input_units": _bounded_json_value(
            context_only_inputs[:limits["context_only"]],
            max_string=180,
            max_items=limits["context_only"],
        ),
        "context_only_input_count": len(context_only_inputs),
        "input_point_count": len(state.input_points),
        "proof_relevant_input_count": max(
            0, len(state.input_points) - len(context_only_inputs)
        ),
        "coverage_gaps": _bounded_json_value(
            coverage_context,
            max_string=180,
            # Mapping truncation counts keys, not rows.  The old limit of six
            # could alphabetically discard the proof frontier or concrete
            # unresolved units while still reporting a debt count, leaving the
            # model with a warning but no executable lane to address it.
            max_items=max(32, limits["coverage"]),
        ),
        "applicability_records": _bounded_json_value(
            [
                _compact_applicability(row)
                for row in state.applicability_records[-limits["applicability"]:]
            ],
            max_string=140,
            max_items=limits["applicability"],
        ),
        "deferred_coverage_records": _bounded_json_value(
            list(state.deferred_coverage_records)[-4:],
            max_string=180,
            max_items=4,
        ),
        "obligation_window": obligations["window"],
        "memory": _bounded_json_value(
            _memory_context_rows(state.memory, limit=limits["memory"]),
            max_string=420,
            max_items=limits["memory"],
        ),
        "project_memory": _bounded_json_value(
            _recent_unique_rows(
                state.project_memory,
                limit=limits["project_memory"],
                identity=lambda row: str(
                    row.get("memory_id")
                    or row.get("id")
                    or row.get("section")
                    or row.get("summary")
                    or ""
                ),
            ),
            max_string=420,
            max_items=limits["project_memory"],
        ),
        "loaded_skills": _bounded_json_value(
            list(state.loaded_skills.values())[-limits["skills"]:],
            # Keep the operative excerpt in hot context; the exact skill file
            # remains addressable through its path and resource_read.
            max_string=1_800,
            # ``max_items`` applies to mapping keys as well as the outer list;
            # keep the loaded skill object complete rather than retaining only
            # its first key (usually ``name``).
            max_items=max(8, limits["skills"]),
        ),
        # Planner-supplied knowledge is a capability input, not optional state
        # hidden inside target_state. Keep a compact, attributable view even
        # when the target-state projector is under pressure.
        **(
            {
                "knowledge_hints": [
                    _compact_knowledge_hint(row)
                    for row in list(state.target_state.get("knowledge_hints") or ())[
                        : limits["knowledge_hints"]
                    ]
                    if isinstance(row, Mapping)
                ]
            }
            if state.target_state.get("knowledge_hints")
            else {}
        ),
        "capability_shortlist": _bounded_json_value(
            _ranked_capability_rows(
                state,
                limit=limits["capabilities"],
                live_effects=live_class_effects,
            ),
            max_string=140,
            max_items=limits["capabilities"],
        ),
        "frontier_capabilities": _bounded_json_value(
            _frontier_capability_rows(
                state,
                limit=limits["frontier_capabilities"],
                live_effects=live_class_effects,
            ),
            max_string=140,
            max_items=limits["frontier_capabilities"],
        ),
        "source_shortlist": _bounded_json_value(
            _ranked_source_shortlist(
                state,
                limit=limits["source_shortlist"],
                live_effects=live_class_effects,
            ),
            max_string=180,
            max_items=limits["source_shortlist"],
        ),
        "source_usage": _bounded_json_value(
            [
                _compact_source_usage(row)
                for row in state.source_usage[-limits["source_usage"]:]
            ],
            max_string=140,
            max_items=limits["source_usage"],
        ),
        "source_kinds": ["skill", "knowledge", "online_search", "external_mcp", "experience"],
        "capability_attribution": capability_attribution,
        "source_attribution_pending": bool(source_attribution_pending_kinds),
        "source_attribution_pending_kinds": source_attribution_pending_kinds,
        **(
            {
                "source_attribution_action": (
                    "Before the next evidence-bearing claim, use record_state "
                    "with source_usage claim_id=session: state the source kinds "
                    "and how they shaped the strategy, or give a short "
                    "no_source_reason if they were evaluated but not material."
                )
            }
            if source_attribution_pending_kinds
            else {}
        ),
        "domain_ledger": domain_ledger.summary(),
        **(
            {
                "objective_contract": state.objective_contract,
                "objective_outcome": objective_outcome,
                "proof_deliveries": list(state.proof_deliveries[-4:]),
                "proof_reviews": list(state.proof_reviews[-4:]),
                "oracle_checks": list(state.oracle_checks[-4:]),
                "proof_delivery_review_required": bool(
                    objective_outcome.get("proof_delivered")
                    and not objective_outcome.get("proof_reviewed")
                ),
                "oracle_verification_required": bool(
                    objective_outcome.get("oracle_required")
                    and objective_outcome.get("proof_reviewed")
                    and not objective_outcome.get("oracle_verified")
                ),
            }
            if bool(state.objective_scope.get("benchmark_mode"))
            else {}
        ),
        **(
            {
                "required_coverage_actions": [
                    _compact_required_coverage_action(row)
                    for row in list(
                        state.budget.get("coverage_lane_required_candidates") or ()
                    )[:6]
                    if isinstance(row, Mapping)
                ]
            }
            if state.budget.get("coverage_lane_required_candidates")
            else {}
        ),
        "coverage_debt": [
            _coverage_debt_context_row(debt)
            for debt in _rank_coverage_debt(
                (
                    debt
                    for debt in domain_ledger.coverage_debt
                    if not _coverage_debt_has_dedicated_projection(debt)
                ),
                limit=limits["coverage"],
            )
        ],
        "evidence_ref_count": len(set(state.evidence_refs)),
        "evidence_access": [
            {
                "id": evidence_id,
                "read": evidence_id in read_evidence_ids,
                **_evidence_summary(state.evidence_index.get(evidence_id) or {}),
            }
            for evidence_id in evidence_access_ids
        ],
        "evidence_facts": _bounded_json_value(
            [
                {
                    "kind": row.get("kind"),
                    "target": row.get("target"),
                    "summary": row.get("summary"),
                    "evidence_refs": _string_values(row.get("evidence_refs"))[:4],
                }
                for row in priority_typed_evidence_facts(
                    state.evidence_facts,
                    limit=8,
                )
                if isinstance(row, Mapping)
            ],
            max_string=220,
            max_items=8,
        ),
        "evidence_opportunities": _bounded_json_value(
            [
                _compact_evidence_opportunity(row, state=state)
                for row in open_evidence_opportunities(state, limit=8)
            ],
            max_string=180,
            max_items=8,
        ),
        "recent_results": [
            _bounded_json_value(
                _compact_result(item),
                max_string=220,
                max_items=8,
            )
            for item in state.recent_results[-limits["recent_results"]:]
        ],
        "judge_feedback": _bounded_json_value(
            _compact_verdicts(tuple(state.judge_feedback[-limits["judge_feedback"]:])),
            max_string=220,
            max_items=limits["judge_feedback"],
        ),
        "obligation_contract": {
            "model_statuses": [
                "pending",
                "in_progress",
                "testing",
                "hypothesis",
                "open",
                "ready_for_claim",
            ],
            "judge_statuses": [
                "accepted",
                "refuted",
                "inconclusive",
                "not_attempted",
                "needs_evidence",
            ],
            "claim_action": (
                "submit_claims with semantic target/class/evidence fields and optional "
                "obligation_id; the platform materializes canonical identity; "
                "never submit a Judge-owned status in obligation_updates"
            ),
        },
        "coordination_contract": {
            "mutation": "State workflow = durable cross-request writes; transient POST form = browser fill/click/expect.",
            "negative": "Close mechanism debt only with applicability_records.narrowed=[class], evidence basis and reason.",
            "test_artifact": "Payload/control paths are not target endpoints; disposition them, do not create endpoint debt.",
            "target_graph": "record_state: target_resource_updates, target_relation_updates, target_flow_updates.",
        },
        "subagents": _bounded_json_value(
            list(state.subagents.values())[:limits["subagents"]]
        ),
        "orchestration": _orchestration_context(state),
        "subagent_messages": _bounded_json_value(
            state.subagent_messages[-limits["subagent_messages"]:],
            max_string=140,
            max_items=limits["subagent_messages"],
        ),
        "model_usage": state.model_usage,
        "allowed_decisions": allowed_decisions,
        **(
            {
                "settlement_read_only_tool_ids": ["resource_read"],
                "settlement_tool_policy": (
                    "New target observation, state mutation and external probes are "
                    "frozen. resource_read may only open an artifact already created "
                    "in this session so existing evidence can be triaged."
                ),
            }
            if bool(state.budget.get("settlement_mode"))
            else {}
        ),
        **(
            {"ready_obligation_ids": ready_obligation_ids[:32]}
            if ready_obligation_ids
            else {}
        ),
        **(
            {
                "claim_ready_opportunity_ids": claim_ready_opportunity_ids[
                    :16
                ]
            }
            if claim_ready_opportunity_ids
            else {}
        ),
        **(
            {
                "claim_ready_opportunities": [
                    _compact_claim_ready_opportunity(row)
                    for row in claim_ready_opportunities[:8]
                ]
            }
            if claim_ready_opportunities
            else {}
        ),
        **(
            {
                "deferred_claim_drafts": [
                    _compact_deferred_claim_draft(row)
                    for row in state.deferred_claim_drafts[-4:]
                ]
            }
            if state.deferred_claim_drafts
            else {}
        ),
        **(
            {"claim_revision_opportunities": claim_revision_opportunities}
            if claim_revision_opportunities
            else {}
        ),
        **(
            {"claim_revision_limitations": claim_revision_limitations}
            if claim_revision_limitations
            else {}
        ),
        "settlement_complete": bool(settlement.get("complete")),
        "settlement_safe_to_finish": bool(settlement.get("safe_to_finish")),
        "settlement_blocking_debt_count": int(
            settlement.get("blocking_debt_count") or 0
        ),
        "settlement_deferrable_debt_count": int(
            settlement.get("deferrable_debt_count") or 0
        ),
        **(
            {"finish_readiness": finish_readiness}
            if (
                bool(settlement.get("safe_to_finish"))
                or bool(state.budget.get("settlement_mode"))
                or bool(exploration.get("closure_window"))
            )
            else {}
        ),
        "decision_guidance": (
            "Use allowed_decisions. Submit evidence-backed work. Opportunities "
            "use opportunity:<id>, exact evidence_refs and a falsifiable claim. "
            "A revision uses its listed obligation_id with a narrower claim for "
            "only supported core; "
            "never resubmit terminal broad claims. Finish when safe; deferrable debt "
            "is partial. If blockers remain with no ready work, record typed coverage; "
            "never submit empty claims or unchanged deferred evidence."
        ),
        "budget": _bounded_json_value(
            model_visible_budget_snapshot(state.budget),
            max_string=400,
            max_items=32,
        ),
        "pending_gate": state.pending_gate,
    }
    safe_claim_drafts = [
        dict(row)
        for row in dict(state.budget.get("claim_repair_safe_drafts") or {}).values()
        if isinstance(row, Mapping)
    ][:4]
    if safe_claim_drafts:
        payload["claim_repair_safe_drafts"] = _bounded_json_value(
            safe_claim_drafts,
            max_string=500,
            max_items=4,
        )
    claim_failure_counts = dict(
        state.budget.get("claim_contract_failure_counts") or {}
    )
    if claim_failure_counts:
        payload["claim_contract_failure_counts"] = claim_failure_counts
    settlement_mode = bool(state.budget.get("settlement_mode"))
    if settlement_mode:
        return _bounded_turn_context(
            payload,
            max_chars=_SETTLEMENT_TURN_CONTEXT_MAX_CHARS,
            list_limits=_SETTLEMENT_TURN_CONTEXT_LIST_LIMITS,
        )
    return _bounded_turn_context(payload)


def _obligation_is_open(row: Mapping[str, Any]) -> bool:
    return (
        str(row.get("status") or "pending").strip().lower()
        not in _JUDGE_TERMINAL_OBLIGATION_STATUSES
        or bool(row.get("retry_open"))
    )


_TURN_CONTEXT_MAX_CHARS = 14_500
_SETTLEMENT_TURN_CONTEXT_MAX_CHARS = 28_000

# These values are summaries of durable state, not the durable state itself.
# Bound them before the context reaches the provider; applying list limits alone
# still allowed a few nested target_state/coverage rows to exceed the declared
# character budget by 70-100%, which directly increased cache-miss tokens.
_TURN_CONTEXT_VALUE_STRING_LIMITS = {
    "target_state": 120,
    "coverage_gaps": 320,
    "exploration": 220,
    "domain_ledger": 220,
    "obligations": 300,
    "hypotheses": 280,
    "judge_feedback": 280,
    "evidence_facts": 240,
    "evidence_opportunities": 180,
    "claim_ready_opportunities": 240,
    "evidence_access": 240,
    "memory": 180,
    "loaded_skills": 360,
    "capability_shortlist": 180,
    "frontier_capabilities": 180,
    "auth_session_summary": 240,
    "knowledge_hints": 260,
}

_TURN_CONTEXT_DROP_ORDER = (
    "subagent_messages",
    "subagents",
    "recent_results",
    "completed_hypotheses",
    "project_memory",
    "model_usage",
    "applicability_records",
    "domain_ledger",
    "memory",
    "evidence_facts",
)

_HARD_CONTEXT_PROTECTED_LISTS = (
    "coverage_debt",
    "deferred_claim_drafts",
    "evidence_opportunities",
    "claim_ready_opportunities",
)

# Last-resort fields are derivable summaries or presentation aids. They may be
# dropped only after histories and optional lists have already been shortened;
# executable frontier, evidence handles, mutations, skills and capabilities
# remain protected.
_TURN_CONTEXT_LAST_RESORT_DROP_ORDER = (
    "finish_readiness",
    "target_graph",
    "orchestration",
    "coordination_contract",
    "obligation_contract",
)

_TURN_CONTEXT_ABSOLUTE_DROP_ORDER = (
    "exploration",
    "capability_attribution",
    "context_only_input_units",
    "unreviewed_visited_endpoints",
    "surface_review_records",
    "source_shortlist",
    "source_usage",
)

# A target workboard is a decision surface, not an evidence archive.  These are
# the executable frontier and durable references the model needs to choose the
# next action; full rows remain in typed state and are available through
# netsec://current-context.  Keeping every row here made each turn append a
# fresh 40-50K-character snapshot, which then had to be compacted repeatedly.
_TURN_CONTEXT_LIST_LIMITS = {
    "observations": 2,
    "candidate_surfaces": 3,
    "excluded_surface_candidates": 1,
    "prerequisite_context": 1,
    "service_findings": 1,
    "attack_paths": 1,
    "hypotheses": 4,
    "completed_hypotheses": 4,
    "obligations": 6,
    "durable_mutations": 4,
    "uncovered_candidate_inputs": 4,
    "discovered_endpoints": 4,
    "unreviewed_visited_endpoints": 3,
    "authenticated_retry_candidates": 4,
    # A discovery cohort is intentionally one canonical debt but expands into
    # exact endpoint actions. Keep one turn-sized batch visible so the model can
    # resolve the cohort without repeatedly receiving only the first two rows.
    "surface_review_records": 8,
    "unreviewed_input_units": 4,
    "context_only_input_units": 2,
    "unresolved_coverage_requirements": 4,
    "proof_frontier": 8,
    "unresolved_surface_reviews": 2,
    "memory": 2,
    "project_memory": 2,
    "knowledge_hints": 4,
    "capability_shortlist": 4,
    "frontier_capabilities": 6,
    "source_shortlist": 3,
    "applicability_records": 4,
    "evidence_access": 3,
    "evidence_facts": 4,
    "evidence_opportunities": 4,
    "claim_ready_opportunities": 8,
    "recent_results": 2,
    "judge_feedback": 1,
    "subagents": 1,
    "subagent_messages": 1,
}


_SETTLEMENT_TURN_CONTEXT_LIST_LIMITS = {
    **_TURN_CONTEXT_LIST_LIMITS,
    "unreviewed": 48,
    "endpoints": 48,
    "surface_review_records": 48,
    "unresolved_surface_reviews": 8,
    "context_only": 12,
    "coverage": 32,
    "applicability": 48,
}


def _project_named_context_lists(
    value: Any,
    *,
    limits: Mapping[str, int],
    omitted: dict[str, int],
) -> Any:
    if isinstance(value, Mapping):
        projected: dict[str, Any] = {}
        for key, nested in value.items():
            if isinstance(nested, (list, tuple)):
                limit = limits.get(str(key))
                rows = list(nested)
                if limit is not None and len(rows) > limit:
                    omitted[str(key)] = omitted.get(str(key), 0) + len(rows) - limit
                    rows = rows[:limit]
                projected[str(key)] = _project_named_context_lists(
                    rows,
                    limits=limits,
                    omitted=omitted,
                )
            else:
                projected[str(key)] = _project_named_context_lists(
                    nested,
                    limits=limits,
                    omitted=omitted,
                )
        return projected
    if isinstance(value, (list, tuple)):
        return [
            _project_named_context_lists(
                nested,
                limits=limits,
                omitted=omitted,
            )
            for nested in value
        ]
    return value


def _bounded_turn_context(
    payload: Mapping[str, Any],
    *,
    max_chars: int = _TURN_CONTEXT_MAX_CHARS,
    list_limits: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Keep every prompt under a stable workboard budget.

    The full typed state is the authority.  This projection keeps the live
    frontier small enough for prompt-cache-friendly append-only history while
    retaining explicit expansion instructions for omitted rows.
    """

    serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    if len(serialized) <= max_chars:
        return dict(payload)
    list_limits = list_limits or _TURN_CONTEXT_LIST_LIMITS
    omitted: dict[str, int] = {}
    projected = _project_named_context_lists(
        payload,
        limits=list_limits,
        omitted=omitted,
    )
    # If a state still exceeds the workboard budget, progressively shrink each
    # optional list to one row.  Decision fields, ids, counts and policies never
    # participate in this second pass.
    for keep in (2, 1):
        serialized = json.dumps(projected, ensure_ascii=False, sort_keys=True, default=str)
        if len(serialized) <= max_chars:
            break
        # Class breadth is a semantic invariant: a hard byte budget may trim
        # long unit lists and history, but it must not alphabetically erase a
        # whole mechanism from the proof frontier. Dedicated hard compaction
        # below keeps these two rows compact after the breadth floor is applied.
        breadth_floors = {
            "proof_frontier": 8,
            "unresolved_coverage_requirements": 6,
            # Exact surface-review actions are the executable form of a
            # discovery cohort. Collapsing them to one row makes the model
            # process a large cohort one endpoint at a time and was the direct
            # cause of R116's terminal static-review residue.
            "surface_review_records": 4,
            # The model submits at most two claims per batch. Keep one batching
            # window visible, not eight duplicate opportunities in every turn.
            "evidence_opportunities": 4,
            "claim_ready_opportunities": 4,
        }
        tighter = {
            key: min(value, max(keep, breadth_floors.get(key, keep)))
            for key, value in list_limits.items()
        }
        tighter_omitted: dict[str, int] = {}
        projected = _project_named_context_lists(
            payload,
            limits=tighter,
            omitted=tighter_omitted,
        )
        omitted.update(tighter_omitted)
    # The JSON envelope and the projection receipt themselves consume budget.
    # Leave room for both so ``max_chars`` is a real upper bound, not a hint.
    body_budget = max(2_000, max_chars - 1_000)
    for key, string_limit in _TURN_CONTEXT_VALUE_STRING_LIMITS.items():
        if _serialized_chars(projected) <= body_budget:
            break
        if key in projected:
            projected[key] = _bounded_json_value(
                projected[key],
                max_string=string_limit,
                max_items=8,
            )
    dropped_top_level_keys: list[str] = []
    for key in _TURN_CONTEXT_DROP_ORDER:
        if _serialized_chars(projected) <= body_budget:
            break
        if key in projected:
            projected.pop(key, None)
            dropped_top_level_keys.append(key)
    # Last-resort compaction: preserve identity, counts, decisions, policies
    # and the live frontier, while reducing every remaining collection.  This
    # path is preferable to silently sending an over-budget volatile tail.
    if _serialized_chars(projected) > body_budget:
        coverage_value = projected.get("coverage_gaps")
        coverage_debt_value = projected.get("coverage_debt")
        protected_lists = {
            key: _bounded_json_value(
                list(projected[key])[:4]
                if isinstance(projected[key], (list, tuple))
                else projected[key],
                max_string=180,
                max_items=4,
            )
            for key in _HARD_CONTEXT_PROTECTED_LISTS
            if key in projected
        }
        projected = _bounded_json_value(
            projected,
            max_string=180,
            max_items=3,
        )
        projected.update(protected_lists)
        if isinstance(coverage_debt_value, (list, tuple)):
            projected["coverage_debt"] = [
                {
                    key: value
                    for key, value in {
                        "debt_id": _bounded_text_value(row.get("debt_id"), 160),
                        "kind": _bounded_text_value(row.get("kind"), 48),
                        "target": _bounded_text_value(row.get("target"), 120),
                        "class": _bounded_text_value(row.get("class"), 80),
                        "effect_kind": _bounded_text_value(
                            row.get("effect_kind"), 80
                        ),
                        "method": _bounded_text_value(row.get("method"), 16),
                        "parameter": _bounded_text_value(
                            row.get("parameter"), 80
                        ),
                        "basis": _bounded_text_value(row.get("basis"), 80),
                        "evidence_refs": _bounded_json_value(
                            row.get("evidence_refs"),
                            max_string=240,
                            max_items=6,
                        ),
                        "reason": _bounded_text_value(row.get("reason"), 56),
                    }.items()
                    if value not in ("", None)
                }
                for row in coverage_debt_value[:5]
                if isinstance(row, Mapping)
            ]
        if isinstance(coverage_value, Mapping):
            projected["coverage_gaps"] = _compact_coverage_for_hard_budget(
                coverage_value
            )
        if _serialized_chars(projected) > body_budget:
            identity_fields = (
                "opportunity_id",
                "obligation_id",
                "debt_id",
                "kind",
                "target",
                "method",
                "parameter",
                "class",
                "mechanism_class",
                "effect_kind",
                "evidence_refs",
                "suggested_claim_classes",
                "claim_ready",
                "missing_proof_evidence",
                "reason",
            )
            for key in (
                "evidence_opportunities",
                "claim_ready_opportunities",
                "deferred_claim_drafts",
            ):
                rows = projected.get(key)
                if not isinstance(rows, (list, tuple)):
                    continue
                projected[key] = [
                    {
                        field: _bounded_json_value(
                            row.get(field),
                            max_string=120,
                            max_items=4,
                        )
                        for field in identity_fields
                        if row.get(field) not in (None, "", [], {})
                    }
                    for row in rows[:4]
                    if isinstance(row, Mapping)
                ]
    if _serialized_chars(projected) > body_budget and isinstance(
        projected.get("target_state"), Mapping
    ):
        target_state = dict(projected["target_state"])
        projected["target_state"] = {
            key: target_state.get(key)
            for key in (
                "asset_id",
                "url",
                "host",
                "service",
                "port",
                "ip",
                "observation_count",
                "inventory_counts",
                "observations",
            )
            if target_state.get(key) not in (None, "", [], {})
        }
    for key in _TURN_CONTEXT_LAST_RESORT_DROP_ORDER:
        if _serialized_chars(projected) <= body_budget:
            break
        if key in projected:
            projected.pop(key, None)
            dropped_top_level_keys.append(key)
    # Dynamic policy text is added after the first workboard projection, so a
    # second hard pass must still be able to honor the declared absolute cap.
    # These fields are useful summaries but remain available through
    # netsec://current-context; evidence/claim frontiers stay protected.
    for key in _TURN_CONTEXT_ABSOLUTE_DROP_ORDER:
        if _serialized_chars(projected) <= body_budget:
            break
        if key in projected:
            projected.pop(key, None)
            dropped_top_level_keys.append(key)
    final_chars = _serialized_chars(projected)
    omitted_total = sum(omitted.values())
    projected["context_projection"] = {
        "schema_version": "netsec.host_turn_context_projection/1",
        "full_source": "typed_state",
        "omitted_list_item_count": omitted_total,
        "omitted_lists": dict(sorted(omitted.items())[:8]),
        "dropped_top_level_key_count": len(dropped_top_level_keys),
        "dropped_top_level_keys": dropped_top_level_keys[:8],
        "body_chars": final_chars,
        "max_chars": max_chars,
        "expand_via": "resource_read(netsec://current-context)",
    }
    return projected


def _serialized_chars(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str))


def _context_limits(state: HostTargetLoopState) -> dict[str, int]:
    """Scale the model-visible work set with the active context budget.

    The old 128K contract kept only a few rows of each tier even after the
    provider window grew to 1M.  These are still bounded slices, but they now
    expose enough durable state for a long target session instead of forcing
    the model to rediscover earlier hypotheses and evidence.
    """

    # The durable ledger always retains the complete inventory.  The prompt
    # exposes only the current executable frontier; terminal rows fall out and
    # the next batch becomes visible automatically.  Repeating 48 endpoints,
    # 48 unit/class rows and every historical applicability record on every
    # turn made the provider prompt grow past 200K tokens while adding no new
    # decision information.
    scale = 1
    settlement = bool(state.budget.get("settlement_mode"))
    compact = {
        "observations": 2 * scale,
        "candidate_surfaces": 3 * scale,
        "excluded_surface_candidates": scale,
        "prerequisite_context": scale,
        "service_findings": scale,
        "attack_paths": scale,
        "obligations": 8,
        "terminal_obligations": 0,
        "evidence": 4,
        "hypotheses": 4,
        "candidate_inputs": 6,
        "endpoints": 48 if settlement else 6,
        "surface_reviews": 48 if settlement else 3,
        "unreviewed": 48 if settlement else 6,
        "context_only": 3,
        "coverage": 32 if settlement else 6,
        "applicability": 48 if settlement else 4,
        "memory": 2 * scale,
        "project_memory": 2 * scale,
        "skills": scale,
        "knowledge_hints": 4,
        # Keep enough discovered specialists visible after transcript
        # compaction to preserve the Agent's execution choice.  Two rows were
        # too narrow for a proof frontier that legitimately contained browser,
        # SQL, upload, state-change and replay capabilities at the same time.
        "capabilities": 6 * scale,
        "frontier_capabilities": 6 * scale,
        "source_shortlist": 3 * scale,
        "source_usage": scale,
        "recent_results": scale,
        "judge_feedback": scale,
        "subagents": 2 * scale,
        "subagent_messages": scale,
    }
    return compact


def _memory_context_rows(
    rows: list[dict[str, Any]],
    *,
    limit: int,
) -> list[dict[str, Any]]:
    """Select durable memory by semantic value, then recency."""

    if limit <= 0:
        return []
    priority = {
        "operator_instruction": 0,
        "durable_fact": 1,
        "fact": 1,
        "target_fact": 1,
        "failed_attempt": 2,
        "failure": 2,
        "coverage_requirement": 3,
    }
    deduplicated: list[tuple[int, dict[str, Any]]] = []
    positions: dict[str, int] = {}
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            continue
        identity = _memory_identity(row)
        normalized = dict(row)
        prior_position = positions.get(identity)
        if prior_position is None:
            positions[identity] = len(deduplicated)
            deduplicated.append((index, normalized))
        else:
            _prior_index, prior = deduplicated[prior_position]
            deduplicated[prior_position] = (
                index,
                {
                    **prior,
                    **normalized,
                    "first_seen_turn": min(
                        int(prior.get("first_seen_turn") or index),
                        int(normalized.get("first_seen_turn") or index),
                    ),
                    "reinforcement_count": int(prior.get("reinforcement_count") or 0)
                    + int(normalized.get("reinforcement_count") or 1),
                },
            )
    indexed = deduplicated
    indexed.sort(
        key=lambda item: (
            priority.get(str(item[1].get("kind") or "").lower(), 4),
            -int(
                item[1].get("last_seen_turn")
                or item[1].get("first_seen_turn")
                or item[0]
            ),
            -item[0],
        )
    )
    selected = indexed[:limit]
    selected.sort(key=lambda item: item[0])
    return [dict(row) for _index, row in selected]


def _capability_attribution(state: HostTargetLoopState) -> dict[str, Any]:
    """Explain capability usage without treating zero calls as a healthy signal."""

    claim_sources = {
        str(source).strip().lower()
        for row in state.source_usage
        if isinstance(row, Mapping)
        for source in (row.get("sources") or ())
        if str(source).strip()
    }
    explicit_not_needed = sum(
        1
        for row in state.source_usage
        if isinstance(row, Mapping)
        and str(row.get("decided_by") or "model").strip().lower() == "model"
        and str(row.get("no_source_reason") or "").strip()
    )
    searched_sources = set(state.source_tools_used)
    shortlist = [row for row in state.tool_shortlist if isinstance(row, Mapping)]
    mcp_candidates = [
        row
        for row in shortlist
        if str(row.get("source") or "").lower() == "external_mcp"
        or str(row.get("tool_id") or "").startswith("external_mcp:")
    ]
    mcp_candidate_ids = {
        str(row.get("tool_id") or "")
        for row in mcp_candidates
        if str(row.get("tool_id") or "")
    }
    mcp_executed_ids = {
        str(row.get("tool_id") or "")
        for row in mcp_candidates
        if int(row.get("used_count") or 0) > 0
    } | {
        tool_id
        for tool_id, row in state.tool_usage.items()
        if tool_id.startswith("external_mcp:")
        and isinstance(row, Mapping)
        and int(row.get("calls") or 0) > 0
    }
    subagents = [
        dict(row) for row in state.subagents.values() if isinstance(row, Mapping)
    ]
    subagent_terminal = sum(
        1
        for row in subagents
        if str(row.get("status") or "").lower() in {"completed", "failed", "stopped"}
    )
    subagent_unconsumed = sum(
        1
        for row in subagents
        if str(row.get("status") or "").lower() in {"completed", "failed", "stopped"}
        and not bool(row.get("result_consumed"))
    )
    tool_rows = [
        dict(row)
        for row in state.tool_usage.values()
        if isinstance(row, Mapping)
    ]
    successful_tool_calls = sum(
        int(row.get("successful_calls") or 0) for row in tool_rows
    )
    failed_tool_calls = sum(
        int(row.get("failed_calls") or 0) for row in tool_rows
    )
    mcp_tool_calls = sum(
        int(row.get("calls") or 0)
        for row in tool_rows
        if str(row.get("tool_id") or "").startswith("external_mcp:")
    )
    knowledge_hint_count = len(
        [
            row
            for row in state.target_state.get("knowledge_hints") or ()
            if isinstance(row, Mapping)
            and str(row.get("excerpt") or row.get("text") or "").strip()
        ]
    )

    def _source_status(source: str, *, selected_count: int) -> str:
        if source in claim_sources:
            return "executed_and_consumed"
        if selected_count and explicit_not_needed:
            return "evaluated_not_needed"
        if selected_count:
            return "selected_but_not_consumed"
        if source in searched_sources:
            return "found_but_not_selected"
        return "not_requested"

    compact = {
        "skill": {
            "status": _source_status(
                "skill", selected_count=len(state.loaded_skills)
            ),
            "searched": "skill" in searched_sources,
            "selected_count": len(state.loaded_skills),
            "claimed_source_count": sum(
                1
                for row in state.source_usage
                if "skill" in [str(item).lower() for item in row.get("sources") or ()]
            ),
        },
        "knowledge": {
            "status": (
                "executed_and_consumed"
                if "knowledge" in claim_sources
                else "provided_but_not_consumed"
                if knowledge_hint_count
                else "executed_but_not_consumed"
                if "knowledge" in searched_sources
                else "not_requested"
            ),
            "searched": "knowledge" in searched_sources,
            "available_count": knowledge_hint_count,
            "claimed_source_count": sum(
                1
                for row in state.source_usage
                if "knowledge"
                in [str(item).lower() for item in row.get("sources") or ()]
            ),
        },
        "external_mcp": {
            "status": (
                "executed_and_consumed"
                if mcp_executed_ids and "external_mcp" in claim_sources
                else "executed_but_not_consumed"
                if mcp_executed_ids
                else "found_but_not_selected"
                if mcp_candidate_ids
                else "not_requested"
            ),
            "candidate_count": len(mcp_candidate_ids),
            "used_count": len(mcp_executed_ids),
        },
        "tools": {
            "status": "executed" if tool_rows else "not_requested",
            "distinct_count": len(tool_rows),
            "call_count": sum(int(row.get("calls") or 0) for row in tool_rows),
            "successful_call_count": successful_tool_calls,
            "failed_call_count": failed_tool_calls,
            "mcp_call_count": mcp_tool_calls,
            "top_tools": [
                {
                    "tool_id": str(row.get("tool_id") or ""),
                    "calls": int(row.get("calls") or 0),
                    "successful_calls": int(row.get("successful_calls") or 0),
                    "failed_calls": int(row.get("failed_calls") or 0),
                    "last_status": str(row.get("last_status") or ""),
                }
                for row in sorted(
                    tool_rows,
                    key=lambda item: (
                        int(item.get("calls") or 0),
                        int(item.get("last_turn") or 0),
                    ),
                    reverse=True,
                )[:8]
            ],
        },
        "subagents": {
            "status": (
                "not_requested"
                if not subagents
                else "executed"
                if subagent_terminal
                else "selected_but_not_terminal"
            ),
            "spawned_count": len(subagents),
            "terminal_count": subagent_terminal,
            "unconsumed_result_count": subagent_unconsumed,
            "message_count": len(state.subagent_messages),
        },
        "explicit_not_needed_claim_count": explicit_not_needed,
    }
    return compact


def _evidence_summary(record: Mapping[str, Any]) -> dict[str, Any]:
    """Expose an evidence index row without copying its raw artifact."""

    return {
        "kind": _bounded_text_value(record.get("kind"), 80),
        "tool_id": _bounded_text_value(record.get("tool_id"), 120),
        "status": _bounded_text_value(record.get("status"), 80),
        "summary": _bounded_text_value(
            record.get("summary")
            or record.get("description")
            or record.get("title"),
            320,
        ),
        "artifact_uri": _bounded_text_value(record.get("artifact_uri"), 400),
        "artifact_hash": _bounded_text_value(record.get("artifact_hash"), 160),
        "source_refs": _strings(record.get("source_refs"))[:2],
    }


def _recent_unique_rows(
    rows: list[dict[str, Any]],
    *,
    limit: int,
    identity: Any,
) -> list[dict[str, Any]]:
    """Return the newest unique rows in their original chronological order."""

    if limit <= 0:
        return []
    seen: set[str] = set()
    selected: list[tuple[int, dict[str, Any]]] = []
    for index in range(len(rows) - 1, -1, -1):
        row = rows[index]
        if not isinstance(row, Mapping):
            continue
        key = str(identity(row) or "").strip()
        if key and key in seen:
            continue
        if key:
            seen.add(key)
        selected.append((index, dict(row)))
        if len(selected) >= limit:
            break
    selected.reverse()
    return [row for _index, row in selected]


def _obligation_context(
    state: HostTargetLoopState,
    *,
    open_window: int = _OPEN_OBLIGATION_WINDOW,
    terminal_window: int = _RECENT_TERMINAL_OBLIGATIONS,
) -> dict[str, Any]:
    """Expose durable work without letting old terminal rows hide open work."""

    indexed = [
        (obligation_id, dict(row))
        for obligation_id, row in state.obligations.items()
        if obligation_id
    ]
    open_rows = [
        (obligation_id, row)
        for obligation_id, row in indexed
        if _obligation_is_open(row)
    ]
    terminal_rows = [
        (obligation_id, row)
        for obligation_id, row in indexed
        if not _obligation_is_open(row)
    ]

    def _priority(item: tuple[str, dict[str, Any]]) -> tuple[int, int, str]:
        obligation_id, row = item
        status = str(row.get("status") or "pending").strip().lower()
        return (
            0 if bool(row.get("retry_open")) else 1,
            0 if status in {"in_progress", "testing", "hypothesis"} else 1,
            obligation_id,
        )

    open_rows.sort(key=_priority)
    if open_rows:
        page_start = (
            max(0, int(state.turn_index))
            * max(1, open_window)
        ) % len(open_rows)
        page = (
            open_rows[page_start:]
            + open_rows[:page_start]
        )[: max(1, open_window)]
    else:
        page_start = 0
        page = []

    rows = [
        _compact_obligation(obligation_id, row)
        for obligation_id, row in page
    ]
    if terminal_window > 0:
        rows.extend(
            _compact_obligation(obligation_id, row)
            for obligation_id, row in terminal_rows[-terminal_window:]
        )
    return {
        "rows": rows,
        "open_ids": [
            obligation_id
            for obligation_id, _row in open_rows[:_MAX_OPEN_OBLIGATION_IDS]
        ],
        "open_count": len(open_rows),
        "terminal_count": len(terminal_rows),
        "window": {
            "start": page_start,
            "returned": len(page),
            "total_open": len(open_rows),
            "has_more": len(open_rows) > len(page),
            "max_open_ids": _MAX_OPEN_OBLIGATION_IDS,
        },
    }


def _compact_obligation(
    obligation_id: str,
    row: Mapping[str, Any],
) -> dict[str, Any]:
    compact = {
        "id": obligation_id,
        "status": str(row.get("status") or "pending"),
        "claim_class": str(
            row.get("claim_class")
            or row.get("class")
            or row.get("category")
            or ""
        ),
        "claim_kind": str(row.get("claim_kind") or ""),
        "claim": _bounded_text_value(row.get("claim"), 240),
        "target": _bounded_text_value(row.get("target"), 200),
        "method": _bounded_text_value(row.get("method"), 40),
        "parameter": _bounded_text_value(row.get("parameter"), 120),
        "required_depth": _bounded_text_value(row.get("required_depth"), 80),
        "retry_open": bool(row.get("retry_open")),
        "missing": list(_strings(row.get("missing"))[:8]),
        "evidence_criteria": list(_strings(row.get("evidence_criteria"))[:3]),
        "falsification_criteria": list(
            _strings(row.get("falsification_criteria"))[:3]
        ),
        "evidence_refs": list(_strings(row.get("evidence_refs"))[:6]),
    }
    contract_gap = _bounded_text_value(row.get("claim_contract_gap"), 240)
    if contract_gap:
        compact["claim_contract_gap"] = contract_gap
    status = str(row.get("status") or "pending").strip().lower()
    if status in {"testing", "needs_evidence", "ready_for_claim"}:
        lane = proof_lane_contract(
            str(row.get("claim_class") or row.get("class") or ""),
            effect_kind=str(row.get("effect_kind") or ""),
        )
        repair_plan = {
            "required_evidence_kinds": list(
                _strings(lane.get("required_evidence_kinds"))[:8]
            ),
            "one_of_evidence_kinds": list(
                _strings(lane.get("one_of_evidence_kinds"))[:8]
            ),
            "evidence_shape": _bounded_text_value(
                lane.get("evidence_shape"), 240
            ),
            "candidate_tools": list(_strings(lane.get("candidate_tools"))[:6]),
        }
        if any(repair_plan.values()):
            compact["repair_plan"] = repair_plan
    return compact


def _target_state_context(
    target_state: Mapping[str, Any],
    *,
    turn_index: int,
    limits: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Compact inventories without silently dropping their later entries."""

    compact = dict(target_state)
    limits = limits or {}
    list_limits = {
        "observations": max(2, int(limits.get("observations") or 2)),
        "candidate_surfaces": max(2, int(limits.get("candidate_surfaces") or 2)),
        "excluded_surface_candidates": max(
            1, int(limits.get("excluded_surface_candidates") or 1)
        ),
        "prerequisite_context": max(1, int(limits.get("prerequisite_context") or 1)),
        "service_findings": max(1, int(limits.get("service_findings") or 1)),
        "attack_paths": max(1, int(limits.get("attack_paths") or 1)),
    }
    inventory_counts: dict[str, int] = {}
    inventory_windows: dict[str, dict[str, int | bool]] = {}
    for key, limit in list_limits.items():
        value = compact.get(key)
        if not isinstance(value, (list, tuple)):
            continue
        # Observations are chronological: the newest are decision-relevant.
        # Candidate inventories rotate deterministically across turns so a
        # large handoff cannot make later input points permanently invisible.
        if key == "observations":
            start = max(0, len(value) - limit)
            selected = list(value[start:])
        else:
            start = (
                max(0, int(turn_index))
                * limit
            ) % len(value) if value else 0
            selected = (
                list(value[start:])
                + list(value[:start])
            )[:limit]
        inventory_counts[key] = len(value)
        inventory_windows[key] = {
            "start": start,
            "returned": len(selected),
            "total": len(value),
            "has_more": len(value) > len(selected),
        }
        compact[key] = [
            _compact_inventory_row(item, key)
            for item in selected
        ]
    if inventory_counts:
        compact["inventory_counts"] = inventory_counts
        compact["inventory_windows"] = inventory_windows
    return _bounded_json_value(
        compact,
        max_string=180,
        max_items=max(10, max(list_limits.values())),
    )


def _auth_session_summary(target_state: Mapping[str, Any]) -> dict[str, Any]:
    auth_context = target_state.get("auth_context")
    auth_context = auth_context if isinstance(auth_context, Mapping) else {}
    sessions = auth_context.get("sessions")
    sessions = sessions if isinstance(sessions, (list, tuple)) else ()
    authenticated = [
        {
            "session_id": str(row.get("session_id") or ""),
            "source": str(row.get("source") or ""),
            "cookie_names": list(_strings(row.get("cookie_names"))[:8]),
            "fresh": bool(row.get("authenticated_reusable")),
        }
        for row in sessions
        if isinstance(row, Mapping) and bool(row.get("authenticated"))
    ]
    fresh_count = sum(1 for row in authenticated if row["fresh"])
    if fresh_count:
        guidance = (
            "A fresh authenticated session handle is available; reuse it through "
            "automatic session attachment instead of repeating the login."
        )
    elif authenticated:
        guidance = (
            "A login-established session is recorded but is stale for automatic "
            "reuse; verify it or perform a bounded re-login before authenticated proof."
        )
    else:
        guidance = "No login-established authenticated session is recorded yet."
    return {
        "authenticated_session_count": len(authenticated),
        "fresh_authenticated_session_count": fresh_count,
        "usable_session_count": sum(
            1
            for row in sessions
            if isinstance(row, Mapping) and bool(row.get("usable"))
        ),
        "authenticated_sessions": authenticated[:4],
        "guidance": guidance,
    }


def _orchestration_context(state: HostTargetLoopState) -> dict[str, Any]:
    """Expose only the delegation decision inputs the parent does not already see."""

    terminal = OBLIGATION_TERMINAL_STATUSES
    open_rows = [
        row
        for row in state.obligations.values()
        if isinstance(row, Mapping)
        and (
            str(row.get("status") or "pending").strip().lower() not in terminal
            or bool(row.get("retry_open"))
        )
    ]
    independent_targets = {
        str(row.get("target") or "").strip()
        for row in open_rows
        if str(row.get("target") or "").strip()
    }
    children = [row for row in state.subagents.values() if isinstance(row, Mapping)]
    active = sum(
        1
        for row in children
        if str(row.get("status") or "").lower() not in {"completed", "failed", "stopped"}
    )
    unconsumed = sum(
        1
        for row in children
        if str(row.get("status") or "").lower() in {"completed", "failed", "stopped"}
        and not bool(row.get("result_consumed"))
    )
    eligible = (
        active == 0
        and unconsumed == 0
        and len(open_rows) >= 3
        and len(independent_targets) >= 2
    )
    return {
        "open_obligation_count": len(open_rows),
        "independent_target_count": len(independent_targets),
        "active_subagent_count": active,
        "unconsumed_result_count": unconsumed,
        "delegation": "eligible" if eligible else "not_indicated",
        "guidance": (
            "Consider bounded child Agents only for separable proof obligations; "
            "bind each to an obligation, wait for a structured result, and merge only "
            "evidence-backed conclusions. Do not delegate dependent steps or duplicate work."
        ),
    }


def _compact_inventory_row(value: Any, key: str) -> Any:
    if not isinstance(value, Mapping):
        return _bounded_json_value(value, max_string=240, max_items=8)
    if key in {"candidate_surfaces", "excluded_surface_candidates", "prerequisite_context"}:
        keys = (
            "surface_id",
            "claim_class",
            "claim_kind",
            "claim",
            "target",
            "parameter",
            "method",
            "source",
            "why",
            "evidence_refs",
        )
    elif key == "observations":
        keys = (
            "observation_id",
            "tool_id",
            "status",
            "turn_index",
            "target",
            "method",
            "summary",
            "key_facts",
            "artifact_uri",
        )
    else:
        keys = tuple(value.keys())
    compact_row = {
        str(name): _bounded_json_value(
            value.get(name),
            max_string=200 if key == "observations" else 240,
            max_items=4 if key == "observations" else 8,
        )
        for name in keys
        if name in value and value.get(name) not in ("", None, [], {})
    }
    if key == "observations" and compact_row.get("method") == "GET":
        compact_row.pop("method", None)
    return compact_row


def _strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        values = (value,)
    elif isinstance(value, Mapping):
        values = tuple(value.values())
    elif isinstance(value, Iterable):
        values = tuple(value)
    else:
        values = (value,)
    return [str(item).strip() for item in values if str(item).strip()]


def _bounded_text_value(value: Any, limit: int) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[: max(0, limit - 15)] + " ...[truncated]"


def _bounded_json_value(
    value: Any,
    *,
    depth: int = 0,
    max_string: int = 800,
    max_items: int = 24,
) -> Any:
    """Bound volatile context without changing its type or key identity."""

    if depth >= 6:
        return "[truncated: nesting limit]"
    if isinstance(value, str):
        return value if len(value) <= max_string else value[: max_string - 15] + " ...[truncated]"
    if isinstance(value, Mapping):
        return {
            str(key): _bounded_json_value(
                item,
                depth=depth + 1,
                max_string=max_string,
                max_items=max_items,
            )
            # Never use collection truncation for mapping keys. In a workboard
            # with more than 24 top-level fields this silently removed whole
            # decision fields (coverage_gaps was lost after value compaction),
            # producing a smaller but semantically incomplete prompt. Only list
            # values are bounded by ``max_items``.
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            _bounded_json_value(
                item,
                depth=depth + 1,
                max_string=max_string,
                max_items=max_items,
            )
            for item in value[:max_items]
        ]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _bounded_json_value(
        str(value),
        depth=depth + 1,
        max_string=max_string,
        max_items=max_items,
    )


def _compact_result(result: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "tool_id": str(result.get("tool_id") or ""),
        "status": str(result.get("status") or ""),
        "summary": tool_result_summary(result),
        "evidence_refs": _string_values(result.get("evidence_refs"))[:8],
        "artifact_refs": dict(list((result.get("artifact_refs") or {}).items())[:4])
        if isinstance(result.get("artifact_refs"), Mapping)
        else {},
        "envelope_id": str(result.get("envelope_id") or ""),
        "error": str(result.get("error") or "")[:400],
    }


def _compact_capability(row: Mapping[str, Any]) -> dict[str, Any]:
    """Keep an executable capability handle without repeating discovery prose."""

    return {
        "tool_id": _bounded_text_value(row.get("tool_id"), 120),
        "capabilities": _strings(row.get("capabilities"))[:5],
        "purpose": _bounded_text_value(row.get("purpose"), 160),
        "risk_level": _bounded_text_value(row.get("risk_level"), 40),
        "source": _bounded_text_value(row.get("source"), 80),
        "required_arguments": _strings(row.get("required_arguments"))[:12],
        "schema_summary": _bounded_text_value(row.get("schema_summary"), 320),
        "callable": bool(row.get("callable")),
        "used_count": int(row.get("used_count") or 0),
        "last_used_turn": int(row.get("last_used_turn") or 0),
        "relevant_classes": _strings(row.get("relevant_classes"))[:6],
    }


def _live_class_effects(
    state: HostTargetLoopState,
    *,
    coverage_rows: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, str]:
    """Return live mechanism classes with their effect-first identity."""

    terminal = OBLIGATION_TERMINAL_STATUSES
    rows: list[Mapping[str, Any]] = [
        row
        for row in (
            unresolved_coverage_requirements(state)
            if coverage_rows is None
            else coverage_rows
        )
        if isinstance(row, Mapping)
    ]
    rows.extend(
        row
        for row in state.obligations.values()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").lower() not in terminal
    )
    rows.extend(
        row
        for row in state.hypotheses
        if isinstance(row, Mapping)
        and str(row.get("status") or "").lower() not in terminal
    )
    effects: dict[str, str] = {}
    for row in rows:
        class_name = canonical_class_name(
            row.get("class")
            or row.get("claim_class")
            or row.get("category")
        )
        if not class_name:
            continue
        effect_kind = effect_kind_for_claim(
            {
                **dict(row),
                "claim_class": class_name,
            }
        )
        if effects.get(class_name) in {None, "", "custom"}:
            effects[class_name] = effect_kind
    return effects


def _frontier_capability_rows(
    state: HostTargetLoopState,
    *,
    limit: int,
    live_effects: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Expose specialist verifier handles for live mechanisms.

    A previous tool search can be stale by the time the model forms a new
    hypothesis.  These rows are only discovery hints: they name registered
    candidate capabilities, not verdicts or mandatory lanes.  Unknown classes
    simply fall back to the agent's own tool_search query.
    """

    shortlisted = {
        str(row.get("tool_id") or "")
        for row in state.tool_shortlist
        if isinstance(row, Mapping) and str(row.get("tool_id") or "")
    }
    live_effects = dict(
        live_effects if live_effects is not None else _live_class_effects(state)
    )
    rows: list[dict[str, Any]] = []
    for class_name in sorted(live_effects):
        effect_kind = live_effects[class_name]
        contract = proof_lane_contract(
            class_name,
            effect_kind=effect_kind,
        )
        candidates = [
            str(tool_id)
            for tool_id in contract.get("candidate_tools") or ()
            if str(tool_id) and str(tool_id) not in shortlisted
        ]
        if not candidates:
            continue
        rows.append(
            {
                "class": class_name,
                "effect_kind": effect_kind,
                "tool_ids": candidates[:4],
                "skill_refs": list(contract.get("methodology_skill_refs") or ())[:3],
                "evidence_shape": str(contract.get("evidence_shape") or "")[:180],
                "generic_http_is_fallback_only": bool(
                    contract.get("generic_http_is_fallback_only")
                ),
            }
        )
    return rows[:limit]


def _ranked_source_shortlist(
    state: HostTargetLoopState,
    *,
    limit: int,
    live_effects: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Keep loaded and live-mechanism methodology visible after compaction."""

    live_effects = dict(
        live_effects if live_effects is not None else _live_class_effects(state)
    )
    live_refs = {
        str(ref).strip().lower()
        for class_name, effect_kind in live_effects.items()
        for ref in proof_lane_contract(
            class_name,
            effect_kind=effect_kind,
        ).get("methodology_skill_refs") or ()
        if str(ref).strip()
    }
    live_terms = {
        term
        for class_name, effect_kind in live_effects.items()
        for term in (class_name.lower(), effect_kind.lower())
        if term and term != "custom"
    }
    rows: list[tuple[int, int, int, str, Mapping[str, Any]]] = []
    for row in state.source_shortlist:
        if not isinstance(row, Mapping):
            continue
        name = str(row.get("name") or "").strip()
        path = str(row.get("path") or "").strip()
        identity = f"{name}\n{path}".lower()
        relevant = bool(
            any(ref and ref in identity for ref in live_refs)
            or any(term in identity for term in live_terms)
        )
        rows.append(
            (
                1 if relevant else 0,
                1 if bool(row.get("loaded")) else 0,
                int(row.get("score") or 0),
                name,
                row,
            )
        )
    rows.sort(key=lambda item: (item[0], item[1], item[2], item[3]), reverse=True)
    return [
        {
            "name": row.get("name"),
            "source": row.get("source"),
            "kind": row.get("kind"),
            "summary": str(row.get("summary") or "")[:220],
            "score": row.get("score"),
            "tags": list(row.get("tags") or ())[:6],
            "loaded": bool(row.get("loaded")),
        }
        for *_rank, row in rows[:limit]
    ]


def _ranked_capability_rows(
    state: HostTargetLoopState,
    *,
    limit: int,
    live_effects: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Rank shortlisted tools by the live proof frontier, then recency."""

    live_effects = dict(
        live_effects if live_effects is not None else _live_class_effects(state)
    )
    classes_by_tool: dict[str, set[str]] = {}
    for class_name, effect_kind in live_effects.items():
        for tool_id in proof_lane_contract(
            class_name,
            effect_kind=effect_kind,
        ).get("candidate_tools") or ():
            classes_by_tool.setdefault(str(tool_id), set()).add(class_name)
    ranked: list[dict[str, Any]] = []
    for raw in state.tool_shortlist:
        if not isinstance(raw, Mapping):
            continue
        row = dict(raw)
        tool_id = str(row.get("tool_id") or "")
        row["relevant_classes"] = sorted(classes_by_tool.get(tool_id, ()))
        ranked.append(row)
    ranked.sort(
        key=lambda row: (
            bool(row.get("relevant_classes")),
            int(row.get("used_count") or 0) == 0,
            -int(row.get("discovered_turn") or 0),
            str(row.get("tool_id") or ""),
        ),
        reverse=True,
    )
    return [_compact_capability(row) for row in ranked[:limit]]


def _compact_source_usage(row: Mapping[str, Any]) -> dict[str, Any]:
    """Retain the causal source-use fact, not the full loaded procedure."""

    return {
        "claim_id": _bounded_text_value(row.get("claim_id"), 160),
        "scope": _bounded_text_value(row.get("scope"), 20) or "claim",
        "class": _bounded_text_value(row.get("class"), 80),
        "sources": _strings(row.get("sources"))[:4],
        "outcome": _bounded_text_value(row.get("outcome"), 180),
        "no_source_reason": _bounded_text_value(row.get("no_source_reason"), 120),
        "decided_by": _bounded_text_value(row.get("decided_by"), 20) or "model",
        "turn_index": int(row.get("turn_index") or 0),
    }


def _compact_required_coverage_action(row: Mapping[str, Any]) -> dict[str, Any]:
    """Expose the exact currently-enforced breadth action."""

    unit = row.get("unit") if isinstance(row.get("unit"), Mapping) else {}
    proof_lane = row.get("proof_lane") if isinstance(row.get("proof_lane"), Mapping) else {}
    return {
        "kind": _bounded_text_value(row.get("kind"), 40),
        "class": _bounded_text_value(row.get("class"), 80),
        "endpoint": _bounded_text_value(unit.get("endpoint"), 260),
        "method": _bounded_text_value(unit.get("method"), 16),
        "parameter": _bounded_text_value(unit.get("name"), 120),
        "basis": _bounded_text_value(row.get("basis"), 100),
        "evidence_shape": _bounded_text_value(
            proof_lane.get("evidence_shape"),
            180,
        ),
    }


def _compact_knowledge_hint(row: Mapping[str, Any]) -> dict[str, Any]:
    """Keep source identity plus the smallest actionable knowledge excerpt."""

    return {
        "source_id": _bounded_text_value(row.get("source_id"), 120),
        "chunk_id": _bounded_text_value(row.get("chunk_id"), 160),
        # Keep the actionable excerpt ahead of presentation metadata: the
        # last-resort context projector may retain only the first three keys.
        "excerpt": _bounded_text_value(
            row.get("excerpt") or row.get("text") or row.get("summary"),
            260,
        ),
        "title": _bounded_text_value(row.get("title"), 180),
        "trust_level": _bounded_text_value(row.get("trust_level"), 60),
        "uri": _bounded_text_value(row.get("uri"), 240),
    }


def _compact_evidence_opportunity(
    row: Mapping[str, Any],
    *,
    state: HostTargetLoopState | None = None,
) -> dict[str, Any]:
    """Keep the triage identity and effect, not raw opportunity bookkeeping."""

    evidence_urls: list[str] = []
    if state is not None:
        for evidence_id in _string_values(row.get("evidence_refs"))[:3]:
            record = state.evidence_index.get(evidence_id)
            if not isinstance(record, Mapping):
                continue
            target_binding = record.get("target_binding")
            if not isinstance(target_binding, Mapping):
                continue
            url = _bounded_text_value(target_binding.get("url"), 240)
            if url and url not in evidence_urls:
                evidence_urls.append(url)
    compact = {
        "opportunity_id": _bounded_text_value(row.get("opportunity_id"), 80),
        "target": _bounded_text_value(row.get("target"), 240),
        "method": _bounded_text_value(row.get("method"), 12),
        "parameter": _bounded_text_value(row.get("parameter"), 120),
        "fact_kinds": _string_values(row.get("fact_kinds"))[:8],
        "evidence_refs": _string_values(row.get("evidence_refs"))[:4],
        "observations": _string_values(row.get("observations"))[:2],
        "evidence_preview": _bounded_text_value(
            row.get("evidence_preview"), 420
        ),
        "suggested_claim_classes": _string_values(
            row.get("suggested_claim_classes")
        )[:3],
        "claim_ready": bool(row.get("claim_ready")),
        "claim_ready_evidence_refs": _string_values(
            row.get("claim_ready_evidence_refs")
        )[:4],
        "missing_proof_evidence": _string_values(
            row.get("missing_proof_evidence")
        )[:8],
        "next_action": _bounded_text_value(row.get("next_action"), 80),
        "proof_plans": _compact_proof_plans(row.get("proof_plans")),
        "claim_projections": _compact_claim_projections(
            row.get("claim_projections")
        ),
        "evidence_urls": evidence_urls,
    }
    unknown = _compact_unclassified_effect_candidate(
        row.get("unclassified_effect_candidate")
    )
    if unknown:
        compact["unclassified_effect_candidate"] = unknown
    return compact


def _compact_claim_ready_opportunity(
    row: Mapping[str, Any],
) -> dict[str, Any]:
    """Keep the exact fields required to author a bound opportunity claim."""

    opportunity_id = _bounded_text_value(row.get("opportunity_id"), 80)
    compact = {
        "obligation_id": f"opportunity:{opportunity_id}",
        "opportunity_id": opportunity_id,
        "target": _bounded_text_value(row.get("target"), 240),
        "method": _bounded_text_value(row.get("method"), 12),
        "parameter": _bounded_text_value(row.get("parameter"), 120),
        "fact_kinds": _string_values(row.get("fact_kinds"))[:8],
        "suggested_claim_classes": _string_values(
            row.get("suggested_claim_classes")
        )[:4],
        "evidence_refs": (
            _string_values(row.get("claim_ready_evidence_refs"))[:4]
            or _string_values(row.get("evidence_refs"))[:4]
        ),
        # This list contains only opportunities whose proof plan is already
        # satisfied. The full plan is needed while proving, not when authoring
        # the claim; retain the exact class/effect identity only.
        "claim_ready_classes": _string_values(
            row.get("claim_ready_classes")
        )[:4],
        "claim_projections": _compact_claim_projections(
            row.get("claim_projections")
        ),
    }
    drafts = _compact_candidate_claim_drafts(row.get("candidate_claim_drafts"))
    if drafts:
        compact["candidate_claim_drafts"] = drafts
    return compact


def _compact_deferred_claim_draft(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "obligation_id": _bounded_text_value(row.get("obligation_id"), 160),
        "claim_class": _bounded_text_value(row.get("claim_class"), 80),
        "target": _bounded_text_value(row.get("target"), 240),
        "method": _bounded_text_value(row.get("method"), 12),
        "parameter": _bounded_text_value(row.get("parameter"), 120),
        "claim": _bounded_text_value(row.get("claim"), 180),
        "evidence_refs": _string_values(row.get("evidence_refs"))[:4],
        "reason": _bounded_text_value(row.get("reason"), 120),
    }


def _compact_proof_plans(value: Any) -> list[dict[str, Any]]:
    """Keep the executable part of a proof plan inside the bounded workboard."""

    rows: list[dict[str, Any]] = []
    for raw in list(value or ())[:3]:
        if not isinstance(raw, Mapping):
            continue
        rows.append(
            {
                "claim_class": _bounded_text_value(raw.get("claim_class"), 80),
                "effect_kind": _bounded_text_value(raw.get("effect_kind"), 80),
                "evidence_shape": _bounded_text_value(
                    raw.get("evidence_shape"), 220
                ),
                "satisfied_evidence_kinds": _string_values(
                    raw.get("satisfied_evidence_kinds")
                )[:8],
                "missing_evidence": _string_values(
                    raw.get("missing_evidence")
                )[:8],
                "candidate_tools": _string_values(
                    raw.get("candidate_tools")
                )[:4],
                "methodology_skill_refs": _string_values(
                    raw.get("methodology_skill_refs")
                )[:3],
                "capability_card": _compact_capability_card(
                    raw.get("capability_card")
                ),
                "claim_ready": bool(raw.get("claim_ready")),
                "next_action": _bounded_text_value(raw.get("next_action"), 80),
            }
        )
    return rows


def _compact_claim_projections(value: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for raw in list(value or ())[:3]:
        if not isinstance(raw, Mapping):
            continue
        requirements = []
        for requirement in list(raw.get("artifact_requirements") or ())[:4]:
            if not isinstance(requirement, Mapping):
                continue
            requirements.append(
                {
                    "evidence_ref": _bounded_text_value(
                        requirement.get("evidence_ref"), 120
                    ),
                    "artifact_uri": _bounded_text_value(
                        requirement.get("artifact_uri"), 240
                    ),
                    "agent_read": bool(requirement.get("agent_read")),
                }
            )
        rows.append(
            {
                "claim_class": _bounded_text_value(raw.get("claim_class"), 80),
                "effect_kind": _bounded_text_value(raw.get("effect_kind"), 80),
                "evidence_refs": _string_values(raw.get("evidence_refs"))[:4],
                "artifact_requirements": requirements,
                "unread_evidence_refs": _string_values(
                    raw.get("unread_evidence_refs")
                )[:4],
                "missing_evidence_refs": _string_values(
                    raw.get("missing_evidence_refs")
                )[:4],
                "can_submit_claim": bool(raw.get("can_submit_claim")),
                "next_action": _bounded_text_value(raw.get("next_action"), 80),
            }
        )
    return rows


def _compact_candidate_claim_drafts(value: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for raw in list(value or ())[:1]:
        if not isinstance(raw, Mapping):
            continue
        rows.append(
            {
                "claim_class": _bounded_text_value(raw.get("claim_class"), 80),
                "claim": _bounded_text_value(raw.get("claim"), 160),
                "evidence_refs": _string_values(raw.get("evidence_refs"))[:4],
                "method": _bounded_text_value(raw.get("method"), 12),
                "parameter": _bounded_text_value(raw.get("parameter"), 120),
                "target": _bounded_text_value(raw.get("target"), 240),
            }
        )
    return rows


def _compact_unclassified_effect_candidate(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    return {
        "candidate_kind": _bounded_text_value(value.get("candidate_kind"), 80),
        "target": _bounded_text_value(value.get("target"), 240),
        "method": _bounded_text_value(value.get("method"), 12),
        "parameter": _bounded_text_value(value.get("parameter"), 120),
        "observed_effects": _string_values(value.get("observed_effects"))[:6],
        "evidence_refs": _string_values(value.get("evidence_refs"))[:4],
        "next_action": _bounded_text_value(value.get("next_action"), 100),
        "constraint": _bounded_text_value(value.get("constraint"), 240),
    }


def _compact_capability_card(value: Any) -> dict[str, Any]:
    card = value if isinstance(value, Mapping) else {}
    return {
        "capability_id": _bounded_text_value(card.get("capability_id"), 80),
        "candidate_tool_refs": ",".join(
            _string_values(card.get("candidate_tool_refs"))[:4]
        ),
        "methodology_skill_refs": ",".join(
            _string_values(card.get("methodology_skill_refs"))[:3]
        ),
        "preconditions": ",".join(
            _string_values(card.get("preconditions"))[:6]
        ),
        "cleanup_requirements": ",".join(
            _string_values(card.get("cleanup_requirements"))[:4]
        ),
        "risk_boundary": _bounded_text_value(card.get("risk_boundary"), 80),
        "generic_http_fallback_only": bool(
            card.get("generic_http_fallback_only")
        ),
    }


def _compact_applicability(row: Mapping[str, Any]) -> dict[str, Any]:
    """Keep a unit disposition while dropping repeated explanatory detail."""

    return {
        "endpoint": _bounded_text_value(row.get("endpoint"), 200),
        "method": _bounded_text_value(row.get("method"), 20),
        "location": _bounded_text_value(row.get("location"), 40),
        "name": _bounded_text_value(row.get("name"), 100),
        "classes": _strings(row.get("classes"))[:8],
        "narrowed": _strings(
            row.get("narrowed") or row.get("narrowed_classes")
        )[:8],
        "basis": _strings(row.get("basis"))[:3],
        "reason": _bounded_text_value(row.get("reason"), 220),
        "decided_by": _bounded_text_value(row.get("decided_by"), 40),
    }


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
